"""`posture scan`: OS package vulnerabilities for in-scope POSIX hosts (plan §6.3, P2).

1. The vulnerability databases must be fresh before any host is touched (scans never download).
2. Hosts are selected exactly as for check-access: fresh inventory, scope, DNS and IR holds,
   eligibility, the scope pin in the play, everything recorded in the ledger. A host whose id
   could not name a findings record or an SBOM file is not run.
3. collect_os_packages.yml fetches each host's identity files and package database, read-only,
   regular files only and size-capped.
4. On the controller (src/posture/scanners/os_packages.py): Trivy turns the collected files into
   the host's SBOM (`state/sboms/<host id>.cdx.json`, kept for re-matching), and the SBOM is the
   inventory gate; Trivy matches the SBOM and Grype the files, with posture's own databases.
5. One findings batch per scanner goes through the same ingest as `findings import` (ledgered,
   correlated across scanners), then to Elasticsearch when that store is enabled.

Coverage is claimed complete for a host, which retires findings it no longer shows, only when
the OS was recognised, the package list is not empty and it did not shrink below half of the
previous scan's (a second scan confirms a real shrink). Anything less is ingested as partial.
Windows hosts are scanned by their own collectors (P2, Windows slice) and are reported not_run.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.data.vulndb import SCANNER_TOOLS, VulnDb, record_refresh
from src.posture.executors import eligibility
from src.posture.executors.limits import group_names
from src.posture.executors.runner import HostResult, RunOutcome
from src.posture.findings.store import Filters, FindingsStore
from src.posture.home import ensure_private_dir
from src.posture.inventory.models import Host
from src.posture.scanners import os_packages
from src.posture.service import (
    PostureError,
    ServiceContext,
    _acknowledged,
    _recorded_run,
    _refused,
    _select,
    _still_releasable,
    _store_sync,
    active_lock,
    ingest_batch,
)
from src.posture.setup.engine import run_command
from src.posture.setup.files import atomic_write
from src.posture.toolstore.store import ToolStore

SCAN_PLAYBOOK = "collect_os_packages.yml"
SHRINK_LIMIT = 0.5  # a package list below half of the last one is not trusted to retire findings
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,200}")  # a file name and a findings host id


@dataclass
class _Analysis:
    observations: dict[str, list[dict[str, Any]]] = field(default_factory=lambda: {t: [] for t in SCANNER_TOOLS})
    covered: dict[str, list[tuple[str, str, bool]]] = field(default_factory=lambda: {t: [] for t in SCANNER_TOOLS})
    rows: list[dict[str, Any]] = field(default_factory=list)


def sbom_path(ctx: ServiceContext, host_id: str) -> Path:
    return ctx.home.state_dir / "sboms" / f"{host_id.lower()}.cdx.json"


def _previous_packages(path: Path) -> int | None:
    try:
        return os_packages.inventory(path.read_bytes()).packages if path.is_file() else None
    except (OSError, os_packages.ScanError):
        return None


def _gate(ctx: ServiceContext, host: Host, sbom: bytes) -> tuple[bool, str | None]:
    """(coverage may be complete, why not). Raises ScanError when the host cannot be scanned."""
    found = os_packages.inventory(sbom)
    if found.os is None:
        raise os_packages.ScanError("no recognised OS in the collected files")
    if found.packages == 0:
        raise os_packages.ScanError(f"{found.os}: no packages in the collected package database")
    previous = _previous_packages(sbom_path(ctx, host.host_id))
    if previous and found.packages < previous * SHRINK_LIMIT:
        return False, (
            f"package list shrank from {previous} to {found.packages}: findings are not retired by this scan "
            "(the next scan confirms a real change)"
        )
    return True, None


def _scan_tool(ctx: ServiceContext, tool: str, binary: Path, rootfs: Path, host: Host) -> list[dict[str, Any]]:
    if tool == "trivy":
        report = os_packages.trivy_sbom_report(run_command, binary, sbom_path(ctx, host.host_id), ctx.home)
        return os_packages.trivy_observations(report, host.host_id)
    report = os_packages.grype_report(run_command, binary, f"dir:{rootfs}", ctx.home)
    return os_packages.grype_observations(report, host.host_id)


_HOST_ERRORS = (os_packages.ScanError, subprocess.TimeoutExpired, OSError)


def _analyse_host(
    ctx: ServiceContext,
    host: Host,
    rootfs: Path,
    binaries: dict[str, Path],
    scanners: tuple[str, ...],
    analysis: _Analysis,
) -> None:
    identity, database = os_packages.collected(rootfs)
    if not (identity and database):
        missing = "OS identity" if not identity else "package database"
        analysis.rows.append({"host": host.name, "status": "failed", "detail": f"no {missing} found on the host"})
        return
    try:
        sbom = os_packages.trivy_sbom(run_command, binaries["trivy"], rootfs, ctx.home)
        complete, caveat = _gate(ctx, host, sbom)
        atomic_write(sbom_path(ctx, host.host_id), sbom)
    except _HOST_ERRORS as exc:
        analysis.rows.append({"host": host.name, "status": "failed", "detail": _reason(exc)})
        return
    counts, problems = {}, [caveat] if caveat else []
    for tool in scanners:
        try:
            observed = _scan_tool(ctx, tool, binaries[tool], rootfs, host)
        except _HOST_ERRORS as exc:
            problems.append(_reason(exc))
            continue
        analysis.observations[tool] += observed
        analysis.covered[tool].append((host.host_id, host.fqdn or host.name, complete))
        counts[tool] = len(observed)
    status = "scanned" if len(counts) == len(scanners) and complete else ("partial" if counts else "failed")
    analysis.rows.append(
        {"host": host.name, "status": status, "detail": "; ".join(problems) or None, "findings": counts}
    )


def _reason(exc: BaseException) -> str:
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"{Path(str(exc.cmd[0])).name if exc.cmd else 'scanner'} timed out after {exc.timeout}s"
    if isinstance(exc, OSError):
        return f"{exc.strerror or exc}"
    return str(exc)


def _analyse(ctx: ServiceContext, run_dir: Path, hosts: list[Host], scanners: tuple[str, ...]) -> _Analysis:
    collected = run_dir / "collected"
    try:
        config = load_posture_config(ctx.home).config
        store = ToolStore(ctx.home, active_lock(ctx), config.tool_store)
        analysis = _Analysis()
        with tempfile.TemporaryDirectory(prefix="posture-scan-") as scratch:
            needed = tuple(dict.fromkeys(("trivy", *scanners)))  # trivy always: the SBOM is the inventory
            binaries = {tool: store.materialize(tool, ensure_private_dir(Path(scratch) / tool)) for tool in needed}
            for host in hosts:
                _analyse_host(ctx, host, collected / host.name, binaries, scanners, analysis)
        return analysis
    finally:
        shutil.rmtree(collected, ignore_errors=True)  # package databases are large; the SBOMs stay


def _ingest(ctx: ServiceContext, run_id: str, analysis: _Analysis, scanners: tuple[str, ...], actor: str) -> dict:
    lock, ingested = active_lock(ctx), {}
    for tool in scanners:
        if not analysis.covered[tool]:
            continue
        content = os_packages.batch(
            run_id, tool, lock.tools[tool].version, ctx.now(), analysis.covered[tool], analysis.observations[tool]
        )
        try:
            row = ingest_batch(ctx, content, f"posture scan {run_id} ({tool})", actor, sync=False)
        except PostureError as exc:  # the other scanner's batch still counts
            ingested[tool] = {"status": "failed", "counts": {}, "warning": str(exc)}
            continue
        ingested[tool] = {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}
    return ingested


def _standing(ctx: ServiceContext, analysis: _Analysis) -> dict[str, Any]:
    """Active findings of the covered hosts once every scanner's batch is in: the per-batch
    counts are interim (the first batch can see a disagreement the second one settles)."""
    hosts = tuple(sorted({h for covered in analysis.covered.values() for h, _, _ in covered}))
    if not hosts:
        return {}
    tenant = load_posture_config(ctx.home).config.tenant
    store = FindingsStore(ctx.home.findings_db)
    active = store.query(tenant, Filters(hosts=hosts, layers=(os_packages.LAYER,), limit=1))
    conflicts = store.query(tenant, Filters(hosts=hosts, layers=(os_packages.LAYER,), conflict_only=True, limit=1))
    return {"hosts": len(hosts), **active["counts"], "active": active["total"], "conflicts": conflicts["total"]}


def _unsafe_ids(hosts: tuple[Host, ...]) -> list[dict[str, Any]]:
    return [
        HostResult(h.name, "not_run", "host_id_not_usable").to_dict()
        for h in hosts
        if not _SAFE_ID.fullmatch(h.host_id)
    ]


def _collect_and_analyse(
    ctx: ServiceContext, selection: Any, posix: tuple[Host, ...], actor: str, scanners: tuple[str, ...]
) -> tuple[RunOutcome, str | None, list[dict[str, Any]], _Analysis]:
    extravars = {
        "posture_collect_paths": list(os_packages.COLLECT_PATHS),
        "posture_collect_max_bytes": os_packages.COLLECT_MAX_BYTES,
    }
    outcome, warning = _recorded_run(ctx, selection, SCAN_PLAYBOOK, posix, actor, extravars)
    rows = [r.to_dict() for r in outcome.hosts if r.status != "ok"]
    run_dir = ctx.home.runs_dir / outcome.run_id
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        shutil.rmtree(run_dir / "collected", ignore_errors=True)
        return outcome, "the run touched hosts outside the selection: nothing it collected is used", rows, _Analysis()
    reached = {r.host for r in outcome.hosts if r.status == "ok"}
    analysis = _analyse(ctx, run_dir, [h for h in posix if h.name in reached], scanners)
    return outcome, warning, rows + analysis.rows, analysis


def scan(
    ctx: ServiceContext,
    selector_text: str,
    actor: str,
    scanners: tuple[str, ...] = SCANNER_TOOLS,
    acknowledged: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Collect, match and ingest OS package vulnerabilities for the selected in-scope hosts."""
    _vulndb(ctx).require_fresh(run_command, ctx.now(), scanners)
    selection = _select(ctx, selector_text, acknowledged)
    groups = group_names(selection.hosts)
    problems = [(host, eligibility.run_problem(host, groups)) for host in selection.result.in_scope]
    results = [HostResult(h.name, "not_run", p).to_dict() for h, p in problems if p]
    runnable = tuple(h for h, p in problems if p is None)
    results += [
        HostResult(h.name, "not_run", "windows_collector_not_in_this_release").to_dict()
        for h in runnable
        if h.is_windows
    ]
    results += _unsafe_ids(runnable)
    candidates = tuple(h for h in runnable if not h.is_windows and _SAFE_ID.fullmatch(h.host_id))
    posix, held = _still_releasable(ctx, selection, candidates, acknowledged)
    results += [r.to_dict() for r in held]
    runs, warnings, ingested, standing = [], [], {}, {}
    if posix:
        outcome, warning, rows, analysis = _collect_and_analyse(ctx, selection, posix, actor, scanners)
        runs.append(outcome.summary())
        warnings += [warning] if warning else []
        results += rows
        ingested = _ingest(ctx, outcome.run_id, analysis, scanners, actor)
        standing = _standing(ctx, analysis) if ingested else {}
    return {
        "selector": selection.result.selector.raw,
        "scope_status": selection.guard.status().value,
        "scanners": list(scanners),
        "runs": runs,
        "results": sorted(results, key=lambda r: r["host"]),
        "ingested": ingested,
        "standing": standing,
        "store": _store_sync(ctx, actor) if ingested else {"status": "nothing to send"},
        "refused": _refused(selection.result),
        "acknowledged_holds": _acknowledged(selection, selection.result.in_scope),
        "warnings": warnings,
    }


def _vulndb(ctx: ServiceContext) -> VulnDb:
    config = load_posture_config(ctx.home).config
    return VulnDb(ctx.home, config.data_sources, active_lock(ctx), config.tool_store)


def data_status(ctx: ServiceContext) -> dict[str, Any]:
    now = ctx.now()
    statuses = [s.to_dict(now) for s in _vulndb(ctx).status(run_command)]
    return {"fresh": all(s["fresh"] for s in statuses), "databases": statuses}


def data_refresh(ctx: ServiceContext, actor: str) -> dict[str, Any]:
    """Download both databases (from the configured mirrors) and record it in the ledger, also
    when only the first succeeded."""
    from src.posture.data.vulndb import DataError

    try:
        refreshed = _vulndb(ctx).refresh(run_command)
    except DataError as exc:
        record_refresh(ctx.home, actor, exc.refreshed)
        raise
    record_refresh(ctx.home, actor, refreshed)
    return {**data_status(ctx), "refreshed": refreshed}

"""`posture scan`: OS package vulnerabilities for in-scope POSIX hosts.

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
Windows hosts are scanned by their own collectors and are reported not_run.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from src.posture import app_inventory, host_attributes, sboms
from src.posture.config.loader import load_posture_config
from src.posture.data.vulndb import SCANNER_TOOLS, VulnDb
from src.posture.executors import eligibility
from src.posture.executors.limits import group_names
from src.posture.executors.runner import HostResult, RunOutcome
from src.posture.findings.store import Filters, FindingsStore
from src.posture.home import ensure_private_dir
from src.posture.inventory.models import Host
from src.posture.scanners import applications, os_packages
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
from src.posture.toolstore.store import ToolStore

SCAN_PLAYBOOK = "collect_os_packages.yml"
SHRINK_LIMIT = 0.5  # a package list below half of the last one is not trusted to retire findings


@dataclass
class _Analysis:
    observations: dict[str, list[dict[str, Any]]] = field(default_factory=lambda: {t: [] for t in SCANNER_TOOLS})
    covered: dict[str, list[os_packages.Covered]] = field(default_factory=lambda: {t: [] for t in SCANNER_TOOLS})
    rows: list[dict[str, Any]] = field(default_factory=list)
    observed_at: datetime | None = None  # one time for a scan's batches and its stored inventories


@dataclass(frozen=True)
class _Job:
    ctx: ServiceContext
    run_id: str
    binaries: dict[str, Path]
    scanners: tuple[str, ...]
    observed_at: datetime
    parity: dict[str, bool] = field(default_factory=dict)  # per OS, this run: Grype's SBOM re-matches exactly
    inventory: app_inventory.Collected = field(default_factory=app_inventory.Collected)  # Syft's, per host


def _previous_packages(ctx: ServiceContext, host: Host) -> int | None:
    try:
        record = sboms.load(ctx.home, host.host_id)
    except sboms.SbomError:
        return None  # a damaged record cannot vouch for anything; the scan replaces it
    return record.packages if record else None


def _gate(ctx: ServiceContext, host: Host, found: os_packages.Inventory) -> tuple[bool, str | None]:
    """(coverage may be complete, why not). Raises ScanError when the host cannot be scanned."""
    if found.os is None:
        raise os_packages.ScanError("no recognised OS in the collected files")
    if found.packages == 0:
        raise os_packages.ScanError(f"{found.os}: no packages in the collected package database")
    previous = _previous_packages(ctx, host)
    if previous and found.packages < previous * SHRINK_LIMIT:
        return False, (
            f"package list shrank from {previous} to {found.packages}: findings are not retired by this scan "
            "(the next scan confirms a real change)"
        )
    return True, None


def _keys(observations: list[dict[str, Any]]) -> set[tuple[str, str, str]]:
    return {(o["vulnerability"]["id"], o["package"]["name"], o["package"]["version"]) for o in observations}


def _grype_exact(job: _Job, os_name: str, host: Host, observed: list[dict[str, Any]], sbom: Path) -> bool:
    """Whether Grype re-matching its own SBOM finds exactly what the scan of the files found.
    Checked once per OS per run (one extra Grype pass); re-matches of an OS that fails it never
    retire findings. Seen exact on Debian 12, Ubuntu 24.04 and Rocky 9."""
    if os_name not in job.parity:
        try:
            report = os_packages.grype_report(run_command, job.binaries["grype"], f"sbom:{sbom}", job.ctx.home)
            job.parity[os_name] = _keys(os_packages.grype_observations(report, host.host_id)) == _keys(observed)
        except _HOST_ERRORS:
            job.parity[os_name] = False
    return job.parity[os_name]


def _scan_tool(
    job: _Job, tool: str, host: Host, rootfs: Path, scratch: Path, os_name: str
) -> tuple[list[dict[str, Any]], bytes | None, bool]:
    """The tool's observations, the SBOM it adds to the host's inventory (Grype's own), and
    whether that inventory re-matches exactly (Trivy's report is made from it, so it does)."""
    home = job.ctx.home
    if tool == "trivy":
        report = os_packages.trivy_sbom_report(run_command, job.binaries[tool], scratch / "trivy.cdx.json", home)
        return os_packages.trivy_observations(report, host.host_id), None, True
    written = scratch / "grype.cdx.json"
    report = os_packages.grype_report(run_command, job.binaries[tool], f"dir:{rootfs}", home, sbom_out=written)
    observed, sbom = os_packages.grype_observations(report, host.host_id), sboms.strip_matches(written.read_bytes())
    stripped = scratch / "grype.stripped.cdx.json"
    stripped.write_bytes(sbom)
    return observed, sbom, _grype_exact(job, os_name, host, observed, stripped)


_HOST_ERRORS = (os_packages.ScanError, sboms.SbomError, subprocess.TimeoutExpired, OSError)


def _inventory(
    job: _Job, host: Host, rootfs: Path, scratch: Path
) -> tuple[bytes, os_packages.Inventory, bool, str | None]:
    sbom = os_packages.trivy_sbom(run_command, job.binaries["trivy"], rootfs, job.ctx.home)
    found = os_packages.inventory(sbom)
    complete, caveat = _gate(job.ctx, host, found)
    (scratch / "trivy.cdx.json").write_bytes(sbom)
    return sbom, found, complete, caveat


def _analyse_host(job: _Job, host: Host, rootfs: Path, analysis: _Analysis) -> None:
    identity, database = os_packages.collected(rootfs)
    if not (identity and database):
        missing = "OS identity" if not identity else "package database"
        analysis.rows.append({"host": host.name, "status": "failed", "detail": f"no {missing} found on the host"})
        return
    scratch = ensure_private_dir(rootfs.parent / f".{rootfs.name}.sboms")  # removed with collected/
    try:
        trivy_sbom, found, complete, caveat = _inventory(job, host, rootfs, scratch)
    except _HOST_ERRORS as exc:
        analysis.rows.append({"host": host.name, "status": "failed", "detail": _reason(exc)})
        return
    stored, exact, counts, problems = {"trivy": trivy_sbom}, {"trivy": True}, {}, [caveat] if caveat else []
    for tool in job.scanners:
        try:
            observed, sbom, exact[tool] = _scan_tool(job, tool, host, rootfs, scratch, found.os or "")
        except _HOST_ERRORS as exc:
            problems.append(_reason(exc))
            continue
        stored.update({tool: sbom} if sbom else {})
        analysis.observations[tool] += observed
        analysis.covered[tool].append((host.host_id, host.fqdn or host.name, complete))
        counts[tool] = len(observed)
    apps = app_inventory.analyse_host(job.inventory, job.binaries, job.scanners, host, scratch, job.ctx.home)
    for tool, observed in apps.observations.items():
        analysis.observations[tool] += observed
        analysis.covered[tool].append((host.host_id, host.fqdn or host.name, apps.complete, applications.LAYER))
    stored.update({"applications": apps.sbom} if apps.sbom else {})
    problems += apps.notes
    problems += _store_inventory(job, host, found, complete, stored, exact, apps)
    status = "scanned" if len(counts) == len(job.scanners) and complete else ("partial" if counts else "failed")
    analysis.rows.append(
        {"host": host.name, "status": status, "detail": "; ".join(problems) or None, "findings": counts}
    )


def _store_inventory(
    job: _Job,
    host: Host,
    found: os_packages.Inventory,
    complete: bool,
    stored: dict[str, bytes],
    exact: dict[str, bool],
    apps: app_inventory.HostApps,
) -> list[str]:
    """Keep the host's inventory for later matching; what went wrong doing that."""
    name = host.fqdn or host.name
    record = sboms.HostInventory(
        host.host_id, name, job.observed_at, job.run_id, found.os or "", found.packages, complete, exact=exact,
        applications=apps.components, applications_complete=apps.complete, applications_baseline=apps.baseline,
    )  # fmt: skip
    try:
        sboms.save(job.ctx.home, record, stored)
    except (OSError, sboms.SbomError) as exc:
        problem = f"inventory not stored: {_reason(exc)}; the previous one is dropped"
        try:
            sboms.forget(job.ctx.home, host.host_id)  # never re-match an inventory this scan replaced
        except (OSError, sboms.SbomError) as again:
            return [problem, f"previous inventory not dropped either: {_reason(again)}"]
        return [problem]
    return []


def _reason(exc: BaseException) -> str:
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"{Path(str(exc.cmd[0])).name if exc.cmd else 'scanner'} timed out after {exc.timeout}s"
    if isinstance(exc, OSError):
        return f"{exc.strerror or exc}"
    return str(exc)


def _analyse(
    ctx: ServiceContext,
    run_id: str,
    hosts: list[Host],
    scanners: tuple[str, ...],
    inventory: app_inventory.Collected | None = None,
) -> _Analysis:
    collected, inventory = ctx.home.runs_dir / run_id / "collected", inventory or app_inventory.Collected()
    try:
        config = load_posture_config(ctx.home).config
        store = ToolStore(ctx.home, active_lock(ctx), config.tool_store)
        observed_at = ctx.now()  # the files were collected by now
        analysis = _Analysis(observed_at=observed_at)
        with tempfile.TemporaryDirectory(prefix="posture-scan-") as scratch:
            needed = tuple(dict.fromkeys(("trivy", *scanners)))  # trivy always: the SBOM is the inventory
            binaries = {tool: store.materialize(tool, ensure_private_dir(Path(scratch) / tool)) for tool in needed}
            job = _Job(ctx, run_id, binaries, scanners, observed_at, inventory=inventory)
            for host in hosts:
                _analyse_host(job, host, collected / host.name, analysis)
        return analysis
    finally:
        shutil.rmtree(collected, ignore_errors=True)  # package databases are large; the SBOMs are stored
        if inventory.folder is not None:
            shutil.rmtree(inventory.folder, ignore_errors=True)


APP_HOSTS_PER_BATCH = 8  # with the per-host caps (app_inventory), far below a batch's size and count limits


def _parts(analysis: _Analysis, tool: str) -> list[tuple[str | None, list[Any], list[dict[str, Any]]]]:
    """A scanner's batches: (part, coverage, observations). The OS findings are one batch, as
    before; application findings go in batches of their own, a few hosts each, so no host's
    inventory can get the OS findings, or more than a handful of hosts' findings, refused."""
    covered, observed = analysis.covered[tool], analysis.observations[tool]
    os_cover = [c for c in covered if len(c) == 3]
    app_cover = [c for c in covered if len(c) == 4]
    parts: list[tuple[str | None, list[Any], list[dict[str, Any]]]] = []
    if os_cover:
        parts.append((None, os_cover, [o for o in observed if o.get("layer") != applications.LAYER]))
    by_host: dict[str, list[dict[str, Any]]] = {}
    for observation in observed:
        if observation.get("layer") == applications.LAYER:
            by_host.setdefault(observation["host_id"], []).append(observation)
    for n in range(0, len(app_cover), APP_HOSTS_PER_BATCH):
        chunk = app_cover[n : n + APP_HOSTS_PER_BATCH]
        parts.append((f"apps{n // APP_HOSTS_PER_BATCH + 1}", chunk, [o for c in chunk for o in by_host.get(c[0], [])]))
    return parts


def _ingest(
    ctx: ServiceContext,
    run_id: str,
    analysis: _Analysis,
    scanners: tuple[str, ...],
    actor: str,
    label: str = "posture scan",
) -> dict:
    lock = active_lock(ctx)
    ingested: dict[str, dict[str, Any]] = {}
    observed_at = analysis.observed_at or ctx.now()
    for tool in scanners:
        for part, covered, observed in _parts(analysis, tool):
            key = tool if part is None else f"{tool} applications"
            content = os_packages.batch(run_id, tool, lock.tools[tool].version, observed_at, covered, observed, part)
            source = f"{label} {run_id} ({tool})" if part is None else f"{label} {run_id} ({tool} {part})"
            try:
                row = ingest_batch(ctx, content, source, actor, sync=False)
                result = {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}
            except PostureError as exc:  # the other batches still count
                result = {"status": "failed", "counts": {}, "warning": str(exc)}
            ingested[key] = _combined(ingested.get(key), result)
    return ingested


def combined_status(before: str | None, now: str) -> str:
    """Two batch statuses as one: failed only when both failed, partial when either failed (or was
    partial), else ingested if either was."""
    if before is None:
        return now
    statuses = (before, now)
    if all(status == "failed" for status in statuses):
        return "failed"
    if any(status in ("failed", "partial") for status in statuses):
        return "partial"
    return "ingested" if "ingested" in statuses else before


def _combined(before: dict[str, Any] | None, row: dict[str, Any]) -> dict[str, Any]:
    """One summary for a scanner's application batches."""
    if before is None:
        return row
    counts = {k: before["counts"].get(k, 0) + row["counts"].get(k, 0) for k in {*before["counts"], *row["counts"]}}
    warning = "; ".join(w for w in (before["warning"], row["warning"]) if w) or None
    return {"status": combined_status(before["status"], row["status"]), "counts": counts, "warning": warning}


def _covered_hosts(analysis: _Analysis) -> tuple[str, ...]:
    """Every host any scanner covered, in any layer (entries are (id, name, complete[, layer]))."""
    return tuple(sorted({entry[0] for covered in analysis.covered.values() for entry in covered}))


def _standing(ctx: ServiceContext, analysis: _Analysis) -> dict[str, Any]:
    """Active findings of the covered hosts once every scanner's batch is in: the per-batch
    counts are interim (the first batch can see a disagreement the second one settles)."""
    hosts = _covered_hosts(analysis)
    if not hosts:
        return {}
    tenant = load_posture_config(ctx.home).config.tenant
    store = FindingsStore(ctx.home.findings_db)
    layers = (os_packages.LAYER, applications.LAYER)
    active = store.query(tenant, Filters(hosts=hosts, layers=layers, limit=1))
    conflicts = store.query(tenant, Filters(hosts=hosts, layers=layers, conflict_only=True, limit=1))
    return {"hosts": len(hosts), **active["counts"], "active": active["total"], "conflicts": conflicts["total"]}


def _usable_id(host: Host) -> bool:
    return bool(sboms.SAFE_ID.fullmatch(host.host_id)) and ".." not in host.host_id


def _unsafe_ids(hosts: tuple[Host, ...]) -> list[dict[str, Any]]:
    return [HostResult(h.name, "not_run", "host_id_not_usable").to_dict() for h in hosts if not _usable_id(h)]


def _collect_and_analyse(
    ctx: ServiceContext, selection: Any, posix: tuple[Host, ...], actor: str, scanners: tuple[str, ...]
) -> tuple[RunOutcome, str | None, list[dict[str, Any]], _Analysis]:
    extravars = {
        "posture_collect_paths": list(os_packages.COLLECT_PATHS),
        "posture_collect_max_bytes": os_packages.COLLECT_MAX_BYTES,
        "posture_collect_budget_bytes": os_packages.COLLECT_BUDGET_BYTES,  # the runner stops a run beyond it
    }
    outcome, warning = _recorded_run(ctx, selection, SCAN_PLAYBOOK, posix, actor, extravars)
    rows = [r.to_dict() for r in outcome.hosts if r.status != "ok"]
    run_dir = ctx.home.runs_dir / outcome.run_id
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        shutil.rmtree(run_dir / "collected", ignore_errors=True)
        return outcome, "the run touched hosts outside the selection: nothing it collected is used", rows, _Analysis()
    reached = [h for h in posix if h.name in {r.host for r in outcome.hosts if r.status == "ok"}]
    held = frozenset(_acknowledged(selection, tuple(reached)))  # Syft runs a program and reads every file
    inventory = app_inventory.collect(ctx, selection, reached, actor, _recorded_run, active_lock, held)
    analysis = _analyse(ctx, outcome.run_id, reached, scanners, inventory)
    warning = "; ".join(w for w in (warning, inventory.warning) if w) or None
    return outcome, warning, rows + analysis.rows, analysis


def scan_plan(
    ctx: ServiceContext,
    selection: Any,
    acknowledged: frozenset[str] = frozenset(),
    windows: bool = False,
    freebsd: bool = False,
) -> tuple[tuple[Host, ...], list[dict[str, Any]]]:
    """(the hosts a scan would contact now, a row for every in-scope host it would not):
    eligibility, unusable ids, IR holds not acknowledged. Windows and FreeBSD hosts are included
    only with `windows` / `freebsd` (the os_packages layer's collectors for them); every other
    operation, remediation included, runs Python modules and plans the other POSIX hosts only."""
    groups = group_names(selection.hosts)
    problems = [(host, eligibility.run_problem(host, groups)) for host in selection.result.in_scope]
    rows = [HostResult(h.name, "not_run", p).to_dict() for h, p in problems if p]
    runnable = tuple(h for h, p in problems if p is None)
    if not windows:
        rows += [HostResult(h.name, "not_run", "windows_not_in_this_operation").to_dict() for h in runnable
                 if h.is_windows]  # fmt: skip
    if not freebsd:
        rows += [HostResult(h.name, "not_run", "freebsd_not_in_this_operation").to_dict() for h in runnable
                 if h.is_freebsd]  # fmt: skip
    rows += _unsafe_ids(runnable)
    candidates = tuple(h for h in runnable if (windows or not h.is_windows) and (freebsd or not h.is_freebsd)
                       and _usable_id(h))  # fmt: skip
    posix, held = _still_releasable(ctx, selection, candidates, acknowledged)
    return posix, rows + [r.to_dict() for r in held]


SCAN_LAYERS = (
    "os_packages",
    "integrity",
    "config",
    "network",
    "kernel",
    "systemd",
    "binaries",
    "lynis",
    "ad",
    "bloodhound",
    "triage",
    "services",
)  # `services` runs the pinned Nuclei's no-login checks on each host against its own sockets (opt-in);
# `triage` reports the integrity, triage and hardening layers (fast triage); `integrity`, `kernel`, `systemd`, `binaries` and `lynis` report the hardening findings layer; `ad` the
# active_directory layer, from Windows domain hosts; `bloodhound` collects the domain for BloodHound
# CE (SharpHound, DCOnly) and uploads it: no findings of its own


def _scan_windows() -> Any:
    from src.posture.windows import scan_windows

    return scan_windows


def _scan_freebsd() -> Any:
    from src.posture.freebsd import scan_freebsd

    return scan_freebsd


def _scan_windows_config() -> Any:
    from src.posture.windows_config import scan_windows_config

    return scan_windows_config


def _scan_windows_autostart() -> Any:
    from src.posture.windows_autostart import scan_windows_autostart

    return scan_windows_autostart


def _scan_pfsense_config() -> Any:
    from src.posture.pfsense import scan_pfsense_config

    return scan_pfsense_config


def _scan_ad() -> Any:
    from src.posture.ad import scan_ad

    return scan_ad


def _scan_bloodhound() -> Any:
    from src.posture.bloodhound_collect import scan_bloodhound

    return scan_bloodhound


# (platform, layer) -> its collector, for hosts without Python (each returns run summary, warning,
# rows, ingest summary); any other layer is `layer_not_on_<platform>` for them
_PLATFORMS = {
    ("windows", "os_packages"): _scan_windows,
    ("windows", "config"): _scan_windows_config,
    ("windows", "integrity"): _scan_windows_autostart,
    ("windows", "ad"): _scan_ad,
    ("windows", "bloodhound"): _scan_bloodhound,
    ("freebsd", "os_packages"): _scan_freebsd,
    ("freebsd", "config"): _scan_pfsense_config,
}


def platform_flags(layers: tuple[str, ...] | list[str]) -> tuple[bool, bool]:
    """(windows, freebsd): whether a scan of these layers includes those hosts (scan_plan's flags)."""
    return tuple(any((name, layer) in _PLATFORMS for layer in layers) for name in ("windows", "freebsd"))  # type: ignore[return-value]


def _scan_integrity() -> Any:
    from src.posture.integrity import scan_integrity

    return scan_integrity


def _scan_benchmark() -> Any:
    from src.posture.benchmark import scan_benchmark

    return scan_benchmark


def _scan_network() -> Any:
    from src.posture.network import scan_network

    return scan_network


def _scan_kernel() -> Any:
    from src.posture.kernel import scan_kernel

    return scan_kernel


def _scan_systemd() -> Any:
    from src.posture.systemd import scan_systemd

    return scan_systemd


def _scan_binaries() -> Any:
    from src.posture.checksec import scan_binaries

    return scan_binaries


def _scan_triage() -> Any:
    from src.posture.triage import scan_triage

    return scan_triage


def _scan_services() -> Any:
    from src.posture.local_services import scan_services

    return scan_services


def _scan_lynis() -> Any:
    from src.posture.lynis import scan_lynis

    return scan_lynis


# layers run on their own; each returns (run summary, warning, rows, ingest summary)
_SIDE_LAYERS = {
    "integrity": _scan_integrity,
    "config": _scan_benchmark,
    "network": _scan_network,
    "kernel": _scan_kernel,
    "systemd": _scan_systemd,
    "binaries": _scan_binaries,
    "lynis": _scan_lynis,
    "triage": _scan_triage,
    "services": _scan_services,
}


def _platform_layer(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str, platform: str, layer: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    try:  # a platform collector never stops the other hosts' scan
        return _PLATFORMS[(platform, layer)]()(ctx, selection, hosts, actor)
    except (PostureError, OSError, ValueError, ArithmeticError) as exc:  # one platform's failure never stops the scan
        rows = [HostResult(h.name, "failed", f"{platform} {layer} scan: {exc}"[:300]).to_dict() | {"layer": layer}
                for h in hosts]  # fmt: skip
        return {"status": "error"}, f"{platform} {layer} scan failed: {exc}", rows, {}


def scan(
    ctx: ServiceContext,
    selector_text: str,
    actor: str,
    scanners: tuple[str, ...] = SCANNER_TOOLS,
    acknowledged: frozenset[str] = frozenset(),
    only_hosts: frozenset[str] | None = None,
    layers: tuple[str, ...] = ("os_packages",),
) -> dict[str, Any]:
    """Scan the selected in-scope hosts for the `layers` asked for: OS package vulnerabilities,
    integrity and hardening, and/or OpenSCAP benchmark (`config`) (`only_hosts`: of those, only
    these names, as a prepared MCP scan does)."""
    unknown = [layer for layer in layers if layer not in SCAN_LAYERS]
    if unknown or not layers:
        raise PostureError(f"layers: one or more of {', '.join(SCAN_LAYERS)}")
    selection = _select(ctx, selector_text, acknowledged)
    windows, freebsd = platform_flags(layers)
    planned, results = scan_plan(ctx, selection, acknowledged, windows=windows, freebsd=freebsd)
    if only_hosts is not None:
        planned = tuple(h for h in planned if h.name in only_hosts)
        results = [r for r in results if r["host"] in only_hosts]
    posix = tuple(h for h in planned if not h.is_windows and not h.is_freebsd)
    if posix and "os_packages" in layers:  # Trivy/Grype match only POSIX hosts: refused before any is contacted
        _vulndb(ctx).require_fresh(run_command, ctx.now(), scanners)
    runs, warnings = [], []
    ingested: dict[str, Any] = {}
    standing: dict[str, Any] = {}
    lifecycle: dict[str, Any] = {}
    for platform, hosts in (("windows", tuple(h for h in planned if h.is_windows)),
                            ("freebsd", tuple(h for h in planned if h.is_freebsd))):  # fmt: skip
        if not hosts:
            continue
        for layer in layers:
            if (platform, layer) not in _PLATFORMS:
                results += [HostResult(h.name, "not_run", f"layer_not_on_{platform}").to_dict() | {"layer": layer}
                            for h in hosts]  # fmt: skip
                continue
            summary, warning, rows, more = _platform_layer(ctx, selection, hosts, actor, platform, layer)
            runs.append(summary)
            warnings += [warning] if warning else []
            results += rows
            ingested = {**ingested, **more}
    if posix and "os_packages" in layers:
        outcome, warning, rows, analysis = _collect_and_analyse(ctx, selection, posix, actor, scanners)
        runs.append(outcome.summary())
        warnings += [warning] if warning else []
        results += [{**r, "layer": "os_packages"} for r in rows]
        host_attributes.record(ctx.home, [h for h in posix if h.name in {r["host"] for r in analysis.rows}], ctx.now())
        packages = _ingest(ctx, outcome.run_id, analysis, scanners, actor)
        ingested = {**ingested, **packages}  # never replaces what the Windows collector ingested
        standing = _standing(ctx, analysis) if packages else {}
        lifecycle = _lifecycle(ctx, posix, actor, outcome.run_id)
    results += [HostResult(h.name, "not_run", "layer_not_on_posix").to_dict() | {"layer": layer}
                for layer in layers if layer not in _SIDE_LAYERS and layer != "os_packages" for h in posix]  # fmt: skip
    for layer in (name for name in _SIDE_LAYERS if posix and name in layers):
        summary, warning, rows, more = _SIDE_LAYERS[layer]()(ctx, selection, posix, actor)
        runs.append(summary)
        warnings += [warning] if warning else []
        results += rows
        ingested = {**ingested, **more}
    refused = _refused(selection.result)
    if only_hosts is not None:
        refused = [r for r in refused if r.get("name") in only_hosts]
    return {
        "selector": selection.result.selector.raw,
        "scope_status": selection.guard.status().value,
        "layers": list(layers),
        "scanners": list(scanners) if "os_packages" in layers else [],
        "runs": runs,
        "results": sorted(results, key=lambda r: (r["host"], r.get("layer", ""))),
        "ingested": ingested,
        "standing": standing,
        "lifecycle": lifecycle,
        "store": _store_sync(ctx, actor) if ingested else {"status": "nothing to send"},
        "refused": refused,
        "acknowledged_holds": _acknowledged(selection, selection.result.in_scope),
        "warnings": warnings,
    }


def _lifecycle(ctx: ServiceContext, hosts: tuple[Host, ...], actor: str, run_id: str) -> dict[str, Any]:
    """OS end-of-life status from the inventories this scan just stored (src/posture/lifecycle.py)."""
    from src.posture.lifecycle import evaluate

    records = []
    for host in hosts:
        try:
            record = sboms.load(ctx.home, host.host_id)
        except sboms.SbomError:
            continue
        if record is not None and record.run_id == run_id:
            records.append(record)
    return evaluate(ctx, records, actor, f"posture scan {run_id} (lifecycle)") if records else {}


def _vulndb(ctx: ServiceContext) -> VulnDb:
    config = load_posture_config(ctx.home).config
    return VulnDb(ctx.home, config.data_sources, active_lock(ctx), config.tool_store)

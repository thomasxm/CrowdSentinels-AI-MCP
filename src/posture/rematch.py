"""`posture sbom list|rematch`: findings from stored host inventories against today's
vulnerability data, without logging in to any host (the rematch timer).

Each scanner re-matches its own SBOM (src/posture/sboms.py): Trivy's report is made from its SBOM
during the scan, and Grype's is checked once per OS per scan (`exact`), so a re-match finds what
a scan would, plus whatever the data learnt since. A re-match is ingested as an observation made
when the inventory was collected (`collected_at`, which is also the scan's observed_at), never as
a new sighting of the host: `last_seen` does not move, a newer scan always wins (an older batch is
refused, not merged), and new CVEs on old packages appear with the time those packages were seen.
Findings are retired only for inventories whose scan was complete and whose re-match is exact.

Inventories older than `data_sources.sbom_max_age_days`, or whose files no longer match their
record, are not used: those hosts need a new scan. Nothing here contacts a host, and nothing is
claimed about the host's present state, so neither the scope nor IR holds are consulted.
"""

from __future__ import annotations

import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

from src.posture import app_inventory, sboms
from src.posture.config.loader import load_posture_config
from src.posture.data.vulndb import SCANNER_TOOLS, DataError
from src.posture.home import ensure_private_dir
from src.posture.scanners import applications, os_packages
from src.posture.scanning import _Analysis, _ingest, _reason, _standing, _vulndb
from src.posture.service import ServiceContext, _new_run_id, _store_sync, active_lock
from src.posture.setup.engine import run_command
from src.posture.toolstore.store import ToolStore

LABEL = "posture sbom rematch"
_ERRORS = (os_packages.ScanError, sboms.SbomError, subprocess.TimeoutExpired, OSError)


@dataclass
class _Rematch:
    by_run: dict[str, _Analysis] = field(default_factory=dict)  # the scan run that collected -> its re-match
    rows: list[dict[str, Any]] = field(default_factory=list)


def _max_age(ctx: ServiceContext) -> timedelta:
    return timedelta(days=load_posture_config(ctx.home).config.data_sources.sbom_max_age_days)


def sbom_list(ctx: ServiceContext) -> dict[str, Any]:
    """Stored inventories: what each host's findings are re-matched from."""
    records, problems = sboms.all_records(ctx.home)
    now, limit = ctx.now(), _max_age(ctx)
    rows = [
        {
            **record.to_dict(),
            "age_days": round((now - record.collected_at).total_seconds() / 86400, 1),
            "rematchable": now - record.collected_at <= limit,
        }
        for record in records
    ]
    return {"inventories": rows, "problems": problems, "max_age_days": limit.days}


def _select(records: list[sboms.HostInventory], hosts: tuple[str, ...]) -> tuple[list[str], list[str]]:
    wanted = {h.lower() for h in hosts}
    chosen = [r for r in records if not wanted or r.host_id.lower() in wanted or r.host_name.lower() in wanted]
    found = {r.host_id.lower() for r in chosen} | {r.host_name.lower() for r in chosen}
    return [r.host_id for r in chosen], sorted(wanted - found)


def _match(binary: Path, tool: str, sbom: Path, record: sboms.HostInventory, ctx: ServiceContext) -> list[dict]:
    if tool == "trivy":
        report = os_packages.trivy_sbom_report(run_command, binary, sbom, ctx.home)
        return os_packages.trivy_observations(report, record.host_id)
    report = os_packages.grype_report(run_command, binary, f"sbom:{sbom}", ctx.home)
    return os_packages.grype_observations(report, record.host_id)


def _caveats(record: sboms.HostInventory, tools: list[str]) -> list[str]:
    if not record.complete:
        return ["the stored scan was partial: nothing is retired"]
    return [
        f"{t}: re-match not proven exact for {record.os}: nothing is retired" for t in tools if not record.exact.get(t)
    ]


def _rematch_host(
    ctx: ServiceContext, host_id: str, binaries: dict[str, Path], limit: timedelta, scratch: Path, work: _Rematch
) -> None:
    try:
        record, copies = sboms.snapshot(ctx.home, host_id, (*binaries, "applications"), scratch)
    except _ERRORS as exc:
        work.rows.append({"host": host_id, "status": "failed", "detail": _reason(exc)})
        return
    age = ctx.now() - record.collected_at
    if age > limit:
        detail = f"inventory is {age.days} days old (limit {limit.days}): scan the host again"
        work.rows.append({"host": record.host_name, "status": "stale_inventory", "detail": detail})
        return
    analysis = work.by_run.setdefault(record.run_id, _Analysis(observed_at=record.collected_at))
    counts, problems = {}, _caveats(record, list(binaries))
    for tool, binary in binaries.items():
        copy = copies[tool]
        try:
            if isinstance(copy, str):
                raise sboms.SbomError(copy)
            observed = _match(binary, tool, copy, record, ctx)
        except _ERRORS as exc:
            problems.append(_reason(exc))
            continue
        analysis.observations[tool] += observed
        analysis.covered[tool].append((record.host_id, record.host_name, record.retires(tool)))
        counts[tool] = len(observed)
    problems += _rematch_applications(ctx, record, binaries, copies.get("applications"), analysis)
    retiring = all(record.retires(tool) for tool in binaries)
    status = "rematched" if len(counts) == len(binaries) and retiring else ("partial" if counts else "failed")
    work.rows.append(
        {"host": record.host_name, "status": status, "detail": "; ".join(problems) or None, "findings": counts}
    )


def _rematch_applications(
    ctx: ServiceContext, record: sboms.HostInventory, binaries: dict[str, Path], copy: Path | str | None, analysis: Any
) -> list[str]:
    """The stored full inventory (beyond OS packages), matched again: its own layer and coverage."""
    if not isinstance(copy, Path):
        # never inventoried (no Syft): the OS re-match stands alone; a damaged copy is said
        return [f"inventory: {copy}"] if isinstance(copy, str) and "applications" in record.files else []
    try:
        found = applications.read(copy.read_bytes()[: applications.MAX_INVENTORY_BYTES + 1])
    except (os_packages.ScanError, OSError) as exc:
        return [f"inventory: {exc}"]
    observed, problems = app_inventory.match(binaries, tuple(binaries), found, copy, record.host_id, ctx.home)
    for tool, found_by_tool in observed.items():
        analysis.observations[tool] += found_by_tool
        complete = record.applications_complete and not problems
        analysis.covered[tool].append((record.host_id, record.host_name, complete, applications.LAYER))
    return problems


def _merge(results: list[dict[str, Any]]) -> dict[str, Any]:
    """One summary per scanner across the per-run batches."""
    merged: dict[str, Any] = {}
    for result in results:
        for tool, row in result.items():
            entry = merged.setdefault(tool, {"status": "ingested", "counts": {}, "warning": None, "batches": 0})
            entry["batches"] += 1
            for key, value in row["counts"].items():
                entry["counts"][key] = entry["counts"].get(key, 0) + value
            if row["status"] in ("failed", "partial"):  # partial: one of a scanner's application batches failed
                entry["status"] = (
                    "partial" if entry["batches"] > 1 or len(results) > 1 or row["status"] == "partial" else "failed"
                )
            entry["warning"] = "; ".join(w for w in (entry["warning"], row["warning"]) if w) or None
    return merged


def _ingest_all(ctx: ServiceContext, work: _Rematch, scanners: tuple[str, ...], actor: str) -> tuple[dict, list[str]]:
    runs, results = [], []
    for analysis in work.by_run.values():
        run_id = _new_run_id(ctx)
        runs.append(run_id)
        results.append(_ingest(ctx, run_id, analysis, scanners, actor, LABEL))
    return _merge(results), runs


def _lifecycle(ctx: ServiceContext, chosen: list[str], actor: str) -> dict[str, Any]:
    """OS end-of-life status of the chosen hosts (dates pass without a new login), whatever the
    CVE matching did: it needs only the OS from an inventory young enough to still describe it."""
    from src.posture.lifecycle import evaluate

    limit, wanted = _max_age(ctx), set(chosen)
    records = [r for r in sboms.all_records(ctx.home)[0] if r.host_id in wanted and ctx.now() - r.collected_at <= limit]
    return evaluate(ctx, records, actor, f"{LABEL} (lifecycle)") if records else {}


def _brief(lifecycle: dict[str, Any]) -> str:
    hosts = ", ".join(f"{name} {status}" for name, status in sorted(lifecycle.get("hosts", {}).items()))
    return f"{lifecycle.get('status', 'nothing to assess')}" + (f": {hosts}" if hosts else "")


def rematch(
    ctx: ServiceContext, actor: str, hosts: tuple[str, ...] = (), scanners: tuple[str, ...] = SCANNER_TOOLS
) -> dict[str, Any]:
    """Re-match stored inventories (all, or the named hosts) and ingest the findings."""
    records, problems = sboms.all_records(ctx.home)
    chosen, unknown = _select(records, hosts)
    try:
        _vulndb(ctx).require_fresh(run_command, ctx.now(), scanners)
    except DataError as exc:  # no CVE matching today; end-of-life dates still pass
        lifecycle = _lifecycle(ctx, chosen, actor)
        raise DataError(f"{exc} (end-of-life status evaluated anyway: {_brief(lifecycle)})", exc.refreshed) from exc
    work = _Rematch()
    if chosen:
        store = ToolStore(ctx.home, active_lock(ctx), load_posture_config(ctx.home).config.tool_store)
        limit = _max_age(ctx)
        with tempfile.TemporaryDirectory(prefix="posture-rematch-") as scratch:
            binaries = {tool: store.materialize(tool, ensure_private_dir(Path(scratch) / tool)) for tool in scanners}
            copies = ensure_private_dir(Path(scratch) / "sboms")
            for host_id in chosen:
                _rematch_host(ctx, host_id, binaries, limit, copies, work)
    work.rows += [
        {"host": name, "status": "not_found", "detail": "no stored inventory: scan the host"} for name in unknown
    ]
    ingested, runs = _ingest_all(ctx, work, scanners, actor)
    lifecycle = _lifecycle(ctx, chosen, actor)
    covered = _Analysis()
    for analysis in work.by_run.values():
        for tool in scanners:
            covered.covered[tool] += analysis.covered[tool]
    return {
        "run_id": ", ".join(runs) or "-",
        "scanners": list(scanners),
        "results": sorted(work.rows, key=lambda r: r["host"]),
        "ingested": ingested,
        "standing": _standing(ctx, covered) if ingested else {},
        "lifecycle": lifecycle,
        "store": _store_sync(ctx, actor) if ingested else {"status": "nothing to send"},
        "problems": problems,
    }

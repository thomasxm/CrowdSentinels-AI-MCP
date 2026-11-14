"""The Windows half of `posture scan --layer os_packages` (plan §7.2), read-only on the host.

collect_windows_os.yml (scan identity, PSRP or OpenSSH) reads the OS identity and installed
software from the registry; src/posture/scanners/windows_os.py maps the identity to a Microsoft
product and finds the security fixes its build lacks in the `msrc` feed (Microsoft's security
updates, src/posture/enrich/msrc.py). Findings come from the scanner `msrc`, layer `os_patches`.
A scan refuses missing or stale Microsoft data, as Linux scans refuse stale Trivy/Grype data.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.enrich.feeds import Feeds, db_path
from src.posture.inventory.models import Host
from src.posture.scanners import windows_os
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch

PLAYBOOK = "collect_windows_os.yml"
SCANNER = "msrc"
REFRESH_HINT = "`crowdsentinel posture data refresh --feed msrc`"


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": "os_packages", "status": status, "detail": detail,
            "findings": {"os_patches": count} if count else {}}  # fmt: skip


def _feed_problem(ctx: ServiceContext) -> tuple[str | None, str]:
    """(why the Microsoft data cannot be used, or None; the data's date as the scanner version)."""
    config = load_posture_config(ctx.home).config
    status = next(s for s in Feeds(ctx.home, config.data_sources.feeds).status() if s.feed == SCANNER)
    if status.built is None:
        return f"no Microsoft security update data: {REFRESH_HINT}", "unknown"
    if not status.fresh(ctx.now()):
        return f"Microsoft security update data older than {status.max_age}: {REFRESH_HINT}", "unknown"
    return None, status.built.date().isoformat()


def _assess(db: Any, host: Host, inventory: dict[str, Any]) -> tuple[dict[str, Any], list, dict | None]:
    product = windows_os.map_product(inventory)
    floor = windows_os.coverage_floor(db, product, inventory["build"]) if product else None
    if product is None or floor is None:
        named = product or f"{inventory['product_name']} {inventory['display_version']} {inventory['architecture']}"
        detail = f"{named} build {inventory['build']}.{inventory['ubr']}: no Microsoft security update data for it"
        return _row(host, "not_run", detail), [], None
    lowest, oldest, prefix = floor
    version = f"{prefix}.{inventory['build']}.{inventory['ubr']}"
    fixes = windows_os.missing_fixes(db, product, inventory["build"], inventory["ubr"])
    found = windows_os.findings(host.host_id, product, version, fixes)
    kbs = sorted({f["kb"] for f in fixes}, key=int)
    remedy = f"; latest needed update KB{kbs[-1]}" if kbs else ""
    complete = inventory["ubr"] >= lowest
    note = "" if complete else (f"; partial: the host predates the data's oldest release ({oldest}), so older "
                                "missing fixes are not listed and none are retired")  # fmt: skip
    detail = (
        f"{product} {version}: {len(found)} CVEs without their fix{remedy}; {len(inventory['apps'])} applications{note}"
    )
    coverage = {
        "host_id": host.host_id,
        "host_name": host.fqdn or host.name,
        "layer": windows_os.LAYER,
        "complete": complete,
    }
    return _row(host, "scanned" if complete else "partial", detail, len(found)), found, coverage


def _judge(db: Any, host: Host, outputs: dict[str, Any]) -> tuple[dict[str, Any], list, dict | None]:
    """One host; whatever it sent, a row and never an exception that would stop the other hosts."""
    try:
        inventory = windows_os.parse_inventory(str((outputs.get("windows") or {}).get("stdout") or ""))
    except windows_os.WindowsInventoryError as exc:
        return _row(host, "failed", str(exc)), [], None
    try:
        return _assess(db, host, inventory)
    except (sqlite3.Error, ValueError, TypeError, KeyError) as exc:
        return _row(host, "failed", f"matching failed ({type(exc).__name__}): refresh the msrc feed"), [], None


def scan_windows(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the Windows hosts of os_packages."""
    problem, version = _feed_problem(ctx)
    if problem:
        return {"status": "not_run"}, problem, [_row(h, "not_run", problem) for h in hosts], {}
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, {})
    rows = [{**r.to_dict(), "layer": "os_packages"} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    findings, coverage = [], []
    reached = [h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}]
    try:
        with closing(windows_os.open_feed(db_path(ctx.home, SCANNER))) as db:
            for host in reached:
                row, found, covered = _judge(db, host, outcome.outputs.get(host.name, {}))
                rows.append(row)
                findings += found
                coverage += [covered] if covered else []
    except sqlite3.Error as exc:  # the feed itself is unreadable: every reached host says so
        names = {h.name for h in reached}
        rows = [r for r in rows if r["host"] not in names] + [
            _row(h, "failed", f"msrc data unreadable: {exc}") for h in reached
        ]
        return outcome.summary(), f"msrc data unreadable ({exc}): {REFRESH_HINT}", rows, {}
    if not coverage:
        return outcome.summary(), warning, rows, {}
    batch = {"batch_version": 1, "run_id": f"{outcome.run_id}-msrc", "scanner": {"name": SCANNER, "version": version},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {outcome.run_id} (msrc)",
                           actor, sync=False)  # fmt: skip
        ingested = {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        ingested = {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}
    return outcome.summary(), warning, rows, ingested

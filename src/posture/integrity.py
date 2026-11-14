"""The integrity and hardening layers of `posture scan` (plan §6.2, §6.3, §15.4).

collect_integrity.yml runs fixed read-only commands on the hosts a scan selected (same selection,
scope pin, ledger and run record as the OS package layer); src/posture/scanners/integrity.py turns
their output into findings, ingested as one batch from the scanner `posture-integrity`. A host
where a collector did not report is covered partially, so nothing is retired on its account.
"""

from __future__ import annotations

import json
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.findings.store import Filters, FindingsStore
from src.posture.inventory.models import Host
from src.posture.scanners import integrity
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch
from src.version import __version__

PLAYBOOK = "collect_integrity.yml"
SCANNER = "posture-integrity"
COLLECT_TIMEOUT = 480  # seconds per command (find over a large root, rpm -Va); below the run's idle timeout
LAYERS = (integrity.INTEGRITY, integrity.HARDENING)


def _held(ctx: ServiceContext, host: Host) -> set[str]:
    """Paths of the host's active integrity and hardening findings (what a scan must not retire
    without having been able to look)."""
    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        return set()
    tenant = load_posture_config(ctx.home).config.tenant
    page = store.query(tenant, Filters(hosts=(host.host_id,), layers=LAYERS, limit=500))
    return {str((f.get("package") or {}).get("path") or "") for f in page["findings"]} - {""}


def _row(host: Host, found: list[dict[str, Any]], missing: list[str]) -> dict[str, Any]:
    counts = {layer: sum(1 for f in found if f["layer"] == layer) for layer in LAYERS}
    detail = f"covered partially, nothing retired: {'; '.join(missing)}" if missing else None
    return {
        "host": host.name,
        "layer": "integrity",
        "status": "partial" if missing else "scanned",
        "detail": detail,
        "findings": counts,
    }


def scan_integrity(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the integrity and hardening layers."""
    extravars = {"posture_collect_timeout": COLLECT_TIMEOUT, "posture_collect_max_paths": integrity.MAX_PATHS}
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars)
    rows = [{**r.to_dict(), "layer": "integrity"} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    reached = {r.host for r in outcome.hosts if r.status == "ok"}
    findings, coverage = [], []
    for host in hosts:
        if host.name not in reached:
            continue
        found, missing = integrity.observations(host.host_id, outcome.outputs.get(host.name, {}), _held(ctx, host))
        findings += found
        coverage += [
            {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": layer, "complete": not missing}
            for layer in LAYERS
        ]
        rows.append(_row(host, found, missing))
    if not coverage:
        return outcome.summary(), warning, rows, {}
    batch = {
        "batch_version": 1,
        "run_id": f"{outcome.run_id}-integrity",
        "scanner": {"name": SCANNER, "version": __version__},
        "observed_at": ctx.now().isoformat(),
        "coverage": coverage,
        "findings": findings,
    }
    content = json.dumps(batch, sort_keys=True).encode()
    try:
        row = ingest_batch(ctx, content, f"posture scan {outcome.run_id} (integrity)", actor, sync=False)
        ingested = {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}
    except PostureError as exc:
        ingested = {"status": "failed", "counts": {}, "warning": str(exc)}
    return outcome.summary(), warning, rows, {SCANNER: ingested}

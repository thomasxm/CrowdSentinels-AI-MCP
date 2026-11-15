"""The `systemd` layer of `posture scan`: service sandboxing (plan §6.3), read-only on the host.

collect_systemd.yml (scan identity) runs the host's own `systemd-analyze security --json=short`
and lists running services; src/posture/scanners/systemd.py turns running units at UNSAFE or
worse into findings (scanner `systemd-analyze`, layer `hardening`). Coverage is complete when both
commands succeeded, nothing was cut and every unit entry was usable: then a unit later confined or
stopped retires its finding; otherwise the host is partial and nothing is retired. A host
without systemd (or one older than 250, without `--json`) is reported, not guessed at.
"""

from __future__ import annotations

import json
from typing import Any

from src.posture.inventory.models import Host
from src.posture.scanners import systemd
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch

PLAYBOOK = "collect_systemd.yml"
SCANNER = "systemd-analyze"


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": "systemd", "status": status, "detail": detail,
            "findings": {"hardening": count} if count else {}}  # fmt: skip


def _judge(host: Host, outputs: dict[str, Any]) -> tuple[dict[str, Any], list, dict | None, str | None]:
    """(row, findings, coverage or None, systemd version)."""
    security = outputs.get("security") or {}
    table = outputs.get("security_table") or {}  # systemd < 250: no --json, the table instead
    version = systemd.version(str((outputs.get("version") or {}).get("stdout") or ""))
    if security.get("rc") != 0 and table.get("rc") != 0:
        reason = " ".join(str(security.get("stderr") or "no output").split())[:200]
        return _row(host, "failed", f"systemd-analyze security failed: {reason}"), [], None, version
    try:
        if security.get("rc") == 0:
            analysed, dropped = systemd.units(str(security.get("stdout") or ""))
        else:
            analysed, dropped = systemd.units_table(str(table.get("stdout") or ""))
            security = table
    except systemd.SystemdError as exc:
        return _row(host, "failed", str(exc)), [], None, version
    running = outputs.get("running") or {}
    active, unlisted = systemd.running(str(running.get("stdout") or ""))
    found = systemd.findings(host.host_id, analysed, active)
    gaps = [why for why, missing in (
        ("the running services could not be listed", running.get("rc") != 0),
        ("output was cut", bool(security.get("truncated") or running.get("truncated"))),
        (f"{dropped + unlisted} unit entries were not usable", dropped + unlisted > 0),
    ) if missing]  # fmt: skip
    note = f"; partial: {'; '.join(gaps)}" if gaps else ""
    detail = f"{len(analysed)} services scored, {len(active)} running, {len(found)} running at UNSAFE or worse{note}"
    coverage = {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": "hardening",
                "complete": not gaps}  # fmt: skip
    return _row(host, "partial" if gaps else "scanned", detail, len(found)), found, coverage, version


def _version(versions: set[str]) -> str:
    """One scanner version per batch: the hosts' systemd if they agree, else `mixed`."""
    return next(iter(versions)) if len(versions) == 1 else ("mixed" if versions else "unknown")


def scan_systemd(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the systemd layer."""
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, {})
    rows = [{**r.to_dict(), "layer": "systemd"} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    findings, coverage, versions = [], [], set()
    for host in (h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}):
        row, found, covered, version = _judge(host, outcome.outputs.get(host.name, {}))
        rows.append(row)
        findings += found
        coverage += [covered] if covered else []
        versions |= {version} if version else set()
    if not coverage:
        return outcome.summary(), warning, rows, {}
    batch = {"batch_version": 1, "run_id": f"{outcome.run_id}-systemd",
             "scanner": {"name": SCANNER, "version": _version(versions)},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {outcome.run_id} (systemd)",
                           actor, sync=False)  # fmt: skip
        ingested = {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        ingested = {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}
    return outcome.summary(), warning, rows, ingested

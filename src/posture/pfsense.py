"""`posture scan --layer config` on hosts declared FreeBSD (`posture_platform: freebsd`): on those
that are pfSense, its configuration judged from the facts the host's own PHP reads
(collect_pfsense_config.yml; the rules are in src/posture/scanners/pfsense.py). Findings: scanner
`pfsense`, layer `config`. A FreeBSD host that is not pfSense says so (not run). The configuration
is root's on a stock pfSense: a scan identity that may not read it gets a row saying so.
"""

from __future__ import annotations

import json
from typing import Any

from src.posture.inventory.models import Host
from src.posture.scanners import pfsense
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch
from src.version import __version__

PLAYBOOK = "collect_pfsense_config.yml"
SCANNER = "pfsense"
_REASONS = {
    "not pfsense": "not a pfSense host (its /etc/platform does not say pfSense)",
    "unreadable": "the scan identity may not read /cf/conf/config.xml",
    "unparsable": "/cf/conf/config.xml is not XML posture can read",
    "no simplexml": "the host's PHP has no SimpleXML",
    "unencodable": "the reader could not write its answer",
}


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": pfsense.LAYER, "status": status, "detail": detail,
            "findings": {pfsense.LAYER: count} if count else {}}  # fmt: skip


def _judged(host: Host, outputs: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]], dict | None]:
    answer = outputs.get("pfsense") or {}
    try:
        if answer.get("truncated"):
            raise pfsense.PfsenseError("the host's answer is larger than posture reads")
        facts = pfsense.parse(str(answer.get("stdout") or ""))
    except pfsense.PfsenseError as exc:
        reason = _REASONS.get(str(exc), str(exc))
        return _row(host, "not_run" if str(exc) == "not pfsense" else "failed", reason), [], None
    try:
        found, limits = pfsense.judge(host.host_id, facts), pfsense.limits(facts)
    except (TypeError, ValueError, AttributeError, KeyError, RecursionError):  # facts not in the reader's form
        return _row(host, "failed", "the host's answer is not in the reader's form"), [], None
    version = str(facts.get("version") or "unknown version")[:64]
    detail = (f"pfSense {version}: {len(found)} findings from {pfsense.rule_count(facts)} filter rules and the "
              "system settings" + "".join(f"; {limit}" for limit in limits))  # fmt: skip
    coverage = {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": pfsense.LAYER,
                "complete": not limits}  # fmt: skip
    return _row(host, "scanned", detail, len(found)), found, coverage


def scan_pfsense_config(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the FreeBSD hosts of `config`."""
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor)
    rows = [{**r.to_dict(), "layer": pfsense.LAYER} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    reached = {r.host for r in outcome.hosts if r.status == "ok"}
    findings, coverage = [], []
    for host in (h for h in hosts if h.name in reached):
        row, found, covered = _judged(host, outcome.outputs.get(host.name, {}))
        rows.append(row)
        findings += found
        coverage += [covered] if covered else []
    if not coverage:
        return outcome.summary(), warning, rows, {}
    batch = {"batch_version": 1, "run_id": f"{outcome.run_id}-{SCANNER}", "scanner": {"name": SCANNER, "version": __version__},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {outcome.run_id} ({SCANNER})",
                           actor, sync=False)  # fmt: skip
        ingested = {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        ingested = {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}
    return outcome.summary(), warning, rows, ingested

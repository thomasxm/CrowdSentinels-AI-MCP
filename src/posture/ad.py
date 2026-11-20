"""The `ad` layer of `posture scan` (plan P6): Active Directory posture read over LDAP from a
domain-joined Windows host as its scan identity (collect_windows_ad.yml), evaluated on the
controller (src/posture/scanners/ad.py). Findings belong to the domain (host id `ad:<domain>`,
layer `active_directory`, scanner `posture-ad`). Only hosts whose inventory names the domain they
may speak for (`posture_ad_domain`) are asked, and only an answer for exactly that domain is used:
a host cannot file findings under, or retire findings of, a domain the inventory did not give it.
Several hosts of one domain: the first complete answer counts (a partial one only when no complete
one came), the others say so. The scan identity must be a domain account (a local account cannot
read the directory).
Remediation for AD is guidance only: posture never writes to the directory.
"""

from __future__ import annotations

import json
from typing import Any

from src.posture.inventory.models import Host
from src.posture.scanners import ad
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch

PLAYBOOK = "collect_windows_ad.yml"
SCANNER = "posture-ad"


def _row(host: Host, status: str, detail: str, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": "ad", "status": status, "detail": detail,
            "findings": {ad.LAYER: count} if count else {}}  # fmt: skip


def _read(host: Host, outputs: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """(the parsed answer or None, a row when there is nothing to judge)."""
    collected = outputs.get("ad") or {}
    if collected.get("truncated"):
        return None, _row(host, "failed", "the directory answer is larger than posture reads")
    try:
        data = ad.parse(str(collected.get("stdout") or ""))
    except (ad.AdDataError, ValueError, TypeError, AttributeError, ArithmeticError, RecursionError) as exc:
        return None, _row(host, "failed", f"the directory answer could not be read ({type(exc).__name__})")
    if not data["joined"]:
        return None, _row(host, "not_run", "not in a domain (or the scan identity is not a domain account)")
    if data["domain"] != host.ad_domain:
        return None, _row(host, "failed", f"the host answered for domain {data['domain']}, the inventory gives it "
                                          f"{host.ad_domain}: not used")  # fmt: skip
    return data, None


def scan_ad(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the Windows hosts of `ad`."""
    unnamed = [_row(h, "not_run", "no posture_ad_domain in the inventory: the domain this host may speak for")
               for h in hosts if not h.ad_domain]  # fmt: skip
    hosts = tuple(h for h in hosts if h.ad_domain)
    if not hosts:
        return {"status": "not_run"}, None, unnamed, {}
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, {})
    rows = unnamed + [{**r.to_dict(), "layer": "ad"} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    answers: dict[str, list[tuple[Host, dict[str, Any]]]] = {}
    for host in (h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}):
        data, refused = _read(host, outcome.outputs.get(host.name, {}))
        if refused is not None or data is None:
            rows += [refused] if refused else []
            continue
        answers.setdefault(data["domain"], []).append((host, data))
    findings, coverage = [], []
    now = ctx.now()
    for domain, candidates in answers.items():
        host, data = next(((h, d) for h, d in candidates if not d["partial"]), candidates[0])  # complete first
        rows += [_row(other, "scanned", f"domain {domain}: read via {host.name}") for other, _ in candidates
                 if other is not host]  # fmt: skip
        found = ad.findings(data, now)
        findings += found
        complete = not data["partial"]
        coverage.append({"host_id": ad.host_id(domain), "host_name": f"{domain} (Active Directory)", "layer": ad.LAYER,
                         "complete": complete})  # fmt: skip
        note = (
            ""
            if complete
            else (
                "; partial: a list was cut short or missing, a value could not be read, the AD CS "
                "read failed, or the domain SID was not read (nothing retires)"
            )
        )
        templates = len(data["adcs"]["published"]) if data["adcs"]["present"] else 0
        detail = (f"domain {domain} (as ad:{domain}): {len(found)} findings from {len(data['users'])} accounts, "
                  f"{len(data['computers'])} delegating computers and {templates} published certificate templates "
                  f"examined{note}")  # fmt: skip
        rows.append(_row(host, "scanned" if complete else "partial", detail, len(found)))
    if not coverage:
        return outcome.summary(), warning, rows, {}
    batch = {"batch_version": 1, "run_id": f"{outcome.run_id}-{SCANNER}", "scanner": {"name": SCANNER, "version": "1"},
             "observed_at": now.isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {outcome.run_id} (ad)",
                           actor, sync=False)  # fmt: skip
        ingested = {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        ingested = {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}
    return outcome.summary(), warning, rows, ingested

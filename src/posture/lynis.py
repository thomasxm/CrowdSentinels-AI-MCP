"""The `lynis` layer of `posture scan`: a Lynis audit, unprivileged on the host.

collect_lynis.yml runs posture's pinned Lynis from a private temporary directory on the host
(removed afterwards) as the scan identity, in full when that identity is root (otherwise
`--pentest`, the unprivileged tests), and fetches its report;
src/posture/scanners/lynis.py turns warnings and suggestions into findings (scanner `lynis`, layer
`hardening`). The archive is the content pack's verified bytes, passed as a run input. Coverage is
complete when Lynis finished its report. A root run's findings are ruleset `lynis-root`: a run
without root carries them forward as still present (a test it runs may still see nothing without
root: sshd -T prints nothing to an ordinary account), with those of tests it did not run (the
report's `tests_executed`), and closes the rest; it is partial when its report does not say which
tests ran.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.findings.store import ACTIVE_STATES, Filters, FindingsStore
from src.posture.inventory.models import Host
from src.posture.regular import SAFE_READ, fdopen_regular
from src.posture.scanners import lynis
from src.posture.service import PostureError, ServiceContext, _recorded_run, content_store, ingest_batch

PLAYBOOK = "collect_lynis.yml"
SCANNER = "lynis"


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": "lynis", "status": status, "detail": detail,
            "findings": {"hardening": count} if count else {}}  # fmt: skip


def _report(collected: Path, host: Host, outputs: dict[str, Any]) -> bytes | None:
    fetch = outputs.get("fetch")
    if not fetch or fetch.get("failed") or fetch.get("skipped"):
        return None
    try:
        fd = os.open(collected / host.name / "report.dat", SAFE_READ)
    except OSError:
        return None
    opened = fdopen_regular(fd)
    if opened is None:
        return None
    with opened[0] as handle:
        return handle.read(lynis.MAX_REPORT_BYTES + 1)


def _held(ctx: ServiceContext, host: Host) -> list[dict[str, Any]]:
    """The host's active Lynis findings (every page)."""
    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        return []
    tenant = load_posture_config(ctx.home).config.tenant
    held: list[dict[str, Any]] = []
    offset = 0
    while True:
        page = store.query(tenant, Filters(hosts=(host.host_id,), layers=(lynis.LAYER,), scanner=SCANNER,
                                           states=ACTIVE_STATES, limit=500, offset=offset))  # fmt: skip
        held += page["findings"]
        offset += page["returned"]
        if not page["returned"] or offset >= page["total"]:
            return held


CARRIED = " (kept: only a root run may close it)"


def _stored(finding: dict[str, Any], key: str) -> str:
    """A stored finding's untrusted text (`title`, `advice`): the store keeps it under posture.untrusted."""
    untrusted = (finding.get("posture") or {}).get("untrusted") or finding.get("untrusted") or {}
    return str(untrusted.get(key) or finding.get(key) or "")


def _sticky(found: list[dict[str, Any]], held: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A root run's finding that a run without root sees again becomes that run's only when it reports
    exactly what the root run did (its title carries the details): one test may report objects only
    root can check beside ones anyone can (FILE-7524's permissions, KRNL-6000's sysctl keys), and a
    run without root that sees fewer must never be the one to close it."""
    rooted = {str((f.get("rule") or {}).get("id")): _stored(f, "title").removesuffix(CARRIED)
              for f in held if (f.get("rule") or {}).get("ruleset") == lynis.ROOT_RULESET}  # fmt: skip
    # a finding that stays a root run's keeps the root run's title: the next comparison is against
    # what root saw, never against what a run without root saw last time
    return [{**f, "rule": {**f["rule"], "ruleset": lynis.ROOT_RULESET}, "title": rooted[f["rule"]["id"]] or f.get("title")}
            if f["rule"]["id"] in rooted and rooted[f["rule"]["id"]] != f.get("title") else f for f in found]  # fmt: skip


def _carried(host: Host, held: list[dict[str, Any]], executed: frozenset[str], seen: set[str]) -> list[dict[str, Any]]:
    """The active findings a run without root cannot judge, carried forward as still present: those a
    root run raised (a test it runs may still see nothing without root: sshd -T prints nothing to an
    ordinary account) and those of a test it did not run. The rest close as usual."""
    carried = []
    for finding in held:
        rule = finding.get("rule") or {}
        rule_id = str(rule.get("id") or "")
        test = rule_id.removeprefix("lynis.").split(":")[0]
        if not rule_id or rule_id in seen or (rule.get("ruleset") != lynis.ROOT_RULESET and test in executed):
            continue
        title = (_stored(finding, "title") or str(rule.get("name") or rule_id)).removesuffix(CARRIED)
        advice = _stored(finding, "advice")
        carried.append({"host_id": host.host_id, "layer": lynis.LAYER, "confidence": "medium",
                        "rule": {k: rule[k] for k in ("id", "name", "ruleset", "severity", "reference") if k in rule},
                        **({"advice": str(advice)[:200]} if advice else {}),
                        "title": title[: 300 - len(CARRIED)] + CARRIED})  # fmt: skip
    return carried


def _judge(host: Host, outputs: dict[str, Any], collected: Path,
           held: list[dict[str, Any]] | None = None) -> tuple[dict, list, dict | None, str | None]:  # fmt: skip
    """`held`: the host's active Lynis findings (a run without root carries forward what it cannot judge)."""
    data = _report(collected, host, outputs)
    if data is None:
        audit = outputs.get("audit") or {}
        reason = " ".join(str(audit.get("stderr") or audit.get("msg") or "no report").split())[-200:]
        return _row(host, "failed", f"no Lynis report: {reason}"), [], None, None
    try:
        report = lynis.parse(data)
    except lynis.LynisError as exc:
        return _row(host, "failed", str(exc)), [], None, None
    full = str((outputs.get("uid") or {}).get("stdout") or "").strip() == "0"  # root: every test, not --pentest
    found = lynis.findings(host.host_id, report["items"], root=full)
    warnings = sum(1 for item in report["items"] if item["kind"] == "warning")
    index = f", hardening index {report['hardening_index']}" if report["hardening_index"] is not None else ""
    if not full:
        found = _sticky(found, held or [])
    carried = (
        [] if full else _carried(host, held or [], report["executed"] or frozenset(), {f["rule"]["id"] for f in found})
    )
    complete = report["finished"] and (full or report["executed"] is not None)
    note = ("" if report["finished"] else "; partial: Lynis did not finish its report") + (
        "" if full or not report["finished"] else
        "; partial: run without root (--pentest) and the report does not say which tests ran" if report["executed"] is None else
        f"; run without root (--pentest): {len(carried)} findings only a root run may close kept open" if carried else ""
    )  # fmt: skip
    detail = f"{warnings} warnings, {len(found) - warnings} suggestions{index}{note}"
    found = found + carried
    coverage = {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": "hardening",
                "complete": complete}  # fmt: skip
    return (
        _row(host, "scanned" if complete else "partial", detail, len(found)),
        found,
        coverage,
        report["version"],
    )


def scan_lynis(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the lynis layer."""
    store = content_store(ctx)
    try:
        archive = store.archive_bytes(SCANNER)
    except PostureError as exc:
        return {"status": "not_run"}, None, [_row(h, "not_run", str(exc)) for h in hosts], {}
    pack = store.lock.content[SCANNER]
    extravars = {"posture_collect_max_bytes": lynis.MAX_REPORT_BYTES, "posture_collect_lynis_root": pack.root}
    outcome, warning = _recorded_run(
        ctx, selection, PLAYBOOK, hosts, actor, extravars, inputs={"lynis.tar.gz": archive}
    )
    collected = ctx.home.runs_dir / outcome.run_id / "collected"
    rows = [{**r.to_dict(), "layer": "lynis"} for r in outcome.hosts if r.status != "ok"]
    try:
        if outcome.status == "scope_violation" or outcome.unexpected_hosts:
            return (
                outcome.summary(),
                "the run touched hosts outside the selection: nothing it collected is used",
                rows,
                {},
            )
        findings, coverage = [], []
        for host in (h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}):
            row, found, covered, _ = _judge(host, outcome.outputs.get(host.name, {}), collected, _held(ctx, host))
            rows.append(row)
            findings += found
            coverage += [covered] if covered else []
    finally:
        shutil.rmtree(collected, ignore_errors=True)
    if not coverage:
        return outcome.summary(), warning, rows, {}
    batch = {"batch_version": 1, "run_id": f"{outcome.run_id}-lynis", "scanner": {"name": SCANNER, "version": pack.version},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {outcome.run_id} (lynis)",
                           actor, sync=False)  # fmt: skip
        ingested = {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        ingested = {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}
    return outcome.summary(), warning, rows, ingested

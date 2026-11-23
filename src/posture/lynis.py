"""The `lynis` layer of `posture scan`: a Lynis audit, unprivileged on the host.

collect_lynis.yml runs posture's pinned Lynis from a private temporary directory on the host
(removed afterwards) as the scan identity, in full when that identity is root (otherwise
`--pentest`, the unprivileged tests), and fetches its report;
src/posture/scanners/lynis.py turns warnings and suggestions into findings (scanner `lynis`, layer
`hardening`). The archive is the content pack's verified bytes, passed as a run input. Coverage is
complete when Lynis finished its report as root. A run without root is complete only when no active
Lynis finding of the host was raised by a root run (kept in the state folder) and each is from a
test it ran (the report's `tests_executed`): a test it runs may still see nothing without root
(sshd -T prints nothing to an ordinary account), so a root run's finding closes only from a root
run.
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
from src.posture.setup.files import atomic_write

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


ROOT_FILE = "lynis-root-findings.json"  # {host_id: [rule ids a root run raised and still sees]}


def _held(ctx: ServiceContext, host: Host) -> frozenset[str]:
    """The rule ids of the host's active Lynis findings (every page)."""
    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        return frozenset()
    tenant = load_posture_config(ctx.home).config.tenant
    held: set[str] = set()
    offset = 0
    while True:
        page = store.query(tenant, Filters(hosts=(host.host_id,), layers=(lynis.LAYER,), scanner=SCANNER,
                                           states=ACTIVE_STATES, limit=500, offset=offset))  # fmt: skip
        held |= {str((f.get("rule") or {}).get("id") or "") for f in page["findings"]}
        offset += page["returned"]
        if not page["returned"] or offset >= page["total"]:
            return frozenset(held - {""})


def _root_raised(ctx: ServiceContext) -> dict[str, list[str]]:
    """{host_id: the rule ids its last finished root run reported}: a run without root never closes
    one (a test it runs may still see nothing without root: sshd -T prints nothing to an ordinary
    account, so SSH-7408 runs and finds no setting)."""
    try:
        data = json.loads((ctx.home.state_dir / ROOT_FILE).read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): [str(r) for r in v] for k, v in data.items() if isinstance(v, list)}


def _remember_root(ctx: ServiceContext, raised: dict[str, list[str]]) -> None:
    if raised:
        atomic_write(
            ctx.home.state_dir / ROOT_FILE, json.dumps({**_root_raised(ctx), **raised}, sort_keys=True).encode()
        )


def _judge(host: Host, outputs: dict[str, Any], collected: Path, held: frozenset[str] = frozenset(),
           rooted: frozenset[str] = frozenset()) -> tuple[dict, list, dict | None, str | None]:  # fmt: skip
    """`held`: the rule ids of the host's active Lynis findings; `rooted`: those a root run raised."""
    data = _report(collected, host, outputs)
    if data is None:
        audit = outputs.get("audit") or {}
        reason = " ".join(str(audit.get("stderr") or audit.get("msg") or "no report").split())[-200:]
        return _row(host, "failed", f"no Lynis report: {reason}"), [], None, None
    try:
        report = lynis.parse(data)
    except lynis.LynisError as exc:
        return _row(host, "failed", str(exc)), [], None, None
    found = lynis.findings(host.host_id, report["items"])
    warnings = sum(1 for item in report["items"] if item["kind"] == "warning")
    index = f", hardening index {report['hardening_index']}" if report["hardening_index"] is not None else ""
    full = str((outputs.get("uid") or {}).get("stdout") or "").strip() == "0"  # root: every test, not --pentest
    executed = report["executed"] or frozenset()
    # without root: never a finding a root run raised, nor one of a test this run did not run
    kept = set() if full else {r for r in held if r in rooted or r.removeprefix("lynis.").split(":")[0] not in executed}
    complete = report["finished"] and (full or (report["executed"] is not None and not kept))
    note = ("" if report["finished"] else "; partial: Lynis did not finish its report") + (
        f"; partial: run without root (--pentest): {len(kept)} findings only a root run may close stay open"
        if report["finished"] and not full and (kept or report["executed"] is None)
        else ""
    )
    detail = f"{warnings} warnings, {len(found) - warnings} suggestions{index}{note}"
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
        rooted, raised = _root_raised(ctx), {}
        for host in (h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}):
            outputs = outcome.outputs.get(host.name, {})
            row, found, covered, _ = _judge(host, outputs, collected, _held(ctx, host),
                                            frozenset(rooted.get(host.host_id, ())))  # fmt: skip
            rows.append(row)
            findings += found
            coverage += [covered] if covered else []
            if covered and covered["complete"] and str((outputs.get("uid") or {}).get("stdout") or "").strip() == "0":
                raised[host.host_id] = sorted(f["rule"]["id"] for f in found)  # a finished root run: what it sees now
    finally:
        shutil.rmtree(collected, ignore_errors=True)
    if not coverage:
        return outcome.summary(), warning, rows, {}
    _remember_root(ctx, raised)
    batch = {"batch_version": 1, "run_id": f"{outcome.run_id}-lynis", "scanner": {"name": SCANNER, "version": pack.version},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {outcome.run_id} (lynis)",
                           actor, sync=False)  # fmt: skip
        ingested = {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        ingested = {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}
    return outcome.summary(), warning, rows, ingested

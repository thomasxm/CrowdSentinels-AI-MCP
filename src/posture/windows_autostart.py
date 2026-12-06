"""The Windows half of `posture scan --layer integrity`: everything Windows starts by itself, and
whether each program, library and script it starts is what it claims to be and only an
administrator may change it (src/posture/scanners/windows_autostart.py judges; the rules are listed
there).

Two runs, as the scan identity, both read-only: collect_windows_autostart.yml sends every entry
as registered (and the system folders' executables without a valid signature); the controller reads
each entry with Windows' own rules into the paths it starts, and collect_windows_files.yml reads
exactly those paths (each host its own list): signature, version resource, security descriptor.
Findings: scanner `windows-autostart`, layer `integrity`. A host is complete when every machine-wide
place the scan identity may read was read; what only an administrator may read (WMI subscriptions,
the task cache, a few keys and files) and what only another account may read (its own registry
while it is not logged on, its startup folder) are said in the row, not counted against the host.
On a host that names an audit identity (posture_audit_user) the same collector also runs as that
administrator (audit_windows_autostart.yml), and so do the file lookups for the paths its entries
start (audit_windows_files.yml): an administrator checks catalog signatures that a domain scan
account cannot on a domain controller, and reads files only administrators may. Its findings are
scanner `windows-autostart-admin`, which only such a run retires, and there every place counts.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.findings.store import Filters, FindingsStore
from src.posture.inventory.models import Host
from src.posture.scanners import windows_autostart as judge
from src.posture.scanners import windows_entries as entries
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch
from src.version import __version__

PLAYBOOK = "collect_windows_autostart.yml"
AUDIT_PLAYBOOK = "audit_windows_autostart.yml"  # the same collector as the host's audit identity
ADMIN_SCANNER = "windows-autostart-admin"  # its findings: only an audit run retires them
FILES_PLAYBOOK = "collect_windows_files.yml"
AUDIT_FILES_PLAYBOOK = "audit_windows_files.yml"  # the same lookups as the host's audit identity
SCANNER = "windows-autostart"
MAX_USER_GAPS = 3  # per-account notes shown in a row


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return {"host": host.name, "layer": "integrity", "status": status, "detail": detail,
            "findings": {judge.LAYER: count} if count else {}}  # fmt: skip


def _collected(host: Host, outputs: dict[str, Any]) -> entries.Collected | dict[str, Any]:
    """The host's entries, or the row saying why there are none."""
    answer = outputs.get("autostart") or {}
    if answer.get("truncated"):
        return _row(host, "failed", "the host's answer is larger than posture reads")
    try:
        return entries.parse(str(answer.get("stdout") or ""))
    except entries.EntriesError as exc:
        return _row(host, "failed", str(exc))
    except (TypeError, KeyError, AttributeError, RecursionError) as exc:
        return _row(host, "failed", f"the host's answer could not be read ({type(exc).__name__})")


def _audited(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, entries.Collected], dict[str, str], str | None]:
    """(collections read as each host's audit identity, a note per host where it could not be
    used, warning): only hosts that name one (an administrator reads every task, the WMI
    subscriptions and every loaded hive); used only when the account that ran is the one the
    inventory names and holds an elevated token."""
    from src.posture import windows_audit

    chosen = tuple(h for h in hosts if h.has_audit_identity)
    if not chosen:
        return {}, {}, None
    if windows_audit._in_container(ctx, selection):  # the password file is read by Ansible: not mounted there
        return {}, {h.name: "the audit identity is not used in the execution environment yet" for h in chosen}, None
    extravars = {"posture_collect_max_entries": entries.MAX_ENTRIES}
    outcome, warning = _recorded_run(ctx, selection, AUDIT_PLAYBOOK, chosen, actor, extravars, identity="audit")
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return {}, {}, "the audit run touched hosts outside the selection: nothing it read is used"
    status = {r.host: r.status for r in outcome.hosts}
    got: dict[str, entries.Collected] = {}
    notes: dict[str, str] = {}
    for host in chosen:
        if status.get(host.name) != "ok":
            notes[host.name] = f"the audit identity's run failed ({status.get(host.name, 'not run')})"
            continue
        collected = _collected(host, outcome.outputs.get(host.name, {}))
        if isinstance(collected, dict):
            notes[host.name] = f"the audit identity's answer: {collected['detail']}"
        elif not windows_audit._same_account(host.audit_user or "", collected.user):
            notes[host.name] = "the audit run was not the account the inventory names: nothing it read is used"
        elif not collected.elevated:
            notes[host.name] = f"{collected.user} has no elevated token here: nothing it read is used"
        else:
            got[host.name] = collected
    return got, notes, warning


def _lookups(
    ctx: ServiceContext,
    selection: Any,
    wanted: dict[str, list[str]],
    hosts: tuple[Host, ...],
    actor: str,
    audit: bool = False,
) -> tuple[dict[str, dict[str, Any]], str | None]:
    """({host: its file-lookup output}, warning) for every host that names paths; `audit`: as the
    host's audit identity (an administrator checks catalog signatures a domain scan account cannot
    on a domain controller, and reads files only administrators may), else as the scan identity. A
    host whose run failed is left out (its admin view is then partial: nothing it found retires)."""
    wanted = {name: paths for name, paths in wanted.items() if paths}
    if not wanted:
        return {}, None
    files = {name: f"paths-{n}.txt" for n, name in enumerate(sorted(wanted))}
    inputs = {files[name]: base64.b64encode(json.dumps({"p": paths}).encode()) for name, paths in wanted.items()}
    chosen = tuple(h for h in hosts if h.name in wanted)
    run, warning = _recorded_run(ctx, selection, AUDIT_FILES_PLAYBOOK if audit else FILES_PLAYBOOK, chosen, actor,
                                 {"posture_collect_paths": files}, identity="audit" if audit else "scan",
                                 inputs=inputs)  # fmt: skip
    if run.status == "scope_violation" or run.unexpected_hosts:
        return {}, "the file lookup touched hosts outside the selection: nothing it read is used"
    ok = {r.host for r in run.hosts if r.status == "ok"}
    return {
        h.name: run.outputs.get(h.name, {}).get("files") or {} for h in chosen if not audit or h.name in ok
    }, warning


_ACCOUNT_KEY = re.compile(r"(?i)HKEY_USERS\\(S-1-5-21-[\d-]+)\\")  # an entry in one account's own registry
_ACCOUNT = re.compile(r"S-1-5-21-[\d-]+")


def _held(ctx: ServiceContext, host: Host) -> tuple[frozenset[str], frozenset[str]]:
    """(the lower-case paths of the host's active autostart findings (info notes aside): a run that
    cannot read one of them retires nothing; the accounts whose own registry raised one of them)."""
    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        return frozenset(), frozenset()
    tenant = load_posture_config(ctx.home).config.tenant
    page = store.query(tenant, Filters(hosts=(host.host_id,), layers=(judge.LAYER,), limit=500))
    active = [f for f in page["findings"] if (f.get("rule") or {}).get("severity") != "info"]
    paths = frozenset(str((f.get("package") or {}).get("path") or "").lower() for f in active) - {""}
    return paths, _named_accounts(active)


def _named_accounts(findings: list[dict[str, Any]]) -> frozenset[str]:
    """The accounts (SIDs, upper case) whose own registry started what a finding is about, as its
    title, or the other places it names ("Also: ..."), say: the store keeps both under
    posture.untrusted (the scanner's own words)."""
    return frozenset(
        sid.upper()
        for f in findings
        for said in [((f.get("posture") or {}).get("untrusted") or {})]
        for text in (said.get("title"), said.get("advice"))
        for sid in _ACCOUNT_KEY.findall(str(text or ""))
    )


def _files(collected: entries.Collected, answer: dict[str, Any] | None) -> tuple[dict[str, judge.File], list[str]]:
    """(the host's file lookup, read; what failed): `answer` None when the lookup did not answer."""
    try:
        if answer is None:
            raise entries.EntriesError("the file lookup did not answer")
        if answer.get("truncated"):
            raise entries.EntriesError("the file lookup's answer is larger than posture reads")
        stdout = answer.get("stdout")
        return (judge.parse_files(str(stdout), collected.domain_sid) if stdout is not None else {}), []
    except entries.EntriesError as exc:
        return {}, [str(exc)]


def _judged(
    host: Host,
    collected: entries.Collected,
    cut: bool,
    files: tuple,
    admin: bool,
    held: frozenset[str],
    accounts: frozenset[str] = frozenset(),
) -> tuple:
    """(row detail, status, findings, coverage, whether a finding's file was there but unreadable) for
    one host's collection. As the scan identity, the
    places only an administrator may read are said, not counted (the audit identity's run, its own
    scanner, reads them); as the audit identity, every place counts."""
    read, failed = files
    found, gaps, denied = judge.judge(host.host_id, collected, read, cut, held)
    gaps = failed + gaps + (denied if admin else [])
    # an account not logged on now: its registry is not loaded, so what it starts is not read; a finding its
    # registry raised cannot be seen gone, and the run retires nothing (the account's next logon decides)
    if away := {s.upper() for g in collected.user_gaps for s in _ACCOUNT.findall(g)} & accounts:
        gaps.append(f"the registry of {len(away)} account(s) not logged on now, where an open finding came from")
    who = collected.user or ("the audit identity" if admin else "the scan identity")
    detail = f"{len(collected.entries)} autostart entries read as {who}; {len(found)} findings"
    detail += f"; not read: {'; '.join(gaps)}" if gaps else ""
    if collected.orphans:
        detail += (
            f"; {collected.orphans} task names with no task behind them (left over in the task cache; nothing runs)"
        )
    if denied and not admin:
        detail += f"; only an administrator may read (posture_audit_user): {'; '.join(denied)}"
    if collected.user_gaps:
        more = len(collected.user_gaps) - MAX_USER_GAPS
        detail += f"; each account's own: {'; '.join(collected.user_gaps[:MAX_USER_GAPS])}" + (
            f"; {more} more" if more > 0 else ""
        )
    coverage = {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": judge.LAYER,
                "complete": not gaps}  # fmt: skip
    hidden = any(g.endswith(judge.HIDDEN) for g in gaps)  # a finding's file still there, unreadable to it
    return detail[:2000], "partial" if gaps else "scanned", found, coverage, hidden


def _ingest(
    ctx: ServiceContext, run_id: str, actor: str, scanner: str, findings: list, coverage: list
) -> dict[str, Any]:
    batch = {"batch_version": 1, "run_id": f"{run_id}-{scanner}", "scanner": {"name": scanner, "version": __version__},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {run_id} ({scanner})",
                           actor, sync=False)  # fmt: skip
        return {scanner: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        return {scanner: {"status": "failed", "counts": {}, "warning": str(exc)}}


def scan_windows_autostart(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the Windows hosts of `integrity`."""
    extravars = {"posture_collect_max_entries": entries.MAX_ENTRIES}
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars)
    rows = [{**r.to_dict(), "layer": "integrity"} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    reached = tuple(h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"})
    audited, notes, third = _audited(ctx, selection, reached, actor)
    read: dict[str, tuple[entries.Collected, list[str], bool]] = {}
    for host in reached:
        collected = _collected(host, outcome.outputs.get(host.name, {}))
        if isinstance(collected, dict):
            rows.append(collected)
            continue
        read[host.name] = (collected, *judge.plan(collected))
    planned = {n: judge.plan(c) for n, c in audited.items()}
    wanted = {n: read[n][1] for n in read}  # the audit run's paths are checked as the audit identity only
    answers, second = _lookups(ctx, selection, wanted, hosts, actor)
    as_admin, fourth = _lookups(ctx, selection, {n: p[0] for n, p in planned.items()}, hosts, actor, audit=True)
    warning = "; ".join(w for w in (warning, third, second, fourth) if w) or None
    found: dict[str, tuple[list, list]] = {SCANNER: ([], []), ADMIN_SCANNER: ([], [])}
    for host in (h for h in reached if h.name in read or h.name in audited):
        own = read[host.name][0] if host.name in read else audited[host.name]
        files = _files(own, (answers.get(host.name) or None) if wanted.get(host.name) else {})
        admin_files = (
            _files(audited[host.name], (as_admin.get(host.name) or None) if planned[host.name][0] else {})
            if host.name in audited
            else files
        )
        # no audit lookup: the admin view is partial (nothing retires), never judged on the scan account's answers
        held, accounts = _held(ctx, host)
        parts, statuses, seen = [], [], set()
        covers: dict[str, dict[str, Any]] = {}
        hides = False
        for scanner, collected, cut in (
            (SCANNER, *(read[host.name][::2] if host.name in read else (None, False))),
            (ADMIN_SCANNER, audited.get(host.name), planned.get(host.name, ([], False))[1]),
        ):
            if collected is None:
                continue
            admin = scanner == ADMIN_SCANNER
            detail, status, more, covered, hidden = _judged(
                host, collected, cut, admin_files if admin else files, admin, held, accounts
            )
            hides |= hidden and not admin
            parts.append(f"as the audit identity: {detail}" if admin else detail)
            statuses.append(status)
            found[scanner][0].extend(more)
            covers[scanner] = covered
            seen |= {(f["rule"]["id"], f["package"]["path"].lower()) for f in more}
        if covers.get(ADMIN_SCANNER, {}).get("complete") and SCANNER in covers and not hides:
            # the administrator read every place the scan identity reads, and more: what neither run
            # reports is not on the host, so the scan identity's findings retire too; not while one of
            # its findings sits in a file it can no longer read (that source would turn absent while the
            # administrator's still reports it: a conflict, not a fix)
            covers[SCANNER] = {**covers[SCANNER], "complete": True}
        for scanner, covered in covers.items():
            found[scanner][1].append(covered)
        parts += [notes[host.name]] if host.name in notes else []
        whole = (
            covers.get(ADMIN_SCANNER, {}).get("complete") or "partial" not in statuses
        )  # every place read by one run
        rows.append(_row(host, "scanned" if whole else "partial", "; ".join(parts)[:3000], len(seen)))
    ingested: dict[str, Any] = {}
    for scanner, (findings, coverage) in found.items():
        if coverage:
            ingested |= _ingest(ctx, outcome.run_id, actor, scanner, findings, coverage)
    return outcome.summary(), warning, rows, ingested

"""The administrator half of the Windows `config` layer (plan P4): HardeningKitty's administrator-only
checks (audit policy, user rights, security options, account policy, built-in accounts, Defender
ASR, services, and the registry keys only an administrator may open), read on hosts that name an
audit identity (`posture_audit_user`, `posture_audit_password_file`: an administrator account over
PSRP) by audit_windows_config.yml, evaluated on the controller (src/posture/scanners/hk_admin.py).

Opt-in per host: without an audit identity those checks stay "not assessed", as before. Findings
come from their own scanner, `hardeningkitty-admin`, so the registry half (the scan identity's)
never retires them and a host that loses its audit identity keeps them until an audit run reads
them again. The account that ran must be the one the inventory names and hold an elevated token;
otherwise nothing it read counts.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from src.posture.inventory.models import Host
from src.posture.scanners import hardeningkitty as hk
from src.posture.scanners import hk_admin
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch

PLAYBOOK = "audit_windows_config.yml"
SCANNER = "hardeningkitty-admin"
Note = dict[str, Any]  # {detail, complete, count} merged into the host's config row


def _encoded(document: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(document, sort_keys=True).encode()).decode()


def _same_account(expected: str, reported: str) -> bool:
    """`user` or `DOMAIN\\user` as the inventory names it, against what Windows says ran."""
    want, got = expected.lower(), reported.lower()
    return got == want or ("\\" not in want and got.rpartition("\\")[2] == want)


def _judge(host: Host, flist: hk.FindingList, outputs: dict[str, Any]) -> tuple[Note, list, dict | None]:
    collected = outputs.get("admin") or {}
    try:
        data = hk_admin.parse(str(collected.get("stdout") or ""))
        reported, reads = data.user, hk.reads_of(data.values)
    except (hk_admin.AdminDataError, ValueError, TypeError, AttributeError, RecursionError) as exc:
        return {"detail": f"administrator checks: the audit answer could not be read ({type(exc).__name__})",
                "complete": False, "count": 0}, [], None  # fmt: skip
    if not _same_account(host.audit_user or "", reported):
        return {"detail": "administrator checks: the audit run was not the account the inventory names: nothing used",
                "complete": False, "count": 0}, [], None  # fmt: skip
    if not data.elevated:
        return {"detail": f"administrator checks: {reported} has no elevated token here (UAC remote restrictions "
                          "filter local administrators over the network: use a domain account or the built-in "
                          "Administrator): not assessed", "complete": False, "count": 0}, [], None  # fmt: skip
    settings = hk.evaluate_admin(flist, data)
    registry = hk.evaluate(hk.FindingList(flist.name, flist.family, flist.admin_registry, 0, 0), reads)
    found = hk.findings(host.host_id, flist, settings) + hk.findings(host.host_id, flist, registry)
    total = len(flist.admin_checks) + len(flist.admin_registry)
    unread = settings.unread + registry.unread
    note = f"; partial: {unread} not read" if unread else ""
    detail = (f"administrator checks as {reported}: {len(found)} failed, {settings.passed + registry.passed} passed "
              f"of {total}{note}")  # fmt: skip
    coverage = {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": hk.LAYER, "complete": not unread}
    return {"detail": detail, "complete": not unread, "count": len(found)}, found, coverage


def _ingest(ctx: ServiceContext, run_id: str, version: str, actor: str, findings: list, coverage: list) -> dict:
    batch = {"batch_version": 1, "run_id": f"{run_id}-{SCANNER}", "scanner": {"name": SCANNER, "version": version},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {run_id} ({SCANNER})",
                           actor, sync=False)  # fmt: skip
        return {SCANNER: {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}}
    except PostureError as exc:
        return {SCANNER: {"status": "failed", "counts": {}, "warning": str(exc)}}


def _in_container(ctx: ServiceContext, selection: Any) -> bool:
    from src.posture.service import _ee_run

    return _ee_run(ctx, selection.config.executor.ansible_runner) is not None


def run(
    ctx: ServiceContext, selection: Any, chosen: list[tuple[Host, hk.FindingList]], actor: str, version: str
) -> tuple[dict[str, Any], str | None, dict[str, Note], dict[str, Any]]:
    """(run summary, warning, a note per host name, ingest summary) for the hosts given with the
    list each one's registry half chose."""
    hosts = tuple(host for host, _ in chosen)
    if _in_container(ctx, selection):  # the password file is read by Ansible, inside the image: not mounted
        note = {"detail": "administrator checks: not run in the execution environment yet (the audit password "
                          "file is not mounted there)", "complete": False, "count": 0}  # fmt: skip
        return {"status": "not_run"}, None, {h.name: note for h in hosts}, {}
    services = sorted({c.argument for _, flist in chosen for c in flist.admin_checks if c.method == "service"})
    queries = hk.queries([hk.FindingList(f.name, f.family, f.admin_registry, 0, 0) for _, f in chosen])
    extravars = {"posture_collect_services": _encoded({"s": services}),
                 "posture_collect_registry_queries": _encoded({"q": queries})}  # fmt: skip
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars, identity="audit")
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the audit run touched hosts outside the selection: nothing it read is used", {}, {}
    notes: dict[str, Note] = {}
    findings: list[dict[str, Any]] = []
    coverage: list[dict[str, Any]] = []
    reached = {r.host for r in outcome.hosts if r.status == "ok"}
    for r in outcome.hosts:
        if r.status != "ok":
            notes[r.host] = {"detail": f"administrator checks: the audit run failed ({r.status})", "complete": False,
                             "count": 0}  # fmt: skip
    for host, flist in chosen:
        if host.name in reached:
            notes[host.name], found, covered = _judge(host, flist, outcome.outputs.get(host.name, {}))
            findings += found
            coverage += [covered] if covered else []
    ingested = _ingest(ctx, outcome.run_id, version, actor, findings, coverage) if coverage else {}
    return outcome.summary(), warning, notes, ingested

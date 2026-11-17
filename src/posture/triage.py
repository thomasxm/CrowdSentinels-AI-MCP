"""The `triage` layer of `posture scan` (plan §14, exercise mode): in seconds per host, read-only,
what an attacker changes first. Run it first in an exercise (`posture scan all --layer triage
--layer integrity`), then the full layers.

collect_triage.yml (scan identity) reads accounts, groups, authorized SSH keys, sudo rules, cron,
sshd's settings, file capabilities and listening sockets; src/posture/scanners/triage.py turns them
into findings (scanner `posture-triage`): IR leads in the integrity layer, what is there now in the
triage layer (so a new key or socket shows as new), sshd weaknesses in the hardening layer.

Coverage is complete only when every collector ran, nothing was cut and nothing was unreadable:
then a key removed or a socket closed retires its finding. A scan identity that cannot read
root's home or the sudoers files (the usual unprivileged one) makes the host partial, and says so.
"""

from __future__ import annotations

import json
import re
import secrets
from typing import Any

from src.posture.inventory.models import Host
from src.posture.scanners import triage
from src.posture.service import PostureError, ServiceContext, _recorded_run, ingest_batch

PLAYBOOK = "collect_triage.yml"
LAYERS = (triage.INTEGRITY, triage.TRIAGE, triage.HARDENING)
_DENIED = re.compile(r"Permission denied")
_UNREADABLE = re.compile(r"^cat: (?P<path>/.*): Permission denied$", re.MULTILINE)
_FILE_SETS = ("keys", "sudo", "cron", "sshd", "sockets")


# each check family is its own scanner, so one family the scan identity cannot read (root's home,
# sudoers) leaves the others complete: a removed cron job is fixed even when the keys are unreadable
FAMILIES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "accounts": (("passwd", "group"), (triage.INTEGRITY, triage.TRIAGE)),
    "keys": (("keys",), (triage.INTEGRITY, triage.TRIAGE)),
    "sudo": (("sudo",), (triage.INTEGRITY,)),
    "cron": (("cron",), (triage.INTEGRITY,)),
    "caps": (("caps",), (triage.INTEGRITY,)),
    "sockets": (("sockets",), (triage.TRIAGE,)),
    "sshd": (("sshd",), (triage.HARDENING,)),
}


def scanner(family: str) -> str:
    return f"{triage.SCANNER}-{family}"


def _row(host: Host, status: str, detail: str | None, counts: dict[str, int] | None = None) -> dict[str, Any]:
    return {"host": host.name, "layer": "triage", "status": status, "detail": detail, "findings": counts or {}}


def _gap(family: str, outputs: dict[str, Any]) -> str | None:
    """Why this family cannot claim complete coverage on this host, or None."""
    for name in FAMILIES[family][0]:
        result = outputs.get(name) or {}
        if result.get("truncated"):
            return f"{family}: output was cut"
        if _DENIED.search(str(result.get("stderr") or "")):
            return f"{family}: some files are not readable by the scan identity"
        if family == "caps" and result.get("rc") not in (0, 1) and not result.get("stdout"):
            return "caps: getcap is not available on the host"
        if result.get("rc") not in ((0,) if family == "accounts" else (0, 1)):  # find: 1 when a path is absent
            return f"{family}: could not be read"
    return None


def _judge(
    host: Host, outputs: dict[str, Any], marker: str
) -> tuple[dict[str, Any], dict[str, tuple[list, str | None]]]:
    """(row, {family: (findings, gap or None)})."""
    text = {name: str((outputs.get(name) or {}).get("stdout") or "") for name in outputs}
    if not text.get("passwd"):
        return _row(host, "failed", "the account list could not be read"), {}
    unreadable = {
        m["path"]
        for name in _FILE_SETS
        for m in _UNREADABLE.finditer(str((outputs.get(name) or {}).get("stderr") or ""))
    }
    listed = {
        name: [f for f in triage.files(text.get(name, ""), marker) if f[0] not in unreadable] for name in _FILE_SETS
    }
    hid = host.host_id
    found = {"accounts": triage.accounts(hid, text["passwd"], text.get("group", "")),
             "keys": triage.keys(hid, listed["keys"], text["passwd"]), "sudo": triage.sudo(hid, listed["sudo"]),
             "cron": triage.cron(hid, listed["cron"]), "caps": triage.capabilities(hid, text.get("caps", "")),
             "sockets": triage.listening(hid, listed["sockets"]), "sshd": triage.sshd(hid, listed["sshd"])}  # fmt: skip
    families = {}
    for family, items in found.items():
        gap = _gap(family, outputs)
        if len(items) > triage.MAX_ITEMS:
            items, gap = items[: triage.MAX_ITEMS], gap or f"{family}: too many items, the rest were not kept"
        families[family] = (items, gap)
    every = [f for items, _ in families.values() for f in items]
    counts = {layer: sum(1 for f in every if f["layer"] == layer) for layer in LAYERS}
    gaps = [gap for _, gap in families.values() if gap]
    note = f"; partial: {'; '.join(gaps)}" if gaps else ""
    detail = (f"{counts[triage.INTEGRITY]} leads, {counts[triage.TRIAGE]} observations, "
              f"{counts[triage.HARDENING]} sshd weaknesses{note}")  # fmt: skip
    return _row(host, "partial" if gaps else "scanned", detail, {k: v for k, v in counts.items() if v}), families


def _ingest(ctx: ServiceContext, run_id: str, family: str, findings: list, coverage: list, actor: str) -> dict:
    batch = {"batch_version": 1, "run_id": f"{run_id}-triage-{family}", "scanner": {"name": scanner(family), "version": "1"},
             "observed_at": ctx.now().isoformat(), "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), f"posture scan {run_id} (triage {family})",
                           actor, sync=False)  # fmt: skip
        return {"status": row["status"], "counts": row["counts"], "warning": row["warning"]}
    except PostureError as exc:
        return {"status": "failed", "counts": {}, "warning": str(exc)}


def scan_triage(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the triage layer."""
    marker = secrets.token_hex(16)  # file headers carry it: a file cannot fake one
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, {"posture_collect_marker": marker})
    rows = [{**r.to_dict(), "layer": "triage"} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    batches: dict[str, tuple[list, list]] = {family: ([], []) for family in FAMILIES}
    for host in (h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}):
        row, families = _judge(host, outcome.outputs.get(host.name, {}), marker)
        rows.append(row)
        for family, (items, gap) in families.items():
            batches[family][0].extend(items)
            batches[family][1].extend({"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": layer,
                                       "complete": gap is None} for layer in FAMILIES[family][1])  # fmt: skip
    ingested = {scanner(family): _ingest(ctx, outcome.run_id, family, items, coverage, actor)
                for family, (items, coverage) in batches.items() if coverage}  # fmt: skip
    return outcome.summary(), warning, rows, ingested

"""`posture remediate plan --layer integrity` on Linux hosts: fix what posture's own Linux checks
found (the integrity, hardening, triage and network layers), by disabling, quarantining or
restoring from the package, never deleting, with an undo for every change.

Which change fixes which finding: src/posture/remediation/linux_fixes.py (from the finding's own
path, account, key or port; a title only ever routes a finding to a person or to its package).
Only findings posture's own scanners reported are planned: an imported batch never chooses what
posture changes on a host.

remediate_hostfix_check.yml (patch identity, changes nothing) reads each target as it is now: a
file's type, mode, owner, inode, SHA-256 and package; the bytes of a file posture would edit; an
account; a group; capabilities; the units serving a port. The edits of a file are computed here
(src/posture/remediation/linux_edits.py) and proved with the scanner's own code. The plan stores,
per host, the fix script and the undo script (src/posture/remediation/host_fix_script.py), both
inside the plan hash; the approver reads both, and each edit as a diff. On the host every step
first checks its target is still exactly what the plan saw, else it is skipped.
`posture remediate rollback <plan>` makes a plan whose script is the undo, approved again.

Never touched: a file a package owns is never quarantined (it is restored from its package
instead), root's own account and posture's own accounts are never locked, and an SSH key posture
logs in with is never disabled (`Host.login_keys`; a host whose login keys posture cannot tell
gets no key edits).
"""

from __future__ import annotations

import base64
import binascii
import configparser
import hashlib
import re
from datetime import date, timedelta
from typing import Any

from src.posture import scanning
from src.posture.config.loader import load_posture_config
from src.posture.findings.store import ACTIVE_STATES, Filters
from src.posture.inventory.models import Host
from src.posture.remediation import linux_edits, linux_fixes, plans
from src.posture.remediation.host_fix_script import CHMOD, QUARANTINE, scripts
from src.posture.remediation.planner import Criteria, require_policy
from src.posture.service import ServiceContext, _new_run_id, _recorded_run, _sha256, findings_query, read_limited

PLAYBOOK = "remediate_hostfix_check.yml"
CHECK_TIMEOUT = 300
LAYERS = ("integrity", "hardening", "triage", "network")
MAX_ACTIONS = 500  # per host
MAX_PLAN_BYTES = 12 << 20  # all hosts' scripts together, under the plan store's 16 MB
MAX_DIFF_LINES = 200
_MARK = "# disabled by CrowdSentinel posture ("
_UNIT = re.compile(
    r"/(?:etc|run|usr/lib|lib|usr/local/lib)/systemd/(?:system|user)/[^/]+\.(?:service|timer|socket|path|mount)"
)
_PACKAGE = re.compile(r"(dpkg|rpm):([A-Za-z0-9][A-Za-z0-9+._~-]{0,127}(?::[a-z0-9]{1,16})?)")
_CAPS = re.compile(r"[a-z_0-9,+=-]{1,128}(?: [a-z_0-9,+=-]{1,128}){0,15}")  # libcap's text, clauses split by a space
_UNIT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}\.(?:service|socket)")
_INETD = re.compile(r"(?:openbsd-|x)?inetd\.service|inetutils-inetd\.service")
_EDITS = {"repo", "cron", "key", "sshd", "sudo"}


def own(finding: dict[str, Any]) -> bool:
    """Reported by one of posture's own scanners (an import may not claim their names)."""
    return any(str(s.get("scanner") or "").startswith("posture-") or s.get("scanner") == "nmap"
               for s in (finding.get("posture") or {}).get("sources") or [])  # fmt: skip


def _wanted(ctx: ServiceContext, hosts: tuple[Host, ...], criteria: Criteria) -> dict[str, dict[str, Any]]:
    """{host_id: {actions: [...], manual: [...]}} from the active findings posture fixes on Linux."""
    by_id = {h.host_id.lower(): h for h in hosts}
    found: dict[str, dict[str, Any]] = {}
    offset = 0
    while by_id:
        filters = Filters(hosts=tuple(by_id), layers=LAYERS, states=ACTIVE_STATES, severities=criteria.severities,
                          limit=500, offset=offset)  # fmt: skip
        page = findings_query(ctx, filters)
        for finding in page["findings"]:
            _add(found, finding, criteria, by_id)
        offset += page["returned"]
        if not page["returned"] or offset >= page["total"]:
            break
    return found


def _add(found: dict[str, dict[str, Any]], finding: dict[str, Any], criteria: Criteria, by_id: dict) -> None:
    fingerprint = finding["posture"]["fingerprint"]
    picked = any(fingerprint.startswith(p) for p in criteria.fingerprints)
    host_id = str((finding.get("host") or {}).get("id") or "").lower()
    if host_id not in by_id or (criteria.fingerprints and not picked) or not own(finding):
        return
    if (finding.get("rule") or {}).get("severity") == "info":
        return  # inventory (a stock PAM file, an admin's key): nothing to fix
    action, why = linux_fixes.action(finding, picked)
    entry = found.setdefault(host_id, {"actions": [], "manual": []})
    rule = str((finding.get("rule") or {}).get("id") or "")
    if why:
        entry["manual"].append({"finding": fingerprint, "rule": rule, "path": _target(finding)[:300], "why": why})
    elif action and action not in entry["actions"]:
        entry["actions"].append(action)


def _target(finding: dict[str, Any]) -> str:
    package = finding.get("package") or {}
    return str(package.get("path") or package.get("name") or "")


# --- what the host check is asked, and what it answered ---------------------------------------


_SIMPLE_REQUESTS = {  # one request each, by the action's kind
    "lock_account": lambda a: f"A\t{a['account']}",
    "remove_uid0_account": lambda a: f"A\t{a['account']}",
    "restart_service": lambda a: f"S\t{a['unit']}",
    "primary_group_users": lambda a: f"G\t{a['account']}\t{a['group']}",
    "leave_group": lambda a: f"G\t{a['account']}\t{a['group']}",
    "drop_caps": lambda a: f"P\t{a['path']}",
    "disable_port_unit": lambda a: f"U\t{a['proto']}\t{a['port']}",
    "stop_listener": lambda a: f"U\ttcp\t{a['port']}",
}


def _requests(action: dict[str, Any]) -> list[str]:
    kind = action["action"]
    if kind in _SIMPLE_REQUESTS:
        return [_SIMPLE_REQUESTS[kind](action)]
    if kind == "edit_file":
        edit = action["edit"]
        if edit == "key":
            return [f"K\t{account}" for account in action["accounts"]]
        if edit == "sudo":
            return ["R\t/etc/sudoers", "D\t/etc/sudoers.d"]
        if edit == "pam":
            return ["D\t/etc/pam.d", f"F\t{action['path']}"]
        if edit == "pam_route":
            return ["D\t/etc/pam.d"]
        if edit == "repo" and action["path"].endswith(".repo"):
            return [f"R\t{action['path']}", "R\t/etc/dnf/dnf.conf", "R\t/etc/yum.conf"]
        return [f"R\t{action['path']}"]
    if action.get("service"):  # a service moved to root: does systemd apply that file to it? how does it start?
        return [f"F\t{action['path']}", f"W\t{action['service']}\t{action['path']}", f"B\t{action['service']}"]
    if service := _drop_in_service(action["path"]):  # a drop-in: is its service one posture may restart?
        return [f"F\t{action['path']}", f"B\t{service}"]
    return [f"F\t{action['path']}"]


def _answers(stdout: str) -> dict[int, list[dict[str, Any]]]:
    """The check's answers by request number (several for a folder, an account's keys or a port)."""
    found: dict[int, list[dict[str, Any]]] = {}
    for line in stdout.split("\n"):
        parts = line.split("\t")
        if len(parts) < 2 or not parts[1].isdigit():
            continue
        record = _record(parts)
        if record is not None:
            found.setdefault(int(parts[1]), []).append(record)
    return found


def _record(parts: list[str]) -> dict[str, Any] | None:
    kind = parts[0]
    if kind == "T" and len(parts) == 14 and re.fullmatch(r"[0-7]{1,5}", parts[3]):
        keys = ("type", "mode", "uid", "gid", "inode", "sha256", "packaged", "enabled", "active", "package", "parent",
                "shadows")  # fmt: skip
        return {"kind": "T", **dict(zip(keys, parts[2:], strict=True))}
    if kind == "R" and len(parts) == 9 and re.fullmatch(r"[0-7]{1,5}", parts[5]):
        try:
            path = base64.b64decode(parts[2], validate=True).decode("utf-8")
            content = base64.b64decode(parts[8], validate=True)
        except (binascii.Error, ValueError):
            return None
        if len(content) > linux_edits.MAX_FILE or hashlib.sha256(content).hexdigest() != parts[3]:
            return None  # the bytes are not the ones the host hashed: never edit from them
        return {"kind": "R", "path": path, "sha256": parts[3], "inode": parts[4], "mode": parts[5], "uid": parts[6],
                "gid": parts[7], "content": content}  # fmt: skip
    if kind == "A" and len(parts) == 8 and parts[2].isdigit() and parts[3].isdigit():
        return {"kind": "A", "uid": parts[2], "gid": parts[3], "locked": parts[5] == "yes", "expiry": parts[6]}
    if kind == "G" and len(parts) == 6 and parts[2].isdigit() and parts[3].isdigit():
        return {"kind": "G", "primary": parts[2], "group_gid": parts[3], "member": parts[4] == "yes",
                "users_gid": parts[5] if parts[5].isdigit() else None}  # fmt: skip
    if kind == "P" and len(parts) == 5:
        return {"kind": "P", "caps": parts[2], "inode": parts[3], "sha256": parts[4]}
    if kind == "U" and len(parts) == 6:
        return {"kind": "U", "unit": parts[2], "enabled": parts[3] or "-", "active": parts[4] or "-", "exe": parts[5]}
    return _short_record(kind, parts)


def _short_record(kind: str, parts: list[str]) -> dict[str, Any] | None:
    """S (a unit's state), C (configs naming a library), L (programs that loaded it), M and X."""
    if kind == "S" and len(parts) == 4:
        return {"kind": "S", "active": parts[2], "uid": parts[3]}
    if kind == "W" and len(parts) == 3:
        return {"kind": "W", "applies": parts[2] == "yes"}
    if kind == "B" and len(parts) == 4:
        return {"kind": "B", "boot": parts[2] != "yes", "socket": "" if parts[3] == "-" else parts[3][:128]}
    if kind == "C" and len(parts) == 3:
        return {"kind": "C", "files": parts[2][:300]}
    if kind == "L" and len(parts) == 3:
        return {"kind": "L", "who": parts[2][:300]}
    if kind in ("M", "X") and len(parts) == 2:
        return {"kind": kind}
    return None


# --- from an action and what the host answered to the steps of the scripts ----------------------


class _Plan:
    """One host's steps, the findings each addresses, the edits' diffs and the notes."""

    def __init__(self, plan_id: str, host: Host) -> None:
        self.plan_id, self.host = plan_id, host
        self.steps: list[dict[str, Any]] = []
        self.notes: list[str] = []
        self.changes: list[str] = []
        self.pam_moves: list[dict[str, Any]] = []  # PAM modules and programs to quarantine once unloaded

    def step(self, step: dict[str, Any], *findings: str, rule: str = "") -> None:
        self.steps.append({**step, "findings": sorted(set(findings)), "rule": rule})

    def note(self, target: str, why: str) -> None:
        text = f"{target[:200]}: {why}"
        if text not in self.notes:
            self.notes.append(text)


_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}\.service")


def _still_needed(plan: _Plan, path: str, loaded: str, named: str) -> bool:
    """Whether moving the file now would stop a service starting again: a running program has it loaded,
    or a configuration names it (a library a service loads at its next start). Noted for a person."""
    if loaded:
        plan.note(path, f"still loaded by {loaded}: change what loads it (a preload setting in that service's "
                  "configuration, for one) and restart the service, then plan again")  # fmt: skip
    elif named:
        plan.note(
            path, f"named in {named} (a service may load it at its next start): change that first, then plan again"
        )
    return bool(loaded or named)


def _file_step(
    plan: _Plan,
    action: dict[str, Any],
    seen: dict[str, Any],
    loaded: str = "",
    named: str = "",
    started: dict[str, Any] | None = None,
) -> None:
    kind, path = action["action"], action["path"]
    if seen["kind"] == "M":
        plan.note(path, "no longer there; nothing to do")
        return
    if seen["kind"] != "T":
        plan.note(path, "not read by the check; left alone")
        return
    if kind in CHMOD:
        if seen["type"] == "l":
            plan.note(path, "a link (its target is what needs the fix); left alone")
            return
        if kind == "add_sticky" and seen["type"] != "d":
            plan.note(path, "not a folder now; left alone")
            return
        change = CHMOD[kind][0]
        if kind == "drop_world_write" and str(seen.get("uid")) == "0" and str(seen.get("gid")) == "0":
            change = "go-w"  # a root:root file any account may write: its group (root's) has no need to write it either
        plan.step(
            {"op": "chmod", "path": path, "change": change, **_file(seen)},
            action["finding"],
            rule=action["rule"],
        )
        return
    if kind == "restore_package_file":
        package = _PACKAGE.fullmatch(seen["package"])
        if seen["type"] != "f" or not package:
            plan.note(path, "no package owns it now (or it is not a plain file): restore it by hand")
            return
        plan.step({"op": "restore_pkg", "path": path, "manager": package[1], "package": package[2], **_file(seen)},
                         action["finding"], rule=action["rule"])  # fmt: skip
        plan.note(package[2], "reinstalled at its installed version; when the archive no longer offers that version, "
                  "upgraded to the version it offers (with any of its dependencies that version needs)")  # fmt: skip
        return
    _quarantine_step(plan, action, seen, loaded, named, started)


def _quarantine_step(
    plan: _Plan,
    action: dict[str, Any],
    seen: dict[str, Any],
    loaded: str,
    named: str,
    started: dict[str, Any] | None,
) -> None:
    """Moving a file aside: never a package's, never one still loaded or named; a drop-in's service
    restarted (`started`: how systemd starts it, from the check)."""
    kind, path = action["action"], action["path"]
    if seen["packaged"] != "no":
        plan.note(path, "a package owns it now; posture never quarantines a package's file "
                               "(reinstall or remove the package instead)")  # fmt: skip
        return
    if seen["type"] not in ("f", "l"):
        plan.note(path, "not a file or link now; move it aside by hand")
        return
    if _still_needed(plan, path, loaded, named):
        return
    as_root = action["rule"] == "triage.service_runs_as_root"  # only then is the running service the risk
    # a drop-in of any service changes it only at its next start: the fix restarts it now (when running) and
    # puts the file back if it does not run again, whatever the finding (not a later outage at a reboot)
    service = action.get("service") if as_root else _drop_in_service(path)
    if _left_running(plan, path, service, started):
        return
    restart = _service_restart(plan, path, service)
    unit = path.rsplit("/", 1)[-1] if _UNIT.fullmatch(path) and "/systemd/user/" not in path else "-"  # a user
    # unit's name is never stopped or disabled as the system's
    running = "exe" if kind == "quarantine_running" and seen["type"] == "f" else "-"
    how = "shadow" if unit != "-" and seen.get("shadows") == "yes" else "stop"  # a packaged unit of that name runs on
    pam = _pam_name(path)  # every quarantine: a pam_exec program may carry another check's title
    plan.step({"op": "quarantine", "path": path, "unit": unit, "running": running, **_file(seen), "how": how,
               "folder": seen.get("parent") or "-", "pam": pam, "enabled": seen["enabled"], "active": seen["active"],
               "restart": restart, "not_root": as_root},
              action["finding"], rule=action["rule"])  # fmt: skip


_DROP_IN = re.compile(
    r"/(?:etc|run|usr/lib|lib)/systemd/system/([A-Za-z0-9][A-Za-z0-9@._:-]{0,127}\.service)\.d/[^/]+\.conf"
)


def _drop_in_service(path: str) -> str | None:
    """The system service a drop-in (`<unit>.service.d/*.conf` in a system unit folder) belongs to, else None."""
    found = _DROP_IN.fullmatch(path)
    return found[1] if found else None


def _left_running(plan: _Plan, path: str, service: str | None, how: dict[str, Any] | None) -> bool:
    """A service the host needs running is never restarted, so its drop-in is left for a person (said)."""
    why = _not_restartable(how) if service and _SERVICE.fullmatch(service) else ""
    if why:
        plan.note(path, f"{service} {why}: posture does not restart it, so it cannot test that {service} runs "
                  f"without this file; move the file aside and restart {service} by hand at a quiet time")  # fmt: skip
    return bool(why)


def _not_restartable(how: dict[str, Any] | None) -> str:
    """Why systemd's own view of a service says a restart would disrupt the host, or "" when it may be
    restarted. Early-boot plumbing (no default dependencies: the network, the firewall, the journal,
    udev, and the system bus on some systems) and a service started on demand through a socket (the
    bus on others, docker) are left alone: a restart drops every client's connection, or more."""
    if how is None or how.get("kind") != "B":
        return "did not say how systemd starts it"
    if how["boot"]:
        return "is started early in boot, before ordinary services (DefaultDependencies=no)"
    if how["socket"]:
        return f"is started on demand through {how['socket']}"
    return ""


def _service_restart(plan: _Plan, path: str, service: str | None) -> str:
    """The service a quarantined drop-in or /etc copy of its unit moved to root, restarted by the fix
    (its running process is the risk), or "-"."""
    if not service or not _SERVICE.fullmatch(service):
        return "-"
    plan.note(path, f"{service} is restarted (when running) so it runs without it; if it does not run again, "
              "the file is put back")  # fmt: skip
    return service


def _pam_name(path: str) -> str:
    """What a PAM line names a module or program by: a module of a PAM folder by its file name."""
    return path.rsplit("/", 1)[-1] if "/security/" in path else path


def _file(seen: dict[str, Any]) -> dict[str, Any]:
    return {k: seen[k] for k in ("inode", "sha256", "mode", "uid", "gid")}


def _protected(host: Host) -> set[str]:
    """Accounts posture never locks or moves: root, and posture's own."""
    named = {
        host.patch_user,
        host.onboard_user,
        *(v for k, v in host.connect_vars if k in ("ansible_user", "ansible_become_user")),
    }
    return {"root", *(str(n) for n in named if n)}


def _account_step(plan: _Plan, action: dict[str, Any], seen: dict[str, Any]) -> None:
    account = action["account"]
    if account in _protected(plan.host):
        plan.note(account, "root, or an account posture itself uses: left alone")
        return
    if action["action"] == "remove_uid0_account":
        if seen["kind"] != "A" or seen["uid"] != "0":
            plan.note(account, "no longer an account with user id 0; nothing to do")
            return
        plan.step({"op": "remove_uid0", "account": account}, action["finding"], rule=action["rule"])
        return
    if action["action"] == "lock_account":
        if seen["kind"] != "A":
            plan.note(account, "no such account now; nothing to do")
            return
        expiry = seen["expiry"]
        when = (date(1970, 1, 1) + timedelta(days=int(expiry))).isoformat() if expiry.isdigit() else "-"
        plan.step({"op": "lock", "account": account, "uid": seen["uid"], "locked": "yes" if seen["locked"] else "no",
                          "expiry": when}, action["finding"], rule=action["rule"])  # fmt: skip
        return
    if seen["kind"] != "G":
        plan.note(account, "no such account or group now; nothing to do")
        return
    users = seen["users_gid"]
    is_primary = seen["primary"] == seen["group_gid"]
    if is_primary and users is None:
        plan.note(account, "the host has no `users` group to make its primary group: change it by hand")
        return
    if action["action"] == "primary_group_users":
        if not is_primary:
            plan.note(account, f"{action['group']} is no longer its primary group; nothing to do")
            return
        plan.step(
            {"op": "primary", "account": account, "gid": seen["primary"], "new_gid": users},
            action["finding"],
            rule=action["rule"],
        )
        return
    if not seen["member"] and not is_primary:
        plan.note(account, f"no longer in {action['group']}; nothing to do")
        return
    plan.step({"op": "leave", "account": account, "group": action["group"], "member": "yes" if seen["member"] else "no",
               "primary": seen["primary"] if is_primary else "-", "new_gid": users or "-"}, action["finding"], rule=action["rule"])  # fmt: skip


def _caps_step(plan: _Plan, action: dict[str, Any], seen: dict[str, Any]) -> None:
    if seen["kind"] != "P" or seen["caps"] == "-":
        plan.note(action["path"], "no capabilities now; nothing to do")
        return
    if not _CAPS.fullmatch(seen["caps"]) or not re.fullmatch(r"[0-9a-f]{64}", seen["sha256"]):
        plan.note(action["path"], "its capabilities could not be read safely: `setcap -r` it by hand")
        return
    plan.step({"op": "caps", "path": action["path"], "caps": seen["caps"], "inode": seen["inode"],
               "sha256": seen["sha256"]}, action["finding"], rule=action["rule"])  # fmt: skip


def _unit_steps(plan: _Plan, action: dict[str, Any], answers: list[dict[str, Any]]) -> None:
    where = f"{action['proto']}/{action['port']}"
    units = [a for a in answers if a["kind"] == "U"]
    if not units:
        plan.note(where, "nothing listens there now; nothing to do")
        return
    if any(not _UNIT_NAME.fullmatch(u["unit"]) for u in units):
        plan.note(where, "a process outside any service serves it: stop it by hand")
        return
    if any(_INETD.fullmatch(u["unit"]) or u["exe"].rsplit("/", 1)[-1] in ("inetd", "xinetd") for u in units):
        plan.note(where, "inetd serves it (with other services): disable its line in inetd's configuration")
        return
    for unit in dict.fromkeys(u["unit"] for u in units):
        state = next(u for u in units if u["unit"] == unit)
        plan.step(
            {"op": "unit", "unit": unit, "enabled": state["enabled"], "active": state["active"]},
            action["finding"],
            rule=action["rule"],
        )


# --- edits: all the edits of one file folded into one step ------------------------------------


def _edit_steps(plan: _Plan, actions: list[dict[str, Any]], answers: dict[int, list[dict[str, Any]]],
                numbers: dict[str, int]) -> None:  # fmt: skip
    files: dict[str, dict[str, Any]] = {}  # path -> the R record, as read
    for request, n in numbers.items():
        for record in answers.get(n, []):
            if record["kind"] == "R":
                files.setdefault(record["path"], record)
    new: dict[str, bytes] = {path: record["content"] for path, record in files.items()}
    fixed: dict[str, set[str]] = {}
    rules: dict[str, str] = {}
    for action in actions:
        result = _edit(plan, action, new)
        if result is None:
            continue
        for path, content in result.items():
            new[path] = content
            fixed.setdefault(path, set()).add(action["finding"])
            rules.setdefault(path, action["rule"])
    for path, findings in fixed.items():
        record = files[path]
        if new[path] == record["content"]:
            continue
        check = "visudo" if path.startswith("/etc/sudoers") else "sshd" if path == "/etc/ssh/sshd_config" else "none"
        plan.step({"op": "edit", "path": path, "check": check, **_file(record),
                   "new_sha256": hashlib.sha256(new[path]).hexdigest(),
                   "new_base64": base64.b64encode(new[path]).decode()}, *findings, rule=rules[path])  # fmt: skip
        plan.changes.append(_diff(path, record["content"], new[path]))
    facts = {r.split("\t", 1)[1]: answers.get(n, [{"kind": "X"}])[0] for r, n in numbers.items() if r.startswith("F\t")}
    for action in plan.pam_moves:
        _file_step(plan, {**action, "action": "quarantine"}, facts.get(action["path"], {"kind": "X"}))


def _edit(plan: _Plan, action: dict[str, Any], new: dict[str, bytes]) -> dict[str, bytes] | None:
    edit = action["edit"]
    if edit == "sudo":
        return _sudo_edit(plan, action, new)
    if edit == "key":
        return _key_edit(plan, action, new)
    if edit in ("pam", "pam_route"):
        return _pam_edit(plan, action, new)
    path, plan_id = action["path"], plan.plan_id
    if path not in new:
        plan.note(path, "not read by the check (gone, not a plain file, or over 1 MiB); left alone")
        return None
    if edit == "cron":
        content = linux_edits.cron(new[path], path, action["line"], plan_id)
    elif edit == "sshd":
        content = linux_edits.sshd(new[path], action["keyword"], action["value"], action["match"], plan_id)
    elif path.endswith(".repo"):
        setting = "gpgcheck" if action["rule"] == "hardening.repo_unsigned" else "sslverify"
        content = linux_edits.dnf(new[path], path, action["section"], setting, _main_gpgcheck(new), plan_id)
    else:
        content = linux_edits.apt(new[path], path, plan_id)
    if content is None:
        plan.note(path, "posture could not compute an edit its own check accepts: fix it by hand")
        return None
    return {path: content}


def _sudo_edit(plan: _Plan, action: dict[str, Any], new: dict[str, bytes]) -> dict[str, bytes] | None:
    sudo_files = {p: c for p, c in new.items() if p == "/etc/sudoers" or p.startswith("/etc/sudoers.d/")}
    keep = plan.host.patch_user if plan.host.patch_user not in (None, "root") else None  # root needs no rule
    changed = linux_edits.sudo(sudo_files, action["principal"], action["digest"], plan.plan_id, keep)
    if changed is None:
        plan.note(f"sudo rule for {action['principal']}", "posture could not disable it alone: its line is not in "
                  "/etc/sudoers or /etc/sudoers.d, it reads through more aliases than posture follows, or the same "
                  "line gives posture's own patch account root: `visudo` it by hand")  # fmt: skip
    return changed


def _pam_edit(plan: _Plan, action: dict[str, Any], new: dict[str, bytes]) -> dict[str, bytes] | None:
    files = {p: c for p, c in new.items() if p.startswith("/etc/pam.d/")}
    if action["edit"] == "pam_route":
        changed = linux_edits.pam_route(files, action["path"], plan.plan_id)
        if changed is None:
            plan.note(action["path"], "no line of it can be disabled alone so that no one gets in with no password "
                      "while everyone with the right password still does (often a line whose control jumps over "
                      "pam_deny on every return, such as default=1): change that control by hand")  # fmt: skip
        return changed
    changed = linux_edits.pam(files, action["path"], plan.plan_id)
    if changed is None:
        plan.note(action["path"], "disabling the PAM lines that load it could open a way in with no password, lock "
                                  "out someone a password or a directory lets in, or leave a service's account, "
                                  "session or password check deciding nothing (a required or sufficient line there): "
                                  "take it out of the PAM files by hand, then plan again")  # fmt: skip
        return None
    plan.pam_moves.append(action)  # quarantined after its lines are out (and only if none loads it then)
    return changed


def _key_edit(plan: _Plan, action: dict[str, Any], new: dict[str, bytes]) -> dict[str, bytes] | None:
    key = action["key"]
    if plan.host.login_keys is None:
        plan.note(key, "posture cannot tell which key it logs in with (no `.pub` beside the inventory's key "
                       "files): disable this key by hand")  # fmt: skip
        return None
    if key in plan.host.login_keys:
        plan.note(key, "posture itself logs in with this key: left alone")
        return None
    changed = {}
    for path, content in new.items():
        if path.rsplit("/", 1)[-1] in ("authorized_keys", "authorized_keys2"):
            edited = linux_edits.key(content, key, plan.plan_id)
            if edited is not None:
                changed[path] = edited
    if not changed:
        plan.note(key, "not found in the account's authorized_keys files now; nothing to do")
        return None
    return changed


def _main_gpgcheck(new: dict[str, bytes]) -> bool:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    for path in ("/etc/dnf/dnf.conf", "/etc/yum.conf"):
        if path in new:
            try:
                parser.read_string(new[path].decode("utf-8", "replace"))
            except configparser.Error:
                return False
            value = parser.get("main", "gpgcheck", fallback="").strip().lower()
            return value in ("1", "true", "yes")
    return False


def _diff(path: str, old: bytes, new: bytes) -> str:
    """The edit for the approver, in linear time: the edits only disable lines (same count, each
    changed line shown) or add lines (sshd's first value, a dnf setting), shown as added."""
    before, after = old.decode("utf-8", "replace").split("\n"), new.decode("utf-8", "replace").split("\n")
    shown = [f"--- {path} (now)", f"+++ {path} (fixed)"]
    if len(before) == len(after):
        for n, (a, b) in enumerate(zip(before, after, strict=True), 1):
            if a != b:
                shown += [f"@@ line {n} @@", f"-{a}", f"+{b}"]
    else:
        i = j = 0
        while j < len(after) and len(shown) < MAX_DIFF_LINES + 2:
            if i < len(before) and before[i] == after[j]:
                i, j = i + 1, j + 1
                continue
            if i < len(before) and after[j].startswith(_MARK) and after[j].endswith(before[i]):
                shown += [f"@@ line {i + 1} @@", f"-{before[i]}", f"+{after[j]}"]
                i, j = i + 1, j + 1
                continue
            shown += [f"@@ added before line {i + 1} @@", f"+{after[j]}"]
            j += 1
    if len(shown) > MAX_DIFF_LINES + 2:
        shown = [*shown[: MAX_DIFF_LINES + 2], f"... {len(shown) - MAX_DIFF_LINES - 2} more lines"]
    return "\n".join(shown)


def _steps(plan: _Plan, wanted: dict[str, Any], stdout: str, numbers: dict[str, int]) -> None:
    """The steps in the order they run: file edits first (a PAM line comes out before the module
    it loads is moved), then the rest in the findings' order."""
    answers = _answers(stdout)
    _edit_steps(plan, [a for a in wanted["actions"] if a["action"] == "edit_file"], answers, numbers)
    for action in wanted["actions"]:
        kind = action["action"]
        if kind == "edit_file":
            continue
        found = answers.get(numbers[_requests(action)[0]], [{"kind": "X"}])
        if kind in ("lock_account", "remove_uid0_account", "primary_group_users", "leave_group"):
            _account_step(plan, action, found[0])
        elif kind == "drop_caps":
            _caps_step(plan, action, found[0])
        elif kind == "disable_port_unit":
            _unit_steps(plan, action, found)
        elif kind == "stop_listener":
            _stop_step(plan, action, found)
        elif kind == "restart_service":
            _restart_step(plan, action, found[0])
        else:
            loaded = next((a["who"] for a in found if a["kind"] == "L"), "")
            named = next((a["files"] for a in found if a["kind"] == "C"), "")
            said = [a for request in _requests(action)[1:] for a in answers.get(numbers[request], [])]  # W's own number
            if action.get("service") and not any(a["kind"] == "W" and a["applies"] for a in said):
                plan.note(action["path"], f"systemd does not apply it to {action['service']} (or did not say): "
                          "fix it by hand")  # fmt: skip
                continue
            started = next((a for a in said if a["kind"] == "B"), None)
            _file_step(plan, action, found[0], loaded, named, started)
    _drop_overlaps(plan)


def _restart_step(plan: _Plan, action: dict[str, Any], seen: dict[str, Any]) -> None:
    """A service still running as root from before what changed its user went: restarted, it runs as
    its package's unit says. Only while it is running, and as root."""
    unit = action["unit"]
    if seen["kind"] != "S" or seen["active"] != "active":
        plan.note(unit, "not running now; nothing to do")
        return
    if seen["uid"] != "0":
        plan.note(unit, "no longer runs as root; nothing to do")
        return
    plan.step({"op": "restart", "unit": unit}, action["finding"], rule=action["rule"])
    plan.note(unit, f"{unit} is restarted so it runs as its package's unit says; a restart is not undone")


def _stop_step(plan: _Plan, action: dict[str, Any], answers: list[dict[str, Any]]) -> None:
    where = f"tcp/{action['port']}"
    if not any(a["kind"] == "U" and a["exe"] == action["path"] for a in answers):
        plan.note(where, f"{action['path']} does not serve it now; nothing to do")
        return
    plan.step({"op": "stop", "port": action["port"], "exe": action["path"]}, action["finding"], rule=action["rule"])


_RANK = {"quarantine": 0, "restore_pkg": 0, "edit": 1, "chmod": 2}  # what a path gets when several steps name it
# the order steps run in: edits (a PAM line out before its module moves), modes (before an account
# change rewrites /etc/passwd), moves and package copies, accounts, then units and processes
_ORDER = {"edit": 0, "chmod": 1, "caps": 1, "quarantine": 2, "restore_pkg": 2, "lock": 3, "remove_uid0": 3,
          "primary": 3, "leave": 3, "restart": 4,
          "unit": 4, "stop": 4}  # fmt: skip


def _drop_overlaps(plan: _Plan) -> None:
    """One change per path: a path quarantined or put back from its package needs no edit or mode
    change, an edited one no mode change; the same change asked twice is one step addressing both
    findings. Other kinds of step (accounts, units, processes) are kept as they are."""
    best: dict[str, dict[str, Any]] = {}
    for step in plan.steps:
        path = step.get("path") if step["op"] in _RANK else None
        if path is None:
            continue
        held = best.get(path)
        if held is None or _RANK[step["op"]] < _RANK[held["op"]]:
            best[path] = step
    kept: list[dict[str, Any]] = []
    merged: dict[int, dict[str, Any]] = {}
    for step in plan.steps:
        path = step.get("path") if step["op"] in _RANK else None
        if path is None:
            kept.append(step)
            continue
        winner = best[path]
        if step is not winner and step["op"] != winner["op"]:
            if step["op"] == "chmod" and winner["op"] != "chmod":
                continue  # the move or the package's own copy settles its mode
            plan.note(path, f"{_said(step)}: left to another step of this plan that settles the file")
            continue
        if id(winner) in merged:  # the same change again: one step, both findings
            held = merged[id(winner)]
            held["findings"] = sorted({*held["findings"], *step["findings"]})
            restarts = {*str(held.get("restart") or "-").split(","), *str(step.get("restart") or "-").split(",")} - {
                "-"
            }
            if restarts:  # one drop-in for several running services (a template, a prefix): each restarts
                held["restart"], held["not_root"] = ",".join(sorted(restarts)), True
            continue
        merged[id(winner)] = dict(winner)
        kept.append(merged[id(winner)])
    kept.sort(key=lambda step: _ORDER[step["op"]])  # stable: the findings' order within each kind
    plan.steps = kept[:MAX_ACTIONS]
    if len(kept) > MAX_ACTIONS:
        plan.notes.append(f"more than {MAX_ACTIONS} fixes: the rest in a later plan")


def _entry(plan_id: str, host: Host, wanted: dict[str, Any], outputs: dict[str, Any], ok: bool,
           numbers: dict[str, int]) -> dict[str, Any]:  # fmt: skip
    base = {"name": host.name, "host_id": host.host_id, "connect_target": host.connect_target,
            "manual": wanted["manual"], "findings": sorted({a["finding"] for a in wanted["actions"]})}  # fmt: skip
    check = outputs.get("targets") or {}
    if not ok or check.get("rc") != 0:
        return {**base, "status": "failed", "reasons": ["the check did not run"], "notes": [], "rules": []}
    plan = _Plan(plan_id, host)
    try:  # whatever the host sent, a row for it and never an exception that stops the other hosts
        _steps(plan, wanted, str(check.get("stdout") or ""), numbers)
    except (KeyError, TypeError, ValueError, IndexError, AttributeError, RecursionError, UnicodeError) as exc:
        return {**base, "status": "failed", "reasons": [f"the check's answer could not be read ({type(exc).__name__})"],
                "notes": [], "rules": []}  # fmt: skip
    if not plan.steps:
        return {**base, "status": "nothing_to_do", "reasons": [], "notes": plan.notes, "rules": []}
    fix, undo = scripts(plan_id, host.name, plan.steps)
    return {**base, "status": "ready", "reasons": [], "notes": plan.notes, "actions": plan.steps,
            "rules": [_said(s) for s in plan.steps], "changes": plan.changes,
            "findings": sorted({f for s in plan.steps for f in s["findings"]}),
            "script": fix, "script_sha256": hashlib.sha256(fix.encode()).hexdigest(),
            "undo": undo, "undo_sha256": hashlib.sha256(undo.encode()).hexdigest()}  # fmt: skip


def _scan_layers(entries: list[dict[str, Any]]) -> list[str]:
    """The scan layers a verify rescans: the ones that report what the plan changes."""
    rules = {s.get("rule", "") for e in entries for s in e.get("actions") or []}
    layers = {"integrity"}
    layers |= {"triage"} if any(r.startswith("triage.") for r in rules) else set()
    layers |= {"network"} if any(r.startswith("network.") for r in rules) else set()
    return sorted(layers)


def _said(step: dict[str, Any]) -> str:
    """One step in plain words, for the approver."""
    op = step["op"]
    words = {"chmod": f"chmod {step.get('change')}", "quarantine": "move into quarantine",
             "restore_pkg": f"put back from package {step.get('package')}", "edit": "disable lines in",
             "lock": "lock account", "remove_uid0": "remove the extra user id 0 account", "restart": "restart",
             "primary": "primary group to `users` for", "leave": f"take out of {step.get('group')}",
             "caps": "remove capabilities from", "unit": "stop and disable", "stop": "stop the processes of"}  # fmt: skip
    target = step.get("path") or step.get("account") or step.get("unit") or step.get("exe")
    return f"{words[op]} {target}"


def make_host_fix_plan(
    ctx: ServiceContext, selector: str, actor: str, criteria: Criteria, acknowledged: frozenset[str] = frozenset()
) -> dict[str, Any]:
    config = load_posture_config(ctx.home).config
    require_policy(config)
    selection = scanning._select(ctx, selector, acknowledged)
    posix, rows = scanning.scan_plan(ctx, selection, acknowledged)
    with_identity = tuple(h for h in posix if h.patch_user and h.patch_key)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no patch identity"}
             for h in posix if h not in with_identity]  # fmt: skip
    wanted = _wanted(ctx, with_identity, criteria)
    hosts = tuple(h for h in with_identity if h.host_id.lower() in wanted)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no finding posture fixes on this host"}
             for h in with_identity if h not in hosts]  # fmt: skip
    base = {
        "selector": selection.result.selector.raw,
        "not_planned": rows,
        "refused": scanning._refused(selection.result),
    }
    if not hosts:
        return {**base, "plan_id": None, "sha256": None, "status": "nothing to plan"}
    files = {h.name: f"hostfix-{n}.txt" for n, h in enumerate(hosts)}
    numbers: dict[str, dict[str, int]] = {}
    for h in hosts:
        lines = dict.fromkeys(r for a in wanted[h.host_id.lower()]["actions"] for r in _requests(a))
        numbers[h.name] = {request: n for n, request in enumerate(lines, 1)}
    inputs = {files[h.name]: "".join(f"{r}\n" for r in numbers[h.name]).encode() for h in hosts}
    extravars = {"posture_remediate_targets": files, "posture_remediate_timeout": CHECK_TIMEOUT}
    run, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars, identity="patch", inputs=inputs)
    trusted = not run.unexpected_hosts and run.status != "scope_violation"
    statuses = {r.host: r.status for r in run.hosts}
    plan_id = f"plan-{run.run_id}"
    entries, budget = [], MAX_PLAN_BYTES
    for h in hosts:
        entry = _entry(plan_id, h, wanted[h.host_id.lower()], run.outputs.get(h.name, {}),
                       trusted and statuses.get(h.name) == "ok", numbers[h.name])  # fmt: skip
        if entry.get("script") and (budget := budget - len(entry["script"]) - len(entry["undo"])) < 0:
            entry = {**entry, "status": "refused", "script": None, "undo": None,
                     "reasons": ["the plan's script budget is used up: plan fewer hosts"]}  # fmt: skip
        entries.append(entry)
    now, policy = ctx.now(), config.remediation
    plan = {
        "plan_version": 1, "plan_id": plan_id, "kind": "hostfix", "mode": "fix", "created_at": now.isoformat(),
        "created_by": actor, "expires_at": (now + timedelta(hours=policy.plan_ttl_hours)).isoformat(),
        "selector": selection.result.selector.raw, "scope_sha256": _sha256(read_limited(ctx.home.scope_file)),
        "check_run_id": run.run_id, "criteria": criteria.to_dict(), "scan_layers": _scan_layers(entries),
        "policy": {"max_fail_percentage": policy.max_fail_percentage, "reboot": policy.reboot}, "hosts": entries,
    }  # fmt: skip
    digest = plans.store(ctx.home, plan, actor)
    ready = [e["name"] for e in entries if e["status"] == "ready"]
    status = f"pending approval: {len(ready)} host(s) ready" if ready else "stored: no host is ready"
    return {**base, "plan_id": plan_id, "sha256": digest, "status": status, "warning": warning, "plan": plan}


def rollback_plan(ctx: ServiceContext, original: dict[str, Any], changed: set[str], actor: str) -> dict[str, Any]:
    """The undo of an applied host-fix plan, as its own plan (approved again): each changed host's
    undo script becomes its script."""
    config = load_posture_config(ctx.home).config
    now, policy = ctx.now(), config.remediation
    plan_id = f"plan-{_new_run_id(ctx)}"  # its own id; `undoes` names the plan it undoes
    entries = [{**{k: entry[k] for k in ("name", "host_id", "connect_target", "findings", "rules")},
                "status": "ready", "reasons": [], "notes": [f"undoes {original['plan_id']}"], "manual": [],
                "script": entry["undo"], "script_sha256": entry["undo_sha256"],
                "undo": entry["script"], "undo_sha256": entry["script_sha256"]}
               for entry in original["hosts"] if entry["name"] in changed and entry.get("undo")]  # fmt: skip
    plan = {
        "plan_version": 1, "plan_id": plan_id, "kind": original["kind"], "mode": "undo", "undoes": original["plan_id"],
        "created_at": now.isoformat(), "created_by": actor,
        "expires_at": (now + timedelta(hours=policy.plan_ttl_hours)).isoformat(), "selector": original["selector"],
        "scope_sha256": _sha256(read_limited(ctx.home.scope_file)), "criteria": original.get("criteria", {}),
        "scan_layers": original.get("scan_layers", ["integrity"]), "policy": original["policy"], "hosts": entries,
    }  # fmt: skip
    digest = plans.store(ctx.home, plan, actor)
    return {"plan_id": plan_id, "sha256": digest, "status": f"pending approval: {len(entries)} host(s) to undo",
            "plan": plan}  # fmt: skip


__all__ = ["QUARANTINE", "make_host_fix_plan", "rollback_plan", "scripts"]

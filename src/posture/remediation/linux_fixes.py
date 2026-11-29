"""Which change fixes a Linux finding: from the finding's own fields (its path, account, package or
port, never its free-text title, which is host-derived) to one action posture can make and undo.

`action(finding)` gives `(action, why_by_hand)`: exactly one is set. An action is a dict:
`{"action": <name>, "rule", "finding", **targets}`; the host check (remediate_hostfix_check.yml)
then reads what each target is now, and src/posture/remediation/host_fix_script.py writes the fix
and its undo. `why_by_hand` says why posture leaves a finding to a person; the guidance
(src/posture/remediation/guidance.py) still gives that person the exact commands.

Every action disables, restores from the package, or narrows; nothing is deleted:
- set-id or write bits removed (`drop_setid`, `drop_world_write`, `drop_others_write`), the sticky
  bit added to a folder everyone may write (`add_sticky`);
- an autostart entry, program, trust file or PAM file no package installed moved into a root-only
  quarantine (`quarantine`, `quarantine_running` also stops the processes running it);
- a file that differs from its package put back from the package (`restore_package_file`: the
  current copy is kept in quarantine);
- a line disabled in a file (`edit_file`: a cron line, a key, a sudo rule, a repository's options,
  sshd settings), the whole new content computed here and installed only over the exact file the
  check read, validated on the host (visudo, sshd -t) and kept for the undo;
- an account locked (`lock_account`), its primary group changed to `users`
  (`primary_group_users`), or taken out of a group (`leave_group`);
- an account other than root with user id 0 removed (`remove_uid0_account`): only when its finding
  is picked, as one an admin made on purpose is kept with an exception instead;
- file capabilities removed (`drop_caps`); the unit serving a clear-text port stopped and disabled
  (`disable_port_unit`); the processes of a packaged program serving a port for something no
  package installed stopped (`stop_listener`);
- a PAM module or program no package installed: the PAM lines that load or run it disabled, then
  it is quarantined (`edit_file` with `edit: pam`).
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?")
GROUP = ACCOUNT
SAFE_PATH = re.compile(r"/[^\x00-\x1f\x7f]{0,1023}")
KEY_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
CRON_DIGEST = re.compile(r"[0-9a-f]{16}")
SUDO_DIGEST = re.compile(r"#([0-9a-f]{12})$")
SUDO_PRINCIPAL = re.compile(r"ALL|%?#?[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}\$?")
PORT_RULE = re.compile(r"network\.cleartext\.([a-z0-9_-]{1,32})\.([0-9]{1,5})")
SSHD_FIX = {  # the finding's setting, and the value that fixes it (the safe value sshd documents)
    "triage.sshd_root_login": ("PermitRootLogin", "prohibit-password"),
    "triage.sshd_password_auth": ("PasswordAuthentication", "no"),
    "triage.sshd_empty_passwords": ("PermitEmptyPasswords", "no"),
    "triage.sshd_hostbased_auth": ("HostbasedAuthentication", "no"),
    "triage.sshd_rhosts_honoured": ("IgnoreRhosts", "yes"),
}
MODES = {
    "integrity.unexpected_suid": "drop_setid",
    "integrity.unowned_suid": "drop_setid",
    "integrity.writable_file": "drop_world_write",
    "integrity.mode_drift": "drop_world_write",
    "persistence.hijackable_autorun": "drop_others_write",
    "hardening.world_writable_dir": "add_sticky",
}
OPT_IN = {"integrity.unowned_program"}  # fixed only when picked by fingerprint: may be an admin's own tool
_INTERPRETER = re.compile(r"(?:python|perl|ruby|php|node|lua)[0-9.]*|(?:ba|da|z|k)?sh")  # runs a script it is given
_PROGRAM = "its program "  # posture's own wording for a listener whose program file is the problem
BY_HAND_DIVERSION = (
    "a local dpkg diversion put it there: `dpkg-divert --list` names it; remove the diversion "
    "(`dpkg-divert --rename --remove <path>`) once the file in its place is moved aside"
)


def _path(finding: dict[str, Any]) -> str:
    return str((finding.get("package") or {}).get("path") or "")


def _package(finding: dict[str, Any]) -> tuple[str, str]:
    package = finding.get("package") or {}
    return str(package.get("name") or ""), str(package.get("version") or "")


def _title(finding: dict[str, Any]) -> str:
    return str(((finding.get("posture") or {}).get("untrusted") or {}).get("title") or "")


def _base(finding: dict[str, Any], action: str, **targets: Any) -> dict[str, Any]:
    return {"action": action, "rule": str((finding.get("rule") or {}).get("id") or ""),
            "finding": finding["posture"]["fingerprint"], **targets}  # fmt: skip


def action(finding: dict[str, Any], picked: bool = False) -> tuple[dict[str, Any] | None, str | None]:
    """(the action that fixes this finding, None) or (None, why it is left to a person); (None, None)
    when the rule is not one posture fixes on a Linux host at all."""
    rule = str((finding.get("rule") or {}).get("id") or "")
    if rule.startswith(("integrity.", "persistence.", "access.", "hardening.")):
        return _file_action(finding, rule, picked)
    if rule.startswith("triage."):
        return _triage_action(finding, rule, picked)
    if match := PORT_RULE.fullmatch(rule):
        return _base(finding, "disable_port_unit", proto="tcp", port=int(match[2])), None
    return None, None


def _file_action(finding: dict[str, Any], rule: str, picked: bool) -> tuple[dict[str, Any] | None, str | None]:
    path, title = _path(finding), _title(finding)
    if rule == "persistence.unowned_listener":
        path = path.rpartition(":")[0]  # <program or unit>:<port>
    if not path or not SAFE_PATH.fullmatch(path):
        return None, "its path is missing or holds control characters: fix it by hand"
    # the title only ever routes a finding to a person or to its package, never chooses a target
    if "local dpkg diversion" in title:
        return None, BY_HAND_DIVERSION
    if rule in MODES:
        return _base(finding, MODES[rule], path=path), None
    if rule == "integrity.modified_package_file" or "differs from its package" in title:
        return _base(finding, "restore_package_file", path=path), None
    if "/security/" in path or "(pam)" in title:
        # PAM loads or runs it: its lines come out of the PAM files first (a missing module in a
        # stack locks everyone out), then it is quarantined
        if rule in OPT_IN and not picked:
            return None, None
        return _base(finding, "edit_file", edit="pam", path=path), None
    return _moved(finding, rule, path, title, picked)


def _moved(finding: dict[str, Any], rule: str, path: str, title: str, picked: bool) -> tuple[dict | None, str | None]:
    """Files no package installed: quarantined; repositories: their options edited."""
    if rule == "access.passwordless_login":  # its lines that let someone in are disabled (others may include it)
        return _base(finding, "edit_file", edit="pam_route", path=path), None
    if rule in ("access.host_trust", "persistence.unowned_autorun"):
        return _base(finding, "quarantine", path=path), None
    if rule == "persistence.unowned_listener":
        if _PROGRAM not in title:  # a packaged program serves it: stopped only when it is an interpreter
            port = _path(finding).rpartition(":")[2]
            if not port.isdigit() or not 0 < int(port) < 65536:
                return None, _ODD
            if not _INTERPRETER.fullmatch(path.rsplit("/", 1)[-1]):
                return None, ("a packaged service serves this port: its unit's own finding fixes it, or stop the "
                              "service by hand if it is not wanted")  # fmt: skip
            return _base(finding, "stop_listener", path=path, port=int(port)), None
        return _base(finding, "quarantine_running", path=path), None
    if rule in OPT_IN:
        return (_base(finding, "quarantine", path=path), None) if picked else (None, None)
    if rule in ("hardening.repo_unsigned", "hardening.repo_tls_unverified"):
        file, _, section = path.partition(" [")
        return _base(finding, "edit_file", edit="repo", path=file, section=section.rstrip("]")), None
    return None, None


_UNIT_DIRS = ("/etc/systemd/system/", "/run/systemd/system/")
_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}\.service")


def _in_unit_folder(path: str) -> bool:
    """A unit file directly in an admin's unit folder, or a .conf drop-in of a *.d folder directly in one.
    Whether systemd applies it to the flagged service is asked on the host (the check's W answer)."""
    folder, _, base = path.rpartition("/")
    if folder + "/" in _UNIT_DIRS:
        return True
    parent, _, name = folder.rpartition("/")
    return name.endswith(".d") and base.endswith(".conf") and parent + "/" in _UNIT_DIRS


NO_AUTH_BY_HAND = {  # a password its clients do not know would stop them: a person changes it with them
    "redis": (
        "set `requirepass` (and give it to redis's clients), or keep `protected-mode yes` and `bind 127.0.0.1 "
        "-::1` in its config, then restart redis"
    ),
    "postgresql": (
        "change `trust` to `scram-sha-256` on that pg_hba.conf line (after giving the role a password), then "
        "reload PostgreSQL (`systemctl reload postgresql`)"
    ),
}
UID0_PICK = (
    "an account with user id 0 may be one an admin made on purpose: name this finding "
    "(`remediate plan --finding FINGERPRINT`) to have posture remove it, or approve an exception to keep it"
)


def _service_action(finding: dict[str, Any], rule: str, name: str) -> tuple[dict[str, Any] | None, str | None]:
    if rule == "triage.service_runs_as_root":  # what moved it to root goes: the service runs as its package says
        if name.startswith("unit:"):  # nothing on disk sets root now: it runs as it was started, so a restart
            unit = name.removeprefix("unit:")
            return (_base(finding, "restart_service", unit=unit), None) if _SERVICE.fullmatch(unit) else (None, _ODD)
        service = _package(finding)[1]
        if not (SAFE_PATH.fullmatch(name) and posixpath.normpath(name) == name and _SERVICE.fullmatch(service)
                and _in_unit_folder(name)):  # fmt: skip
            return None, _ODD  # `..`, or a file that is not that unit's: never another service's
        return _base(finding, "quarantine", path=name, service=service), None
    return None, NO_AUTH_BY_HAND.get(name.split(":", 1)[0], _ODD)


def _triage_action(finding: dict[str, Any], rule: str, picked: bool) -> tuple[dict[str, Any] | None, str | None]:
    name, version = _package(finding)
    if rule == "triage.uid0_account" and name != "root":  # locking would leave its user id 0: it goes
        if not ACCOUNT.fullmatch(name):
            return None, _ODD
        return (_base(finding, "remove_uid0_account", account=name), None) if picked else (None, UID0_PICK)
    if rule in ("triage.uid0_account", "triage.account_no_password"):
        if name == "root":  # never auto-lock root (it would lock the host out); a person decides
            return None, "set or lock root's password by hand: posture will not lock root automatically"
        return (_base(finding, "lock_account", account=name), None) if ACCOUNT.fullmatch(name) else (None, _ODD)
    if rule == "triage.root_ssh_key":
        accounts = [a for a in name.split(",") if a]
        if not accounts or not all(ACCOUNT.fullmatch(a) for a in accounts) or not KEY_FINGERPRINT.fullmatch(version):
            return None, _ODD
        return _base(finding, "edit_file", edit="key", accounts=accounts, key=version), None
    if rule in ("triage.cron_fetch_and_run", "triage.cron_temp_path"):
        if not SAFE_PATH.fullmatch(name) or not CRON_DIGEST.fullmatch(version):
            return None, _ODD
        return _base(finding, "edit_file", edit="cron", path=name, line=version), None
    if rule in ("triage.service_runs_as_root", "triage.service_no_auth"):
        return _service_action(finding, rule, name)
    if rule == "triage.risky_capability":
        return (_base(finding, "drop_caps", path=name), None) if SAFE_PATH.fullmatch(name) else (None, _ODD)
    return _policy_action(finding, rule, name, version)


def _policy_action(finding: dict[str, Any], rule: str, name: str, version: str) -> tuple[dict | None, str | None]:
    """sshd settings, sudo rules and admin groups."""
    if rule in SSHD_FIX:
        keyword, value = SSHD_FIX[rule]
        return _base(finding, "edit_file", edit="sshd", path="/etc/ssh/sshd_config", keyword=keyword, value=value,
                     match=version.endswith("(Match)")), None  # fmt: skip
    if rule == "triage.sudo_root_rule":
        digest = SUDO_DIGEST.search(version)
        if not digest or not SUDO_PRINCIPAL.fullmatch(name):
            return None, _ODD
        return _base(finding, "edit_file", edit="sudo", principal=name, digest=digest[1]), None
    if rule == "triage.admin_primary_group":
        return _account_action(finding, "primary_group_users", name, version)
    if rule == "triage.service_account_admin":
        return _account_action(finding, "leave_group", name, version)
    return None, None


_ODD = "posture cannot name its target safely (an odd account, path or key): fix it by hand"


def _account_action(finding: dict[str, Any], kind: str, account: str, group: str) -> tuple[dict | None, str | None]:
    if not ACCOUNT.fullmatch(account) or not GROUP.fullmatch(group):
        return None, _ODD
    return _base(finding, kind, account=account, group=group), None

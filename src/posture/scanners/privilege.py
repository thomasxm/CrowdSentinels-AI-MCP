"""Who can become root on a Linux host: every sudo rule and every admin route, judged by effect.

Input: the sudo files collect_triage.yml frames (every file sudo reads by default: /etc/sudoers and
/etc/sudoers.d), and the account and group lists (getent). Every byte is the host's: data only.

No list of "dangerous commands": a program that can open a shell is as good as root, and almost
any program can. So every rule that lets an account other than root run something as root is
reported, and judged by what it allows, not by which program it names:
- `triage.sudo_root_rule` (integrity layer, high): no password asked (NOPASSWD), or granted to
  every account (ALL), or to a service account (a system user id, or a shell that cannot log in);
- `triage.sudo_root_rule` (triage layer, info): any other rule (a person's password is asked);
  inventory, so a new or changed rule shows as new;
- `triage.sudo_include` / `triage.sudo_no_authenticate` (integrity, high): sudo made to read a
  file outside its own folder, or its password check turned off.

Admin groups are the groups the rules themselves grant root to (`%sudo ALL=...`), not a fixed
list; their members count by primary group (the user file) as well as by the group file's member
list, which is the one an account added with a primary admin group is missing from:
- `triage.admin_primary_group` (integrity, high): root through the account's primary group;
- `triage.service_account_admin` (integrity, high): a service account in an admin group;
- `triage.admin_account` (triage, low; medium for groups that give root by their device or
  socket: docker, lxd, disk): the normal admins, as inventory.

Rules posture's own onboarding writes (its scan and patch accounts, in its own files) are named as
such (info), never mistaken for an attacker's or hidden.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from src.posture.scanners.triage import INTEGRITY, TRIAGE, _finding, _rule, _sudo_lines, _text

DEFAULT_ADMIN_GROUPS = ("sudo", "wheel", "admin")  # when no sudo rule could be read: the distributions' own
DEVICE_ADMIN_GROUPS = {"docker": "medium", "lxd": "medium", "disk": "medium"}  # root by a socket or device
MAX_ALIAS_DEPTH = 8
MAX_ITEMS_PER_LIST = 256
SYSTEM_UID_MAX = 999
NO_LOGIN_SHELLS = re.compile(r"(?:^|/)(?:nologin|false|sync|halt|shutdown)$")
_ALIAS_LINE = re.compile(r"^(User|Runas|Host|Cmnd|Cmd)_Alias\s+(.*)$")
_ALIAS_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
_DEFAULTS = re.compile(r"^Defaults(?:[\s:!>@]|$)")
_INCLUDE = re.compile(r"^[#@]include(?:dir)?\s+(\S+)")
_SPEC = re.compile(r"^(?P<users>\S+)\s+(?P<rest>[^=\s][^=]*=.*)$")
_GROUPS = re.compile(r"\s*:\s*(?=[^\s=:,()]+\s*=)")  # `host=cmds : host=cmds`
_RUNAS = re.compile(r"^\(([^)]*)\)\s*")
_OPTION = re.compile(r"^(?:CHROOT|CWD|ROLE|TYPE|TIMEOUT|NOTBEFORE|NOTAFTER|APPARMOR_PROFILE)=\S+\s*")
_TAG = re.compile(
    r"^(NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|NOLOG_OUTPUT|MAIL|NOMAIL|"
    r"FOLLOW|NOFOLLOW|INTERCEPT|NOINTERCEPT)\s*:\s*"
)


@dataclass(frozen=True)
class Rule:
    path: str
    principals: tuple[str, ...]  # user, #uid, %group, %#gid, +netgroup or ALL; negated ones are left out
    commands: tuple[str, ...]  # what may be run as root (ALL, a path with its arguments, sudoedit ...)
    nopasswd: bool


@dataclass
class Sudoers:
    rules: list[Rule]
    includes: list[tuple[str, str]]  # (file, target) outside sudo's own folder
    no_authenticate: list[tuple[str, str]]  # (file, the Defaults line)
    read: bool  # some sudo file was read at all


def _items(text: str) -> list[str]:
    """The items of a sudoers list: split at commas that are neither escaped (`\\,`) nor inside a
    run-as list's parentheses."""
    items, current, depth, escaped = [], [], 0, False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            current.append(char)
            escaped = True
        elif char == "(":
            depth += 1
            current.append(char)
        elif char == ")":
            depth = max(0, depth - 1)
            current.append(char)
        elif char == "," and depth == 0:
            items.append("".join(current).strip())
            current = []
            if len(items) >= MAX_ITEMS_PER_LIST:
                break
        else:
            current.append(char)
    items.append("".join(current).strip())
    return [item for item in items if item][:MAX_ITEMS_PER_LIST]


def _aliases(lines: list[str]) -> dict[str, dict[str, list[str]]]:
    found: dict[str, dict[str, list[str]]] = {"User": {}, "Runas": {}, "Host": {}, "Cmnd": {}}
    for line in lines:
        match = _ALIAS_LINE.match(line)
        if not match:
            continue
        kind = "Cmnd" if match[1] == "Cmd" else match[1]
        for part in re.split(r"\s*:\s*(?=[A-Z][A-Z0-9_]*\s*=)", match[2]):
            name, _, value = part.partition("=")
            if _ALIAS_NAME.fullmatch(name.strip()):
                found[kind][name.strip()] = _items(value)
    return found


def _expand(items: list[str], table: dict[str, list[str]], depth: int = 0) -> list[str]:
    """Positive items with aliases replaced (negated ones dropped: they only narrow a list)."""
    out: list[str] = []
    for item in items:
        if item.startswith("!"):
            continue
        if item in table and depth < MAX_ALIAS_DEPTH:
            out += _expand(table[item], table, depth + 1)
        else:
            out.append(item)
    return out[:MAX_ITEMS_PER_LIST]


def _runs_as_root(runas: str | None, table: dict[str, list[str]]) -> bool:
    """No run-as list means root (sudo's default); `( :group)` alone means the account itself."""
    if runas is None:
        return True
    users = runas.split(":", 1)[0]
    if not users.strip():
        return False
    raw = _items(users)
    if any(item.replace(" ", "") in ("!root", "!#0") for item in raw):
        return False
    return any(item in ("ALL", "root", "#0") for item in _expand(raw, table))


def _commands(text: str, aliases: dict[str, dict[str, list[str]]]) -> list[tuple[bool, bool, str]]:
    """(as root, no password, command) for each command of one `host = ...` group; a run-as list
    and tags carry on to the commands after them, as in sudo."""
    out, runas, nopasswd = [], None, False
    for spec in _items(text):
        if match := _RUNAS.match(spec):
            runas, spec = match[1], spec[match.end() :]
        while match := _OPTION.match(spec):
            spec = spec[match.end() :]
        while match := _TAG.match(spec):
            nopasswd = True if match[1] == "NOPASSWD" else (False if match[1] == "PASSWD" else nopasswd)
            spec = spec[match.end() :]
        command = spec.strip()
        if not command or command.startswith("!"):
            continue
        root = _runs_as_root(runas, aliases["Runas"])
        for name in _expand([command], aliases["Cmnd"]):
            out.append((root, nopasswd, name))
    return out


def parse(listed: list[tuple[str, str, str, list[str] | None]]) -> Sudoers:
    every = [(path, line) for path, _u, _m, lines in listed for line in _sudo_lines(lines or [])]
    aliases = _aliases([line for _, line in every])
    found = Sudoers([], [], [], any(lines is not None for *_, lines in listed))
    for path, line in every:
        if include := _INCLUDE.match(line):
            target = include[1]
            if not (target in ("/etc/sudoers", "/etc/sudoers.d") or target.startswith("/etc/sudoers.d/")):
                found.includes.append((path, target))
            continue
        if _DEFAULTS.match(line):
            if re.search(r"(?:^|[\s,])!\s*authenticate\b", line[8:]):
                found.no_authenticate.append((path, line))
            continue
        if _ALIAS_LINE.match(line):
            continue
        spec = _SPEC.match(re.sub(r"(?<!\\),\s+", ",", line))
        if not spec:
            continue
        principals = tuple(_expand(_items(spec["users"]), aliases["User"]))
        for group in _GROUPS.split(spec["rest"]):
            commands = _commands(group.partition("=")[2], aliases)
            for nopasswd in (True, False):
                names = tuple(c for root, np, c in commands if root and np is nopasswd)
                if names and principals:
                    found.rules.append(Rule(path, principals, names, nopasswd))
    return found


def _accounts(passwd: str) -> dict[str, tuple[str, str, str]]:
    """name -> (uid, primary gid, shell)."""
    found = {}
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[0]:
            found[parts[0]] = (parts[2], parts[3], parts[6])
    return found


def _groups(group: str) -> dict[str, tuple[str, list[str]]]:
    """name -> (gid, members of the member list)."""
    found = {}
    for line in group.splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0]:
            found[parts[0]] = (parts[2], [m for m in parts[3].split(",") if m])
    return found


def service_account(entry: tuple[str, str, str] | None) -> bool:
    """A system user id (1 to 999) or a shell that cannot log in: an account for a program, not a person."""
    if entry is None:
        return False
    uid, _gid, shell = entry
    return (uid.isdigit() and 0 < int(uid) <= SYSTEM_UID_MAX) or bool(NO_LOGIN_SHELLS.search(shell.strip()))


def _who(principal: str) -> str:
    if principal == "ALL":
        return "every account"
    if principal.startswith("%"):
        return f"members of group {principal[1:]}"
    return f"account {principal}"


def _own(rule: Rule, principal: str, own: dict[str, tuple[str, str]]) -> str | None:
    """Which of posture's own accounts this rule is for, when it is posture's own (its file, its
    account, its command)."""
    user, kind = own.get(rule.path, ("", ""))
    if principal != user:
        return None
    if kind == "patch":
        return kind
    if kind == "scan" and all(c.startswith("/usr/bin/oscap xccdf eval ") for c in rule.commands):
        return kind
    return None


def _rule_finding(host_id: str, rule: Rule, principal: str, accounts: dict, own: dict) -> dict[str, Any] | None:
    if principal in ("root", "#0", "%root"):
        return None
    what = "everything" if "ALL" in rule.commands else ", ".join(rule.commands)
    where, how = _text(rule.path, 80), "without a password" if rule.nopasswd else "with a password"
    title = f"{_who(principal)} may run {what} as root {how} ({where})"
    name, version = _text(principal, 64), _text(f"{rule.path}: {what}", 256)
    if kind := _own(rule, principal, own):
        return _finding(host_id, _rule("triage.sudo_root_rule", "info", f"posture's own {kind} account: {title}",
                                       TRIAGE), name, version)  # fmt: skip
    service = not principal.startswith(("%", "+")) and principal != "ALL" and service_account(accounts.get(principal))
    if rule.nopasswd or principal == "ALL" or service:
        why = "a service account " if service else ""
        return _finding(host_id, _rule("triage.sudo_root_rule", "high", f"{why}{title}", INTEGRITY), name, version)
    return _finding(host_id, _rule("triage.sudo_root_rule", "info", title, TRIAGE), name, version)


def admin_groups(sudoers: Sudoers, groups: dict[str, tuple[str, list[str]]]) -> set[str]:
    """Groups a rule grants root to (by name or %#gid); the distributions' defaults when no sudo
    file could be read."""
    if not sudoers.read:
        return set(DEFAULT_ADMIN_GROUPS)
    by_gid = {gid: name for name, (gid, _members) in groups.items()}
    found = set()
    for rule in sudoers.rules:
        for principal in rule.principals:
            if principal.startswith("%#"):
                found.add(by_gid.get(principal[2:], ""))
            elif principal.startswith("%") and not principal.startswith("%:"):
                found.add(principal[1:])
    return {g for g in found if g and g != "root"}


def _admins(host_id: str, sudoers: Sudoers, accounts: dict, groups: dict) -> list[dict[str, Any]]:
    found = []
    wanted = dict.fromkeys(admin_groups(sudoers, groups), "low") | DEVICE_ADMIN_GROUPS
    for name, severity in sorted(wanted.items()):
        gid, members = groups.get(name, ("", []))
        primary = sorted(user for user, (_uid, pgid, _sh) in accounts.items() if gid and pgid == gid)
        for user in sorted(set(members) | set(primary)):
            who = _text(user, 64)
            if user in primary and user not in members:
                base = _rule("triage.admin_primary_group", "high",
                             f"{who} can become root through its primary group {name} (the group's member list does not show it)",
                             INTEGRITY)  # fmt: skip
            elif service_account(accounts.get(user)):
                base = _rule("triage.service_account_admin", "high", f"service account {who} is in {name}", INTEGRITY)
            else:
                base = _rule("triage.admin_account", severity, f"{who} is in {name}", TRIAGE)
            found.append(_finding(host_id, base, user, name))
    return found


def findings(host_id: str, listed: list[tuple[str, str, str, list[str] | None]], passwd: str, group: str,
             own: dict[str, tuple[str, str]] | None = None) -> list[dict[str, Any]]:  # fmt: skip
    """Every route to root the sudo files, the account list and the group list show. `own`:
    posture's own sudo files, {path: (account, "scan" | "patch")}."""
    sudoers, accounts, groups = parse(listed), _accounts(passwd), _groups(group)
    found = [_finding(host_id, _rule("triage.sudo_include", "high", f"{_text(path, 80)} makes sudo read {_text(target, 100)}",
                                     INTEGRITY), target, path) for path, target in sudoers.includes]  # fmt: skip
    found += [_finding(host_id, _rule("triage.sudo_no_authenticate", "high",
                                      f"{_text(path, 80)} turns off sudo's password check: {_text(line, 120)}", INTEGRITY),
                       "Defaults", path) for path, line in sudoers.no_authenticate]  # fmt: skip
    for rule in sudoers.rules:
        for principal in rule.principals:
            if (item := _rule_finding(host_id, rule, principal, accounts, own or {})) is not None:
                found.append(item)
    return found + _admins(host_id, sudoers, accounts, groups)

"""Who can become root on a Linux host: every sudo rule and every admin route, judged by effect.

Input: sudo's own reading of its policy (`cvtsudoers -f json -e`: includes followed, aliases
expanded, exactly as sudo parses it), the sudo files collect_triage.yml frames, and the account
and group lists (getent). Every byte is the host's: data only. Where the host has no cvtsudoers,
posture's own simpler reader of the files is used, and the result is partial (it retires nothing).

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

import hashlib
import json
import posixpath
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
    partial: str | None = None  # why this reading cannot retire findings


# posture's own rules, exactly as onboarding writes them (src/posture/onboarding.py)
OWN_SCAN_COMMAND = re.compile(
    r"/usr/bin/oscap xccdf eval --progress --profile xccdf_org\.ssgproject\.content_profile_[a-z0-9_]{1,50} "
    r"/usr/share/xml/scap/ssg/content/ssg-[a-z0-9.-]{1,40}-ds\.xml"
)
MAX_EXPANDED = 20_000  # alias items expanded per file set: beyond it the reading is partial
MAX_LINE = 16_384
MAX_PRINCIPALS = 4096  # accounts one rule names: beyond it the reading is partial, never silently cut
# cvtsudoers' keys for each kind of entry, and the sudoers spelling posture reports them in
_PRINCIPALS = (("username", ""), ("usergroup", "%"), ("userid", "#"), ("usergid", "%#"), ("usergroupid", "%#"),
               ("netgroup", "+"), ("nonunixgroup", "%:"), ("nonunixgid", "%:#"), ("nonunixgroupid", "%:#"))  # fmt: skip
MAX_RULE_FINDINGS = 5000  # per host: beyond it the reading is partial (a crafted policy cannot flood the judge)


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


def _expand(
    items: list[str], table: dict[str, list[str]], depth: int = 0, budget: list[int] | None = None
) -> list[str]:
    """Positive items with aliases replaced (negated ones dropped: they only narrow a list), within
    a shared budget of expanded items (nested aliases grow exponentially)."""
    budget = budget if budget is not None else [MAX_EXPANDED]
    out: list[str] = []
    for item in items:
        if budget[0] <= 0:
            break
        budget[0] -= 1
        if item.startswith("!"):
            continue
        if item in table and depth < MAX_ALIAS_DEPTH:
            out += _expand(table[item], table, depth + 1, budget)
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
    out: list[tuple[bool, bool, str]] = []
    runas, nopasswd = None, False
    for item in _items(text):
        spec = item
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
        out.extend((root, nopasswd, name) for name in _expand([command], aliases["Cmnd"]))
    return out


def _outside_sudo(target: str) -> bool:
    """An include outside sudo's own folder (after `..` is resolved, as the kernel would)."""
    resolved = posixpath.normpath("/" + target.lstrip("/")) if target.startswith("/") else target
    return not (resolved in ("/etc/sudoers", "/etc/sudoers.d") or resolved.startswith("/etc/sudoers.d/"))


def file_checks(listed: list[tuple[str, str, str, list[str] | None]]) -> tuple[list, list]:
    """(includes outside sudo's folder, `Defaults !authenticate` lines), from the files themselves."""
    includes, no_auth = [], []
    for path, _u, _m, lines in listed:
        for line in _sudo_lines(lines or []):
            if include := _INCLUDE.match(line):
                if _outside_sudo(include[1]):
                    includes.append((path, include[1]))
            elif _DEFAULTS.match(line) and re.search(r"(?:^|[\s,])!\s*authenticate\b", line[8:]):
                no_auth.append((path, line))
    return includes, no_auth


def parse(listed: list[tuple[str, str, str, list[str] | None]]) -> Sudoers:
    """Posture's own simpler reading of the sudo files, for hosts without sudo's own reader: never
    complete (sudo's grammar has more corners than a second reader can match)."""
    every = [
        (path, line) for path, _u, _m, lines in listed for line in _sudo_lines(lines or []) if len(line) <= MAX_LINE
    ]
    aliases = _aliases([line for _, line in every])
    found = Sudoers([], *file_checks(listed), any(lines is not None for *_, lines in listed),
                    partial="sudo's own reader (cvtsudoers) gave nothing: read by posture's simpler reader")  # fmt: skip
    budget = [MAX_EXPANDED]
    for path, line in every:
        found.rules.extend(line_rules(path, line, aliases, budget))
    return found


def line_rules(path: str, line: str, aliases: dict[str, dict[str, list[str]]], budget: list[int]) -> list[Rule]:
    """The root rules one logical sudoers line gives, with the policy's aliases (`aliases`, read once
    for all its files) and a budget of expanded items shared by the caller."""
    if _INCLUDE.match(line) or _DEFAULTS.match(line) or _ALIAS_LINE.match(line):
        return []
    spec = _SPEC.match(re.sub(r"(?<!\\),\s+", ",", line))
    if not spec:
        return []
    principals = tuple(_expand(_items(spec["users"]), aliases["User"], budget=budget))
    rules = []
    for group in _GROUPS.split(spec["rest"]):
        commands = _commands(group.partition("=")[2], aliases)
        for nopasswd in (True, False):
            names = tuple(c for root, np, c in commands if root and np is nopasswd)
            if names and principals:
                rules.append(Rule(path, principals, names, nopasswd))
    return rules


def _value(value: Any) -> str:
    """A cvtsudoers value as text (0 stays "0")."""
    return "".join(c for c in str(value) if c.isprintable())[:128] if isinstance(value, str | int) else ""


def _principal(item: Any) -> str | None:
    """One positive entry of a cvtsudoers user list, as sudoers writes it (negated ones narrow)."""
    if not isinstance(item, dict) or item.get("negated"):
        return None
    for key, prefix in _PRINCIPALS:
        if key in item and (value := _value(item[key])):
            return "ALL" if key == "username" and value == "ALL" else prefix + value
    return None


def _policy_runs_as_root(spec: dict[str, Any], root_groups: set[str], root_gids: set[str]) -> bool | None:
    """sudo's own matching of a run-as list against root: no list means root (its default), only a
    group list means the account itself; otherwise the last entry that names root decides. None:
    the list is longer than posture reads (the reading is partial)."""
    users, groups = spec.get("runasusers"), spec.get("runasgroups")
    if not isinstance(users, list) or not users:
        return not groups
    if len(users) > MAX_ITEMS_PER_LIST * 4:
        return None
    allowed = False
    for item in users:
        if not isinstance(item, dict):
            continue
        name, group = _value(item.get("username", "")), _value(item.get("usergroup", ""))
        names_root = (
            name == "ALL" or name.lower() == "root"
            or _value(item.get("userid", "")) == "0"
            or group == "ALL" or (group and group in root_groups)
            or _value(item.get("usergid", item.get("usergroupid", ""))) in root_gids
        )  # fmt: skip
        if names_root:
            allowed = not item.get("negated", False)
    return allowed


def _command(item: Any) -> str:
    if not isinstance(item, dict) or item.get("negated"):
        return ""
    command = _text(item.get("command"), 1024)
    return f"{command} {_text(item['args'], 1024)}" if item.get("args") else command


def _lists(*values: Any) -> bool:
    return all(isinstance(v, list) for v in values)


def _authenticate(options: Any, value: bool) -> bool:
    """Whether an Options list sets `authenticate` to `value` (NOPASSWD: False; PASSWD: True)."""
    return isinstance(options, list) and any(isinstance(o, dict) and o.get("authenticate") is value for o in options)


def _policy_parts(text: str) -> tuple[list[dict], list[dict]] | None:
    """(User_Specs, Defaults) of cvtsudoers' JSON, or None when it is not JSON or not that shape."""
    try:
        data = json.loads(text) if text.strip() else None
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    specs, defaults = data.get("User_Specs", []), data.get("Defaults", [])
    if not _lists(specs, defaults) or not all(isinstance(x, dict) for x in [*specs, *defaults]):
        return None
    return specs, defaults


def _no_authenticate(defaults: list[dict]) -> list[tuple[str, str]]:
    """A `Defaults !authenticate` line for each Defaults entry that sets it."""
    found = []
    for entry in defaults:
        if _authenticate(entry.get("Options"), False):
            raw = entry.get("Binding")
            binding = raw if isinstance(raw, list) else []
            bound = [b for b in (_principal(x) for x in binding) if b]
            found.append(("sudo policy", f"Defaults{':' + ','.join(bound) if bound else ''} !authenticate"))
    return found


def _spec_rules(
    spec: dict, everyone: bool, root_groups: set[str], root_gids: set[str]
) -> tuple[list[Rule], str | None] | None:
    """The root rules of one User_Spec and the last reason it was read only in part, or None when
    it is not the shape cvtsudoers writes."""
    users, cmnds = spec.get("User_List", []), spec.get("Cmnd_Specs", [])
    if not _lists(users, cmnds):
        return None
    rules, partial = [], None
    if len(users) > MAX_PRINCIPALS or len(cmnds) > MAX_ITEMS_PER_LIST:
        partial = "a sudo rule is longer than posture reads"
    principals = tuple(dict.fromkeys(p for p in map(_principal, users[:MAX_PRINCIPALS]) if p))
    for cmnd in cmnds[:MAX_ITEMS_PER_LIST]:
        if not isinstance(cmnd, dict) or not _lists(cmnd.get("Commands", [])):
            return None
        root = _policy_runs_as_root(cmnd, root_groups, root_gids)
        if root is None:
            partial = "a sudo run-as list is longer than posture reads"
        if not root:
            continue
        commands = tuple(c for c in map(_command, cmnd.get("Commands") or []) if c)
        if len(commands) > MAX_ITEMS_PER_LIST * 4:
            partial = "a sudo rule lists more commands than posture reads"
        options = cmnd.get("Options")
        nopasswd = _authenticate(options, False) or (everyone and not _authenticate(options, True))
        if commands and principals:
            rules.append(Rule("sudo policy", principals, commands[: MAX_ITEMS_PER_LIST * 4], nopasswd))
    return rules, partial


def from_policy(text: str, root_groups: set[str], root_gids: set[str]) -> Sudoers | None:
    """sudo's own reading of its policy (`cvtsudoers -f json -e`), or None when it is not usable
    (not JSON, or any part of it not the shape cvtsudoers writes)."""
    parts = _policy_parts(text)
    if parts is None:
        return None
    specs, defaults = parts
    everyone = any(_authenticate(e.get("Options"), False) and not e.get("Binding") for e in defaults)
    rules: list[Rule] = []
    partial = "the sudo policy has more rules than posture reads" if len(specs) > MAX_EXPANDED else None
    for spec in specs[:MAX_EXPANDED]:
        read = _spec_rules(spec, everyone, root_groups, root_gids)
        if read is None:
            return None
        spec_rules, spec_partial = read
        rules.extend(spec_rules)
        partial = spec_partial or partial
    return Sudoers(rules, [], _no_authenticate(defaults), True, partial)


def _root_groups(accounts: dict, groups: dict) -> tuple[set[str], set[str]]:
    """(names, ids) of the groups root belongs to: run-as `%group` naming one of them reaches root."""
    gid = (accounts.get("root") or ("0", "0", ""))[1]
    names = {name for name, (g, members) in groups.items() if g in (gid, "0") or "root" in members}
    return names | {"root"}, {g for name, (g, _m) in groups.items() if name in names} | {"0", gid}


def reading(listed: list, policy: str | None, passwd: str, group: str) -> Sudoers:
    """sudo's own reading when the host gave one, else posture's simpler one (partial)."""
    accounts, groups = _accounts(passwd), _groups(group)
    sudoers = from_policy(policy or "", *_root_groups(accounts, groups))
    if sudoers is None:
        return parse(listed)
    includes, no_auth = file_checks(listed)
    sudoers.includes = includes
    sudoers.no_authenticate = sudoers.no_authenticate or no_auth
    if not sudoers.rules and parse(listed).rules:  # sudo's reading says nothing where the files say more
        sudoers.partial = "sudo's own reading of its policy and its files disagree"
    return sudoers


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


def _own(rule: Rule, principal: str, own: dict[str, str]) -> str | None:
    """Which of posture's own accounts this rule is for, when it is exactly what onboarding writes:
    the patch account may run everything as root without a password; the scan account only
    OpenSCAP's evaluation of the benchmark content, as one exact command."""
    if not rule.nopasswd:
        return None
    if principal == own.get("patch") and rule.commands == ("ALL",):
        return "patch"
    if principal == own.get("scan") and all(OWN_SCAN_COMMAND.fullmatch(c) for c in rule.commands):
        return "scan"
    return None


def _rule_finding(host_id: str, rule: Rule, principal: str, accounts: dict, own: dict) -> dict[str, Any] | None:
    if principal in ("root", "#0"):
        return None
    full = ", ".join(rule.commands)
    what = "everything" if "ALL" in rule.commands else full
    where, how = _text(rule.path, 80), "without a password" if rule.nopasswd else "with a password"
    title = f"{_who(principal)} may run {what} as root {how} ({where})"
    # the identity is what the rule grants, not where it was read: sudo's own reader and the file
    # reader name the same rule the same way, so a host moving between them churns nothing
    digest = hashlib.sha256(f"{rule.nopasswd}\0{full}".encode()).hexdigest()[:12]
    name, version = _text(principal, 64), _text(what, 200) + f" #{digest}"
    if kind := _own(rule, principal, own):
        return _finding(host_id, _rule("triage.sudo_root_rule", "info", f"posture's own {kind} account: {title}",
                                       TRIAGE), name, version)  # fmt: skip
    user = principal.removeprefix("#")
    entry = (
        next((e for n, e in accounts.items() if e[0] == user), None)
        if principal.startswith("#")
        else accounts.get(user)
    )
    service = not principal.startswith(("%", "+")) and principal != "ALL" and service_account(entry)
    if rule.nopasswd or principal == "ALL" or service:
        why = "a service account " if service else ""
        return _finding(host_id, _rule("triage.sudo_root_rule", "high", f"{why}{title}", INTEGRITY), name, version)
    return _finding(host_id, _rule("triage.sudo_root_rule", "info", title, TRIAGE), name, version)


def admin_groups(sudoers: Sudoers, groups: dict[str, tuple[str, list[str]]]) -> set[str]:
    """Groups a rule grants root to (by name or %#gid); the distributions' defaults when no sudo
    file could be read."""
    if not sudoers.read:
        return set(DEFAULT_ADMIN_GROUPS)
    defaults = set(DEFAULT_ADMIN_GROUPS) if sudoers.partial else set()  # an incomplete reading names too few
    by_gid = {gid: name for name, (gid, _members) in groups.items()}
    found = set()
    for rule in sudoers.rules:
        for principal in rule.principals:
            if principal.startswith("%#"):
                found.add(by_gid.get(principal[2:], ""))
            elif principal.startswith("%") and not principal.startswith("%:"):
                found.add(principal[1:])
    return {g for g in found | defaults if g}


def _admins(host_id: str, sudoers: Sudoers, accounts: dict, groups: dict) -> list[dict[str, Any]]:
    found = []
    wanted = dict.fromkeys(admin_groups(sudoers, groups), "low") | DEVICE_ADMIN_GROUPS
    for name, severity in sorted(wanted.items()):
        gid, members = groups.get(name, ("", []))
        primary = sorted(user for user, (_uid, pgid, _sh) in accounts.items() if gid and pgid == gid)
        for user in sorted((set(members) | set(primary)) - {"root"}):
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
             own: dict[str, str] | None = None, policy: str | None = None) -> list[dict[str, Any]]:  # fmt: skip
    """Every route to root sudo's policy (`policy`: cvtsudoers' JSON), the sudo files, the account
    list and the group list show. `own`: posture's own accounts, {"scan": name, "patch": name}."""
    sudoers, accounts, groups = reading(listed, policy, passwd, group), _accounts(passwd), _groups(group)
    found = [_finding(host_id, _rule("triage.sudo_include", "high", f"{_text(path, 80)} makes sudo read {_text(target, 100)}",
                                     INTEGRITY), target, path) for path, target in sudoers.includes]  # fmt: skip
    found += [_finding(host_id, _rule("triage.sudo_no_authenticate", "high",
                                      f"{_text(path, 80)} turns off sudo's password check: {_text(line, 120)}", INTEGRITY),
                       "Defaults", path) for path, line in sudoers.no_authenticate]  # fmt: skip
    budget = MAX_RULE_FINDINGS  # accounts named by rules, the count partial() checks too
    for rule in sudoers.rules:
        for principal in rule.principals[:budget]:
            if (item := _rule_finding(host_id, rule, principal, accounts, own or {})) is not None:
                found.append(item)
        budget -= len(rule.principals)
        if budget <= 0:
            break
    return found + _admins(host_id, sudoers, accounts, groups)


def partial(listed: list, policy: str | None, passwd: str, group: str) -> str | None:
    """Why this host's sudo reading cannot retire findings, or None."""
    sudoers = reading(listed, policy, passwd, group)
    if sum(len(rule.principals) for rule in sudoers.rules) > MAX_RULE_FINDINGS:
        return "the sudo policy grants more than posture reports on one host"
    return sudoers.partial

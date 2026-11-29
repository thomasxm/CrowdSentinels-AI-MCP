"""Triage: what an attacker on a Linux host changes first, read in seconds.

Input: the outputs of collect_triage.yml (getent, find + base64 with a per-run marker, getcap, the
kernel's socket tables). Every byte comes from a host that may be compromised: data, never
instructions. Each file arrives as a header line carrying a marker posture chose for this run,
then its content in base64 on one line, so no file content can pass for a header.

Findings (ruleset `posture`, scanners `posture-triage-<family>`):
- integrity layer, IR leads (an attacker's first changes):
  - `triage.uid0_account`: an account other than root with user id 0;
  - `triage.root_ssh_key`: a key that may log in to an account with user id 0 (one per key);
  - every route to root (the sudo family, scanners/privilege.py): every sudo rule that lets an
    account other than root act as root, judged from sudo's own reading of its policy by what it
    allows; admins through their primary group; service accounts with root;
  - `triage.cron_fetch_and_run` / `triage.cron_temp_path`: a cron line that downloads and runs
    code, or runs a program or script from /tmp, /var/tmp or /dev/shm;
  - `triage.risky_capability`: a file capability that grants root powers;
- triage layer, what is there now (a new one shows as new): every other authorized SSH key,
  the admins (members of the groups the sudo rules name; docker, lxd, disk), the password-protected
  sudo rules, listening sockets;
- hardening layer: sshd allowing root login, password logins or empty passwords (also when only
  a Match block allows it).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import itertools
import posixpath
import re
import shlex
from typing import Any

from src.posture.scanners.sshd_config import (  # noqa: F401 - part of this module's interface
    MAX_DROP_INS,
    MAX_INCLUDE_PATTERNS,
    MAX_SSHD_WORK,
    SshdConfig,
    read_sshd,
    sshd_settings,
)

RULESET, SCANNER = "posture", "posture-triage"
INTEGRITY, TRIAGE, HARDENING = "integrity", "triage", "hardening"
RISKY_CAPS = ("cap_setuid", "cap_setgid", "cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_dac_override",
              "cap_dac_read_search", "cap_chown", "cap_fowner", "cap_sys_rawio", "cap_setfcap", "cap_setpcap",
              "cap_bpf")  # fmt: skip
TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")  # noqa: S108 - the hosts' folders anyone may write, checked there
INTERPRETERS = re.compile(r"(?:ba|da|z|k|c|tc)?sh|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node|lua[0-9.]*")
RUNNERS = {
    "sudo",
    "nohup",
    "exec",
    "env",
    "nice",
    "ionice",
    "timeout",
    "setsid",
    "stdbuf",
    "chroot",
    "busybox",
    "xargs",
    "command",
    "builtin",
    "time",
    "flock",
    "chrt",
    "taskset",
    "unshare",
    "setpriv",
    "watch",
}
FETCH = r"\b(?:curl|wget|fetch|lwp-download|GET)\b"
FETCH_RUN = re.compile(
    rf"{FETCH}[^|;&]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?(?:{INTERPRETERS.pattern})\b"  # curl ... | sh
    rf"|<\(\s*{FETCH}|\$\(\s*{FETCH}|`\s*{FETCH}"  # sh <(curl ...), $(curl ...), `curl ...`
    r"|\bbase64\s+(?:-d|--decode)\b[^|]*\|\s*(?:\S*/)?(?:ba|da)?sh\b"
)
KEY_TYPES = re.compile(
    r"(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)"
)
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
MAX_ITEMS = 500  # findings of one family on one host, most severe kept; beyond that the host is partial
DEFAULT_KEYS_FILE = {
    ".ssh/authorized_keys",
    ".ssh/authorized_keys2",
    "%h/.ssh/authorized_keys",
    "%h/.ssh/authorized_keys2",
}


def _text(value: Any, limit: int = 200) -> str:
    return "".join(c for c in str(value or "") if c.isprintable())[:limit]


def files(stdout: str, marker: str) -> list[tuple[str, str, str, list[str] | None]]:
    """(path, owner uid, mode, lines or None if unreadable) for each file a header introduced (once
    per path). Lines split on newlines only, as sudo, cron and sshd read them."""
    return _framed(stdout, marker)[0]


def stray(stdout: str, marker: str) -> int:
    """Lines that are neither a header nor the content line after one (a file name with a line
    break): something the family could not match to a file."""
    return _framed(stdout, marker)[1]


def _framed(stdout: str, marker: str) -> tuple[list[tuple[str, str, str, list[str] | None]], int]:
    header = re.compile(rf"^==> {re.escape(marker)} (?P<path>/[^\t]*)\t(?P<uid>\d+)\t(?P<mode>[0-7]+)$")
    found: dict[str, tuple[str, str, str, list[str] | None]] = {}
    current, strays = None, 0
    lines = stdout.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]  # what follows the last newline is not a content line
    for line in lines:  # a header with no content line after it: the file was not readable
        match = header.match(line)
        if match:
            current = match["path"]
            found.setdefault(current, (current, match["uid"], match["mode"], None))
            continue
        if current is None:
            strays += 1 if line.strip() else 0
            continue
        try:
            content: str | None = base64.b64decode(line, validate=True).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            content = None
        path, uid, mode, read = found[current]
        if read is None and content is not None:
            found[current] = (path, uid, mode, [x.rstrip("\r") for x in content.split("\n")])
        current = None
    return list(found.values()), strays


def _rule(rule: str, severity: str, title: str, layer: str) -> dict[str, Any]:
    return {"layer": layer, "rule": {"id": rule, "severity": severity, "ruleset": RULESET}, "title": _text(title, 300)}


def _finding(host_id: str, base: dict[str, Any], name: str, version: str = "") -> dict[str, Any]:
    return {"host_id": host_id, "confidence": "high", **base,
            "package": {"name": _text(name, 256) or "-", "version": _text(version, 256), "type": "host_object"}}  # fmt: skip


def most_severe(items: list[dict[str, Any]], limit: int = MAX_ITEMS) -> list[dict[str, Any]]:
    """At most `limit` findings, the most severe first: a flood of observations never hides a lead."""
    return sorted(items, key=lambda f: SEVERITY_ORDER.get(f["rule"]["severity"], 9))[:limit]


def accounts(host_id: str, passwd: str) -> list[dict[str, Any]]:
    found = []
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[2] == "0" and parts[0] != "root":
            found.append(_finding(host_id, _rule("triage.uid0_account", "critical",
                                                 f"account {_text(parts[0], 64)} has user id 0 (root's powers)", INTEGRITY), parts[0]))  # fmt: skip
    return found  # admin groups and every other route to root: scanners/privilege.py


# shells an account cannot start an interactive login with (so a weak or empty password on it is not
# a login an attacker can take): the ones Debian/RHEL set for accounts meant never to log in.
NOLOGIN_SHELLS = frozenset(
    (
        # an empty shell field is NOT here: passwd(5) makes it default to /bin/sh, a login shell
        "/usr/sbin/nologin",
        "/sbin/nologin",
        "/usr/bin/nologin",
        "/bin/false",
        "/usr/bin/false",
        "/bin/true",
        "/usr/bin/true",
        "/bin/sync",
        "/usr/bin/sync",
        "/dev/null",
    )
)
# crypt(3) prefixes glibc/libxcrypt accept, and whether each is sound today. DES is a bare 13-char
# field (no `$`), long broken; `$1$` is MD5, also broken. Everything else here resists offline cracking
# at a sane cost, so posture does not flag it. An unknown prefix is left alone (said nothing of).
WEAK_HASH_PREFIXES = {"$1$": "MD5"}
SOUND_HASH_PREFIXES = ("$2a$", "$2b$", "$2y$", "$5$", "$6$", "$7$", "$y$", "$gy$")
_DES_HASH = re.compile(r"[./0-9A-Za-z]{13}\Z")


def _login_shells(passwd: str) -> dict[str, str]:
    """account name -> its login shell, for accounts whose shell can start an interactive session."""
    shells = {}
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[7 - 1].rstrip() not in NOLOGIN_SHELLS:
            shells[parts[0]] = parts[6]
    return shells


def _hash_weakness(field: str) -> tuple[str, str] | None:
    """(rule_id, how) for a password field that lets a login happen with a weak or no secret, else
    None. A field of `*`, `!`, `!!` or any value starting with `!` is a locked account (no password
    authenticates it), so it is never flagged. Read exactly as crypt(3)/pam_unix read the field."""
    if field == "":
        return ("triage.account_no_password", "no password")
    if field in ("*", "!", "!!") or field.startswith("!") or field.startswith("*"):
        return None  # locked: no password value authenticates it
    for prefix, name in WEAK_HASH_PREFIXES.items():
        if field.startswith(prefix):
            return ("triage.weak_password_hash", name)
    if field.startswith(SOUND_HASH_PREFIXES):
        return None
    if _DES_HASH.fullmatch(field):
        return ("triage.weak_password_hash", "DES")
    return None  # an unknown scheme: posture says nothing of it


def passwords(host_id: str, shadow: str, passwd: str) -> list[dict[str, Any]]:
    """Accounts that can log in interactively with no password or a broken hash (DES, MD5), named.
    Needs /etc/shadow, which only a root-level scan reads; without it this family is incomplete, never
    wrong. The account's login shell comes from /etc/passwd: a `nologin` account is not flagged, since
    no password logs it in."""
    shells = _login_shells(passwd)
    found = []
    for line in shadow.splitlines():
        parts = line.split(":")
        if len(parts) < 2 or parts[0] not in shells:
            continue
        verdict = _hash_weakness(parts[1])
        if verdict is None:
            continue
        rule_id, how = verdict
        account = _text(parts[0], 64)
        if rule_id == "triage.account_no_password":
            title = f"account {account} can log in with no password"
            found.append(_finding(host_id, _rule(rule_id, "critical", title, INTEGRITY), parts[0]))
        else:
            title = f"account {account} has a {how} password hash (broken, crackable offline)"
            found.append(_finding(host_id, _rule(rule_id, "high", title, INTEGRITY), parts[0], how))
    return found


def passwords_gap(shadow: str, passwd: str) -> str | None:
    """Why the password hashes could not all be judged, or None. A non-root `getent shadow` may still
    exit 0 yet return only the caller's own line (or none), so the rc alone does not prove coverage:
    the family is complete only when every login-capable account from passwd has a shadow entry."""
    covered = {line.split(":", 1)[0] for line in shadow.splitlines() if ":" in line}
    missing = sorted(set(_login_shells(passwd)) - covered)
    if missing:
        return (
            "passwords: /etc/shadow did not cover every login account "
            f"(a root-level scan reads password hashes; {_text(missing[0], 64)} was not in it)"
        )
    return None


_PKG_NAME = re.compile(r"[a-z0-9][a-z0-9+.:-]*\Z")  # a package name, optionally arch-qualified (curl:amd64)
_PREF_FIELD = re.compile(r"^([A-Za-z-]+):\s*(.*)$")


def _pinned_packages(preferences: str) -> list[tuple[str, str]]:
    """(package glob, version) for each apt preferences stanza that pins a package to one version at a
    priority high enough to hold it there (>= 1000 downgrades/freezes; apt_preferences(5)). Stanzas are
    blank-line separated; a Package line may name several, and only `Pin: version <v>` freezes a version."""
    pinned: list[tuple[str, str]] = []
    for stanza in re.split(r"\n\s*\n", preferences):
        pkgs, version, priority = "", "", 0
        for line in stanza.splitlines():
            match = _PREF_FIELD.match(line.strip())
            if not match:
                continue
            key, value = match[1].lower(), match[2].strip()
            if key == "package":
                pkgs = value
            elif key == "pin" and value.lower().startswith("version "):
                version = value[len("version "):].strip()  # fmt: skip
            elif key == "pin-priority":
                priority = int(value) if re.fullmatch(r"-?\d{1,9}", value) else 0
        if pkgs and version and priority >= 1000:
            pinned.extend((_text(name, 100), _text(version, 100)) for name in pkgs.split())
    return pinned


def update_blocked(host_id: str, held: str, selections: str, preferences: str) -> list[dict[str, Any]]:
    """Packages kept from their updates: held (apt-mark hold or a dpkg `hold` selection) or pinned to
    one version by apt preferences at priority >= 1000. Security fixes for them will not install.
    Truth-based: reads the host's own hold state and preference files, judges no package by name."""
    names = {n.strip() for n in held.splitlines() if _PKG_NAME.fullmatch(n.strip())}
    names |= {p[0].strip() for line in selections.splitlines() if (p := line.split())[-1:] == ["hold"]
              and _PKG_NAME.fullmatch(p[0].strip())}  # fmt: skip
    found = [
        _finding(
            host_id,
            _rule(
                "triage.update_held",
                "medium",
                f"package {name} is held: its updates, including security fixes, will not install",
                HARDENING,
            ),
            name,
        )
        for name in sorted(names)
    ]
    for name, version in _pinned_packages(preferences):
        title = (f"package {name} is pinned to version {version} (priority >= 1000): newer versions, "
                 "including security, will not install")  # fmt: skip
        found.append(_finding(host_id, _rule("triage.update_pinned", "medium", title, HARDENING), name, version))
    return found


_MODULE = re.compile(r"^\[\s*(.+?)\s*\]\s*\Z")
_FALSE = {"no", "false", "0", "off"}
_TRUE = {"yes", "true", "1", "on"}


def _rsyncd_modules(conf: str) -> list[tuple[str, dict[str, str]]]:
    """(module name, its effective settings) for each `[module]` in an rsyncd.conf, globals merged in.
    Keys are lower-cased with all whitespace and underscores stripped, the way rsync's config parser
    canonicalises them: `read only`, `read_only` and `readonly` are one and the same parameter."""
    glob: dict[str, str] = {}
    modules: list[tuple[str, dict[str, str]]] = []
    current: dict[str, str] | None = None
    for raw in conf.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":  # rsyncd.conf treats # and ; as a comment only at line start
            continue
        section = _MODULE.match(line)
        if section:
            current = dict(glob)
            modules.append((_text(section[1], 100), current))
        elif "=" in line:
            key, _, value = line.partition("=")
            key = re.sub(r"[\s_]+", "", key.lower())
            (current if current is not None else glob)[key] = value.strip()
    return modules


def rsync_anonymous(host_id: str, conf: str) -> list[dict[str, Any]]:
    """rsync daemon modules that accept unauthenticated writes: `read only` turned off (or `write
    only` on) with no `auth users`. Reading the config, never the network — posture does not write to
    a service to test it. Truth-based: judges rsyncd.conf as rsync reads it, names no module in advance."""
    found = []
    for name, cfg in _rsyncd_modules(conf):
        writable = cfg.get("readonly", "yes").lower() in _FALSE or cfg.get("writeonly", "no").lower() in _TRUE
        authed = bool(cfg.get("authusers", "").strip())
        if not writable or authed:
            continue
        # `hosts allow` is an allowlist: it genuinely narrows who reaches the module, so medium.
        # `hosts deny` is a denylist: it blocks a named few and leaves it open to everyone else, so
        # it does not narrow the exposure and stays high (an allow present alongside it still wins).
        allow = cfg.get("hostsallow", "").strip()
        deny = cfg.get("hostsdeny", "").strip()
        if allow:
            where, severity = f", reachable only from {_text(allow, 80)}", "medium"
        elif deny:
            where, severity = f", reachable from anywhere except {_text(deny, 80)}", "high"
        else:
            where, severity = ", from anywhere that reaches the daemon", "high"
        title = (f"rsync module [{name}] accepts writes with no authentication "
                 f"(path {_text(cfg.get('path', '?'), 120)}){where}")  # fmt: skip
        found.append(_finding(host_id, _rule("triage.anonymous_writable_service", severity, title, INTEGRITY), f"rsync:{name}"))  # fmt: skip
    return found


# --- network services that answer with no password, and services moved off the user their package runs them as

_LOOPBACK = {"127.0.0.1", "::1", "localhost"}
MAX_INCLUDES = 8


def _redis_words(line: str) -> list[str]:
    """A redis.conf line as redis splits it (quotes kept together), or [] for a comment or a line it would reject."""
    line = line.strip()
    if not line or line.startswith("#"):
        return []
    try:
        return shlex.split(line, comments=False, posix=True)
    except ValueError:
        return []


def execstart_argv(value: str) -> list[str]:
    """The last command line in `systemctl show -p ExecStart --value` ("{ path=... ; argv[]=... ; ... }")."""
    found = re.findall(r"argv\[\]=(.*?) ;", value)
    if not found:
        return []
    try:
        return shlex.split(found[-1])
    except ValueError:
        return found[-1].split()


def _redis_lines(path: str, files: dict[str, list[str]], depth: int = 0) -> tuple[list[list[str]], str | None]:
    """The directives redis reads from `path`, its includes read in place: (lines, why it is incomplete)."""
    if path not in files:
        return [], f"redis reads {_text(path, 120)}, which was not collected"
    read: list[list[str]] = []
    for line in files[path]:
        words = _redis_words(line)
        if words and words[0].lower() == "include" and len(words) == 2:
            if depth >= MAX_INCLUDES:
                return read, "redis includes nest too deep"
            more, gap = _redis_lines(posixpath.normpath(words[1]), files, depth + 1)
            read += more
            if gap:
                return read, gap
        elif words:
            read.append(words)
    return read, None


def redis_reading(argv: list[str], files: dict[str, list[str]]) -> tuple[dict[str, Any] | None, str | None]:
    """Redis's settings as it reads them: its config file (and includes), then the command line, the last
    value of each directive winning (`user` lines all kept). (settings, None) or (None, why not read)."""
    rest = argv[1:]
    config = rest[0] if rest and not rest[0].startswith("-") else None
    lines, gap = _redis_lines(posixpath.normpath(config), files) if config else ([], None)
    if gap:
        return None, gap
    settings: dict[str, list[str]] = {}
    users: list[list[str]] = []
    key: str | None = None
    values: list[str] = []
    for words in lines:
        name = words[0].lower()
        if name == "user":
            users.append(words[1:])
        else:
            settings[name] = words[1:]
    for arg in rest[1 if config else 0 :]:  # --name value ... overrides the file
        if arg.startswith("--"):
            if key:
                (users.append(values) if key == "user" else settings.__setitem__(key, values))
            key, values = arg[2:].lower(), []
        elif key:
            values.append(arg)
    if key:
        (users.append(values) if key == "user" else settings.__setitem__(key, values))
    return {"settings": settings, "users": users}, None


def _redis_default_user_needs_password(users: list[list[str]], requirepass: str) -> bool:
    """Whether a client must log in to act as `default`: `requirepass` sets its password; `user default`
    rules then apply in order (`nopass` and `resetpass` clear it, `>pw` and `#hash` set one, `off`
    disables the user, so every client must log in as another)."""
    needs = bool(requirepass)
    for rules in users:
        if not rules or rules[0] != "default":
            continue
        for rule in (r.lower() for r in rules[1:]):
            if rule in ("nopass", "resetpass"):
                needs = False
            elif rule.startswith((">", "#")) or rule == "off":
                needs = True
    return needs


def redis_procs(stdout: str) -> list[dict[str, Any]]:
    """collect_triage.yml's redis_proc lines: user, unit, the addresses it listens on (or the one in its
    title), base64(ExecStart). A server no unit started (cron, a shell) has no command line to read."""
    procs = []
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        try:
            start = base64.b64decode(parts[3], validate=True).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            continue
        addresses = [a.strip("[]") for a in parts[2].split(",") if a and a != "-"][:8]
        procs.append({"uid": parts[0], "unit": parts[1] if parts[1] != "-" else "", "argv": execstart_argv(start),
                      "addresses": addresses})  # fmt: skip
    return procs


def _redis_argv(proc: dict[str, Any]) -> tuple[list[str], str | None]:
    """The command line to judge (its unit's), or ([], why not): one started otherwise (cron, a shell) or
    through a wrapper script reads a config posture cannot know, so it is a gap, never a guessed finding
    (the services layer checks it live)."""
    argv = proc.get("argv") or []
    if argv and posixpath.basename(argv[0]).startswith("redis-server"):
        return argv, None
    return [], "a redis runs from a wrapper or outside systemd: its settings were not read (--layer services checks it)"


def service_users(stdout: str) -> list[dict[str, str]]:
    """collect_triage.yml's unit_users lines: unit, the process's user, the package's user, what changed it."""
    units = []
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 4:
            units.append({"unit": parts[0], "uid": parts[1], "vendor_user": parts[2],
                          "changed_by": parts[3] if parts[3] != "-" else ""})  # fmt: skip
    return units


def redis_no_auth(
    host_id: str, procs: list[dict[str, Any]], files: dict[str, list[str]]
) -> tuple[list[dict[str, Any]], str | None]:
    """Running redis servers that answer with no password: (findings, why the family is incomplete).
    Judged from what redis reads (its unit's command line, its config and includes) and what the
    process is (the address in its title, the user it runs as), never by connecting to it."""
    found, gaps = [], []
    for proc in procs:
        argv, unknown = _redis_argv(proc)
        if unknown:
            gaps.append(unknown)
            continue
        reading, gap = redis_reading(argv, files)
        if reading is None:
            gaps.append(gap or "redis's settings could not be read")
            continue
        settings, users = reading["settings"], reading["users"]
        if "aclfile" in settings:
            gaps.append("redis reads its users from an ACL file, which was not judged")
            continue
        requirepass = " ".join(settings.get("requirepass", [])).strip()
        if _redis_default_user_needs_password(users, requirepass):
            continue
        protected = " ".join(settings.get("protected-mode", ["yes"])).lower() not in _FALSE
        explicit_bind = bool(settings.get("bind"))  # a bind directive is configured
        binds = [b.lstrip("-") for b in settings.get("bind", [])] or ["*"]
        addresses = proc.get("addresses") or binds  # what it listens on, when the host said
        network = any(a not in _LOOPBACK for a in addresses)
        # protected mode only restricts non-loopback clients when no bind is configured; an explicit
        # bind to a non-loopback address is reachable regardless of protected mode, so it is not a guard
        mitigated = protected and not explicit_bind
        root = proc.get("uid") == "0"
        where = ", ".join(_text(a, 40) for a in addresses)
        if network and not mitigated:
            severity, reach = "high", "from anywhere that reaches it"
        elif root:
            severity, reach = "high", "from any account on the host (it runs as root)"
        else:
            severity, reach = "medium", "from any account on the host"
        title = (f"redis on {where} accepts commands with no password {reach}"
                 f"{'' if protected else '; protected mode is off'}")  # fmt: skip
        unit = proc.get("unit") or "-"
        found.append(_finding(host_id, _rule("triage.service_no_auth", severity, title, INTEGRITY), f"redis:{unit}",
                              where))  # fmt: skip
    return found, (gaps[0] if gaps else None)


_PG_INCLUDES = ("include", "include_if_exists", "include_dir")


def _pg_ip(word: str) -> bool:
    try:
        ipaddress.ip_address(word)
    except ValueError:
        return False
    return True


def _pg_loopback(address: str, mask: str) -> bool:
    """Whether a pg_hba address (with its netmask, if any) covers loopback only."""
    if address in {"samehost", "localhost"}:
        return True
    try:
        return ipaddress.ip_network(f"{address}/{mask}" if mask else address, strict=False).is_loopback
    except ValueError:
        return False


def pg_hba_gap(files: list[tuple[str, str, str, list[str] | None]]) -> str | None:
    """Why the pg_hba read is incomplete: a file includes another one (PostgreSQL 16), not followed here."""
    for path, _uid, _mode, lines in files:
        for line in lines or []:
            words = line.split("#", 1)[0].split()
            if words and words[0] in _PG_INCLUDES:
                return f"{_text(path, 120)} includes other files, which were not read"
    return None


def pg_hba_trust(host_id: str, files: list[tuple[str, str, str, list[str] | None]]) -> list[dict[str, Any]]:
    """pg_hba.conf lines that let a client in with no password (`trust`): from the network (high) or
    on the host itself (medium). Every `trust` line counts: PostgreSQL takes the first line that matches
    a connection, and an earlier line may shadow it, which is not judged here."""
    found = []
    for path, _uid, _mode, lines in files:
        for line in lines or []:
            words = line.split("#", 1)[0].split()
            if len(words) < 4 or words[0] not in (
                "local",
                "host",
                "hostssl",
                "hostnossl",
                "hostgssenc",
                "hostnogssenc",
            ):
                continue
            masked = words[0] != "local" and len(words) > 5 and _pg_ip(words[3]) and _pg_ip(words[4])
            method = words[3] if words[0] == "local" else (words[5] if masked else words[4] if len(words) > 4 else "")
            if method.lower() != "trust":
                continue
            database, user = words[1], words[2]
            if words[0] == "local":
                severity, reach = "medium", "any account on the host"
            else:
                address = words[3]
                local = _pg_loopback(address, words[4] if masked else "")
                address = f"{address} {words[4]}" if masked else address
                severity, reach = (
                    ("medium", "any account on the host") if local else ("high", f"anyone from {_text(address, 60)}")
                )
            title = (f"PostgreSQL lets {reach} log in to database {_text(database, 40)} as {_text(user, 40)} "
                     f"with no password ({_text(path, 120)}: trust)")  # fmt: skip
            found.append(_finding(host_id, _rule("triage.service_no_auth", severity, title, INTEGRITY),
                                  f"postgresql:{path}", _text(line.strip(), 200)))  # fmt: skip
    return found


def service_users_found(host_id: str, stdout: str) -> list[dict[str, Any]]:
    return service_user_changed(host_id, service_users(stdout))


def service_user_changed(host_id: str, units: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Running services that run as root although the unit their package installs names another user:
    a drop-in or an /etc copy changed it (`User=`). The process's own user decides, not the setting."""
    found = []
    for unit in units:
        vendor = unit.get("vendor_user", "")
        if not vendor or vendor in ("root", "0") or "%" in vendor or unit.get("uid") != "0":
            continue
        changed_by = unit.get("changed_by") or ""
        why = (f"changed by {_text(changed_by, 160)}" if changed_by else
               "nothing on disk sets that now: it still runs as it was started")  # fmt: skip
        title = f"{_text(unit['unit'], 80)} runs as root, but its package runs it as {_text(vendor, 40)} ({why})"
        name = _text(changed_by, 300) if changed_by else f"unit:{_text(unit['unit'], 128)}"
        found.append(_finding(host_id, _rule("triage.service_runs_as_root", "high", title, INTEGRITY), name,
                              unit["unit"]))  # fmt: skip
    return found


_RSYNC_CONFIG = re.compile(r"--config(?:=|\s+)(\S+)")


def rsync_config_gap(proc: str, collected: set[str]) -> str | None:
    """Why the services family cannot claim it read every rsync config, or None. A running
    `rsync --daemon --config=<path>` that points outside the files the collector read means an
    unseen set of modules: report the gap rather than a false all-clear (the config's default path,
    /etc/rsyncd.conf, is already collected, so only an explicit non-collected --config counts)."""
    for line in proc.splitlines():
        try:
            args = shlex.split(line)
        except ValueError:
            args = line.split()
        if not any("rsync" in a for a in args) or "--daemon" not in args:
            continue
        m = _RSYNC_CONFIG.search(line)
        if not m:
            continue  # no --config: the daemon reads the default path, which the collector reads
        path = posixpath.normpath(m.group(1))
        if path not in collected:
            return f"services: an rsync daemon reads {_text(path, 120)}, which the scan did not collect"
    return None


def _fingerprint(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def _homes(passwd: str) -> dict[str, list[tuple[str, str]]]:
    homes: dict[str, list[tuple[str, str]]] = {}
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[5].startswith("/"):
            homes.setdefault(parts[5].rstrip("/") or "/", []).append((parts[0], parts[2]))
    return homes


def keys(host_id: str, listed: list[tuple[str, str, str, list[str] | None]], passwd: str) -> list[dict[str, Any]]:
    """One finding per authorized key: on an account with user id 0 an IR lead, otherwise an
    observation. A home shared by several accounts counts as root's if any of them is uid 0."""
    homes = _homes(passwd)
    found = []
    for path, _uid, _mode, lines in listed:
        if path.rsplit("/", 1)[-1] not in ("authorized_keys", "authorized_keys2"):
            continue  # a backup copy is not read by sshd
        owners = homes.get(path.rsplit("/.ssh/", 1)[0], [])
        root = any(uid == "0" for _, uid in owners)
        names = [name for name, uid in owners if uid == "0" or not root]
        account = ",".join(names) if names else (path.split("/")[2] if path.count("/") > 2 else "?")
        found += _key_findings(host_id, account, root, lines)
    return found


def _key_findings(host_id: str, account: str, root: bool, lines: list[str] | None,
                  where: str = "") -> list[dict[str, Any]]:  # fmt: skip
    """One finding per authorized key in a file: a key on a user id 0 account is an IR lead, any
    other an observation. `where` is set for a non-default AuthorizedKeysFile location: its findings
    use their own rule ids (the default location's fix does not apply there) and carry the file path."""
    who, site = _text(account, 64), f" ({_text(where, 120)})" if where else ""
    root_id, obs_id = ("triage.extra_authorized_key", "triage.extra_authorized_key") if where else (
        "triage.root_ssh_key", "triage.ssh_key")  # fmt: skip
    out = []
    for line in lines or []:
        if line.lstrip().startswith("#"):
            continue  # sshd ignores a line that starts with `#` (after blanks): a comment, never a key
        tokens = line.split()
        index = next((i for i, token in enumerate(tokens) if KEY_TYPES.fullmatch(token)), None)
        fingerprint = _fingerprint(tokens[index + 1]) if index is not None and index + 1 < len(tokens) else None
        if index is None or fingerprint is None:
            continue
        options = " with options" if index else ""
        if root:
            base = _rule(root_id, "high",
                         f"a {tokens[index]} key{options} may log in as {who} (user id 0){site}: {fingerprint}", INTEGRITY)  # fmt: skip
        else:
            base = _rule(obs_id, "info", f"a {tokens[index]} key{options} may log in as {who}{site}", TRIAGE)
        finding = _finding(host_id, base, account, fingerprint)
        if where:
            finding["package"]["path"] = _text(where, 200)
        out.append(finding)
    return out


def _expand_keys_path(pattern: str, user: str, home: str) -> str:
    """An AuthorizedKeysFile token with sshd's tokens filled in: %u the account, %h its home, %% a
    percent (left to right, one pass, as sshd does). Only these appear in a key path (sshd_config(5)).
    The result is normalised (posixpath.normpath), so a trailing slash on a home cannot hide a match."""
    out, i = [], 0
    while i < len(pattern):
        if pattern[i] == "%" and i + 1 < len(pattern):
            out.append({"u": user, "h": home, "%": "%"}.get(pattern[i + 1], pattern[i : i + 2]))
            i += 2
        else:
            out.append(pattern[i])
            i += 1
    return posixpath.normpath("".join(out))


def extra_keys(host_id: str, listed: list[tuple[str, str, str, list[str] | None]], passwd: str,
               patterns: list[str]) -> list[dict[str, Any]]:  # fmt: skip
    """Keys in the non-default AuthorizedKeysFile locations sshd reads (the absolute `patterns`),
    each file mapped to the account whose %u/%h expansion names it. A key readable as a user id 0
    account is an IR lead, wherever sshd reads it from. Paths are compared normalised, so the shell's
    raw %h expansion and this one agree even when a home carries a trailing slash."""
    accounts = [(p[0], p[2], p[5]) for p in (line.split(":") for line in passwd.splitlines()) if len(p) >= 7]
    found = []
    for path, _uid, _mode, lines in listed:
        norm = posixpath.normpath(path)
        match = next(((name, uid) for (name, uid, home) in accounts for pat in patterns
                      if _expand_keys_path(pat, name, home) == norm), None)  # fmt: skip
        if match is None:
            continue
        name, uid = match
        found += _key_findings(host_id, name, uid == "0", lines, where=path)
    return found


_COMMENT = re.compile(r"\s+#(?!\d).*$")  # `#123` is a user id in sudoers, not a comment


def _sudo_lines(lines: list[str]) -> list[str]:
    """Logical sudoers lines: continuations joined, comments dropped (includes kept). As in sudo, a
    comment ends at its line's end even when it ends in a backslash, and `#123` at the start of a
    line is a user id (a rule), not a comment."""
    joined, current = [], ""
    for line in lines:
        stripped = line.strip()
        if not current and stripped.startswith("#") and not re.match(r"^#(?:\d|include)", stripped):
            continue  # a comment: it never continues onto the next line
        if stripped.endswith("\\"):
            current += stripped[:-1] + " "
            continue
        joined.append(current + stripped)
        current = ""
    if current:
        joined.append(current)
    kept = []
    for line in joined:
        if re.match(r"^[#@]include(?:dir)?\s", line):
            kept.append(line)
        elif line and (not line.startswith("#") or re.match(r"^#\d", line)):
            kept.append(_COMMENT.sub("", line))
    return kept


def _in_temp(word: str) -> bool:
    """A path under /tmp, /var/tmp or /dev/shm, as the kernel resolves it (//, /./ and .. too)."""
    word = word.strip("'\"")
    if not word.startswith("/"):
        return False
    resolved = posixpath.normpath("/" + word.lstrip("/"))
    return any(resolved == d or resolved.startswith(d + "/") for d in TEMP_DIRS)


def _tokens(command: str) -> list[str]:
    """Shell words and operators (quotes kept together); a line the shell lexer rejects is split plainly."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()")
    lexer.whitespace_split = True
    try:
        return list(lexer)
    except ValueError:
        return command.split()


# each launcher's options that take their value as the next word (its own manual)
_RUNNER_ARGS = {"sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R", "-T", "--user", "--group",
                         "--close-from", "--host", "--prompt", "--role", "--type", "--other-user", "--chdir",
                         "--chroot", "--command-timeout"},
                "nice": {"-n", "--adjustment"}, "ionice": {"-c", "-n", "-p", "--class", "--classdata"},
                "timeout": {"-k", "-s", "--kill-after", "--signal"}, "exec": {"-a"},
                "xargs": {"-I", "-n", "-P", "-d", "-a", "-L", "-s", "-E", "--max-args", "--max-procs", "--delimiter",
                          "--arg-file", "--max-lines", "--max-chars"},
                "env": {"-u", "-C", "-S", "--split-string", "--unset", "--chdir"},
                "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"}, "chroot": {"--userspec", "--groups"},
                "unshare": {"-S", "-G", "-R", "-w", "--setuid", "--setgid", "--root", "--wd", "--map-user", "--map-group"},
                "setpriv": {"--reuid", "--regid", "--ruid", "--rgid", "--euid", "--egid", "--groups", "--inh-caps",
                            "--ambient-caps", "--bounding-set", "--securebits"},
                "watch": {"-n", "--interval", "-q", "--equexit"}, "chrt": {"-T", "-P", "-D"},
                "flock": {"-w", "-E", "--wait", "--timeout", "--conflict-exit-code"}}  # fmt: skip
_SU_SHORT_ARGS = "sgGwc"  # su's short options that take a value
_SU_LONG = {"--shell": "s", "--group": "g", "--supp-group": "G", "--whitelist-environment": "w", "--command": "c",
            "--session-command": "c"}  # fmt: skip


SHELL_WORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "!", "{", "}", "time"}
MAX_LINE = (
    4096  # longer cron lines are not analysed: the family is partial instead (a hostile line cannot stall triage)
)


# the shell's own launchers that no distribution ships as programs (RHEL's /usr/bin/command is a
# wrapper that runs its arguments: past a launcher it still runs the program after it)
_SHELL_RUNNERS = frozenset({"exec", "builtin"})


# short options whose value follows them (attached, or for some the next word): sudo's, and watch's
# from procps-ng's own option string `+bCced::ghq:n:prtwvx` (-d's value is optional, attached only)
_VALUE_LETTERS = {"sudo": set("acugChprtUDRT"), "watch": set("dqn")}
# of those, the ones whose value is the next word when none is attached (sudo's h:: and watch's d::
# take theirs attached only: sudo's option string +Aa:BbC:c:D:Eeg:Hh::..., watch's +bCced::ghq:n:...)
_NEXT_VALUE = {"sudo": set("acugCprtUDRT"), "watch": set("qn")}


def _value_next(name: str, option: str) -> bool:
    """A short-option cluster whose value letter comes last, so its value is the next word (`-Eu svc`)."""
    if option.startswith("--") or len(option) < 2:
        return False
    for at, letter in enumerate(option[1:], 1):
        if letter in _VALUE_LETTERS.get(name, set()):
            return at == len(option) - 1 and letter in _NEXT_VALUE.get(name, set())
    return False


def _letters(name: str, options: list[str]) -> set[str]:
    """The short options a launcher was given, cluster by cluster as getopt reads them: a letter
    that takes a value ends its cluster (`-uservice` is -u service)."""
    found: set[str] = set()
    for option in options:
        if option.startswith("--") or not option.startswith("-"):
            continue
        for letter in option[1:]:
            found.add(letter)
            if letter in _VALUE_LETTERS.get(name, set()):
                break
    return found


def _long(options: list[str], full: str) -> bool:
    """A long option given in full or as any prefix getopt_long accepts (four characters or more)."""
    return any(len(o) >= 4 and full.startswith(o.split("=", 1)[0]) for o in options)


def _to_shell(name: str, options: list[str]) -> bool:
    """Whether a launcher hands the rest of its words to a shell, where exec and builtin are the
    shell's own again: RHEL's command wrapper, `sudo -s` or `-i` ($SHELL -c), watch without -x."""
    if name == "sudo":
        return bool({"s", "i"} & _letters(name, options)) or _long(options, "--shell") or "--login" in options
    if name == "watch":
        return "x" not in _letters(name, options) and not _long(options, "--exec")
    return name == "command"


def _walk(words: list[str], keywords: bool = True) -> tuple[list[str], list[str]]:
    """The words of a command from its program on (shell keywords, variable assignments and
    launchers with their options and arguments skipped), and the command strings launchers carry
    (`env -S S`, `flock FILE -c S`). Walks by index: a million assignments cost one pass. A caller
    that has removed the shell's reserved words itself (scanners/shell_read.py) turns `keywords` off:
    then a quoted `'fi'` is a command named fi."""
    i, n, inner, launched = 0, len(words), list[str](), False
    while i < n:
        word = words[i]
        name = word.rsplit("/", 1)[-1]
        if (keywords and word in SHELL_WORDS and not launched) or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", word):
            i += 1
            continue
        if name not in RUNNERS or (launched and name in _SHELL_RUNNERS):
            return words[i:], inner  # past a launcher, the shell's own words are programs it execs (`env exec`)
        launched = launched or name not in (*_SHELL_RUNNERS, "command")  # command runs its words in a shell
        i, options = i + 1, []
        while i < n and words[i].startswith("-"):
            option = words[i]
            options.append(option)
            if name == "env" and option in ("-S", "--split-string") and i + 1 < n:
                inner.append(words[i + 1])
            elif name == "env" and option.startswith("--split-string="):
                inner.append(option.split("=", 1)[1])
            elif name == "env" and option.startswith("-S") and len(option) > 2:  # -SCOMMAND
                inner.append(option[2:])
            i += 2 if option in _RUNNER_ARGS.get(name, set()) or _value_next(name, option) else 1
        launched = launched and not _to_shell(name, options)
        if name in ("timeout", "chroot", "flock", "chrt", "taskset") and i < n:
            i += 1  # the duration, the new root, the lock file, the priority, the CPU mask
        if name == "flock" and i < n and words[i] in ("-c", "--command"):  # flock FILE -c COMMAND
            inner += words[i + 1 : i + 2]
            return [], inner
    return [], inner


def _program(words: list[str], keywords: bool = True) -> list[str]:
    return _walk(words, keywords)[0]


Placed = list[tuple[int, str]]  # (index of the word it came from, text) of a program and its arguments
_LAUNCHED = ("start-stop-daemon", "su", "runuser", "systemd-run", "doas")
# start-stop-daemon's own option string (dpkg utils/start-stop-daemon.c) and long options with a value
_DAEMON_SHORT_VALUES = set("anprsuxcNPIkORgd")
_DAEMON_LONG_VALUES = {"--exec", "--startas", "--name", "--pidfile", "--ppid", "--user", "--chuid", "--group",
                       "--chdir", "--chroot", "--signal", "--retry", "--nicelevel", "--procsched", "--iosched",
                       "--umask", "--output", "--notify-timeout"}  # fmt: skip
# the prefix launchers' options that take the next word (systemd's run.c, util-linux runuser, doas)
_PREFIX_VALUES = {"systemd-run": {"-p", "--property", "-E", "--setenv", "-u", "--unit", "--uid", "--gid", "-M",
                                  "--machine", "-H", "--host", "--description", "--slice", "--working-directory",
                                  "--nice", "--on-active", "--on-boot", "--on-startup", "--on-unit-active",
                                  "--on-unit-inactive", "--on-calendar", "--timer-property", "--path-property",
                                  "--socket-property", "--service-type", "-C", "--capsule", "--root-directory",
                                  "--output", "--json", "--job-mode", "--background", "--expand-environment"},
                  "runuser": {"-u", "--user", "-g", "--group", "-G", "--supp-group", "-w",
                              "--whitelist-environment"},
                  "doas": {"-u", "-C", "-a"}}  # fmt: skip


def launched(words: list[str], first: int) -> list[Placed]:
    """What a launcher at words[first] runs besides itself (posture still looks the launcher up as
    the program it is): start-stop-daemon's program, su's (and su-style runuser's) shell or script,
    and the command after runuser -u, systemd-run or doas. Each as placed words; one pass."""
    name = words[first].rsplit("/", 1)[-1] if first < len(words) else ""
    if name == "start-stop-daemon":
        return [found] if (found := _daemon(words, first)) else []
    if name == "su" or (name == "runuser" and not _runuser_user(words, first)):
        programs = _su_at(words, first)[1]
        return [programs] if programs else []
    if name in _PREFIX_VALUES:
        i = first + 1
        while i < len(words) and words[i].startswith("-") and words[i] != "--":
            i += 2 if words[i] in _PREFIX_VALUES[name] or _cluster_value_last(words[i], _PREFIX_SHORT[name]) else 1
        i += i < len(words) and words[i] == "--"
        rest = words[i:]
        program = _program(rest, keywords=False)
        start = i + len(rest) - len(program)
        return [[(k, words[k]) for k in range(start, len(words))]] if program else []
    return []


_PREFIX_SHORT = {"systemd-run": "pEuMHC", "runuser": "ugGw", "doas": "uCa"}  # their short options with a value


def _cluster_value_last(word: str, letters: str) -> bool:
    """A short-option cluster whose first value letter ends it, so its value is the next word (`-nu root`)."""
    if word.startswith("--") or len(word) < 2:
        return False
    at = next((k for k, letter in enumerate(word[1:], 1) if letter in letters), None)
    return at == len(word) - 1


def _runuser_user(words: list[str], first: int) -> bool:
    """Whether runuser (words[first]) is given -u, among its options before its first operand (then
    it runs a command itself, `runuser -u USER -- CMD`); one pass by index."""
    for word in itertools.islice(words, first + 1, None):
        if not word.startswith("-") or word == "--":
            return False
        if word in ("-u", "--user") or word.startswith("--user=") or (word.startswith("-u") and word[1:2] != "-"):
            return True
    return False


def _daemon(words: list[str], start: int) -> Placed:
    """What start-stop-daemon (words[start]) runs, read as its getopt does: nothing unless it starts
    (-S, --start) and is not only testing (-t, --test); then the --startas (-a) program if given,
    else the --exec (-x) one, with the arguments after `--`."""
    found: dict[str, tuple[int, str]] = {}
    starts, test, args, i, n = False, False, Placed(), start + 1, len(words)
    while i < n:
        word = words[i]
        if word == "--":
            args = [(k, words[k]) for k in range(i + 1, n)]
            break
        if word.startswith("--"):
            key, eq, value = word.partition("=")
            starts, test = starts or key == "--start", test or key == "--test"
            if key in _DAEMON_LONG_VALUES:
                at, value, i = (i, value, i) if eq else (i + 1, words[i + 1] if i + 1 < n else "", i + 1)
                if key in ("--exec", "--startas"):
                    found[key] = (at, value)
        elif word.startswith("-"):
            for k, letter in enumerate(word[1:], 2):
                if letter in _DAEMON_SHORT_VALUES:
                    at, value, i = (i, word[k:], i) if word[k:] else (i + 1, words[i + 1] if i + 1 < n else "", i + 1)
                    if letter in ("x", "a"):
                        found["--exec" if letter == "x" else "--startas"] = (at, value)
                    break
                starts, test = starts or letter == "S", test or letter == "t"
        i += 1
    program = found.get("--startas") or found.get("--exec")
    return [program, *args] if starts and not test and program and program[1] else []


def _su_option(words: list[str], i: int) -> tuple[str | None, str, int]:
    """One su option the way getopt reads it: (option letter or None, its value, next index).
    Long forms with `=` or a separate value; short ones combined (`-lc CMD`) or attached (`-cCMD`)."""
    word = words[i]
    if word.startswith("--"):
        key, eq, value = word.partition("=")
        option = _SU_LONG.get(key)
    else:
        option, value, eq = None, "", ""
        for k, char in enumerate(word[1:], 1):
            if char in _SU_SHORT_ARGS:
                option, value, eq = char, word[k + 1 :], word[k + 1 :]
                break
    if option is None:
        return None, "", i + 1
    if eq:
        return option, value, i + 1
    return (option, words[i + 1], i + 2) if i + 1 < len(words) else (None, "", i + 1)


def _su(words: list[str]) -> tuple[list[str], list[str]]:
    """su's command strings and the programs it runs, as text (see _su_at)."""
    inner, programs = _su_at(words, 0)
    return inner, [text for _k, text in programs]


def _su_at(words: list[str], start: int) -> tuple[list[str], list[tuple[int, str]]]:
    """su's (words[start]) command strings (-c in any form, anywhere) and the programs it runs, with
    the index of the word each came from: a shell given with -s, or a script after the user (su
    passes it to the user's shell)."""
    inner, programs, positional, i = list[str](), list[tuple[int, str]](), list[tuple[int, str]](), start + 1
    while i < len(words):
        word = words[i]
        if word == "-" or not word.startswith("-"):
            positional.append((i, word))
            i += 1
            continue
        before = i
        option, value, i = _su_option(words, i)
        if option == "c":
            inner.append(value)
        elif option == "s":
            programs.append((before if i == before + 1 else before + 1, value))
    users = [(k, w) for k, w in positional if w != "-"]
    if not inner and len(users) > 1:
        programs.append(users[1])
    return inner, programs


def _inner(raw: list[str], *, substitutions: bool = True, interpreters: bool = True) -> list[str]:
    """Command strings a command runs: `$(S)` / backticks anywhere; those its launchers carry;
    `sh -c S`, `su ... -c S`, `eval S...` and `find ... -exec CMD ;`. A caller that reads the
    substitutions, and the interpreters' own code, itself (scanners/shell_read.py) turns those off."""
    found = []
    for word in raw if substitutions else ():
        found += [a or b for a, b in re.findall(r"\$\(([^()]*)\)|`([^`]*)`", word)]
    words, carried = _walk(raw)
    found += carried
    name = words[0].rsplit("/", 1)[-1] if words else ""
    if name == "eval":
        found.append(" ".join(words[1:]))
    elif name == "su" or (name == "runuser" and not _runuser_user(words, 0)):  # su-style runuser takes su's -c too
        found += _su(words)[0]  # (after runuser -u USER --, a -c is the program's own option)
    elif name == "script":  # script [options] -c COMMAND (-c may be among other short options: -qc)
        found += [words[k + 1] for k, word in enumerate(words[:-1])
                  if word == "--command" or (word.startswith("-") and not word.startswith("--") and "c" in word)][:1]  # fmt: skip
        found += [w.split("=", 1)[1] for w in words if w.startswith("--command=")][:1]
    elif name == "find":
        for k, word in enumerate(words):
            if word in ("-exec", "-execdir", "-ok", "-okdir"):
                rest = words[k + 1 :]
                end = next((m for m, w in enumerate(rest) if w in (";", "+", "{}")), len(rest))
                found.append(shlex.join(rest[:end]))
    elif interpreters and "-c" in words[1:] and INTERPRETERS.fullmatch(name):
        found += words[words.index("-c") + 1 :][:1]
    return found


def _runs_from_temp(command: str, depth: int = 0) -> bool:
    """A command's program, or the script its interpreter (or `source`) runs, is under a temp dir;
    or it changes into one and runs something relative (`cd /tmp && ./x`); also inside `sh -c`,
    `su -c`, `eval`, `$(...)`, backticks, subshells and if/then, while/do blocks."""
    if len(command) > MAX_LINE:
        return False
    in_temp_dir, segment = False, []
    for token in [*_tokens(command), ";"]:
        if token not in (";", "&&", "||", "|", "&", "(", ")", ";;"):
            segment.append(token)
            continue
        raw, segment = segment, []
        if depth < 3 and any(_runs_from_temp(inner, depth + 1) for inner in _inner(raw)):
            return True
        words = _program(raw)
        if not words:
            continue
        program, args = words[0].strip("`"), [w for w in words[1:] if not w.startswith("-")]
        name = program.rsplit("/", 1)[-1]
        if program == "cd":
            in_temp_dir = bool(args) and _in_temp(args[0])
            continue
        if _in_temp(program) or (in_temp_dir and program.startswith("./")):
            return True
        if name == "su" and any(_in_temp(p) for p in _su(words)[1]):
            return True
        if _launches_from_temp(words):
            return True
        if (INTERPRETERS.fullmatch(name) or program in (".", "source")) and "-c" not in words[1:]:
            if args and (_in_temp(args[0]) or (in_temp_dir and not args[0].startswith("/"))):
                return True
    return False


def _launches_from_temp(words: list[str]) -> bool:
    """Whether what start-stop-daemon, su, runuser, systemd-run or doas runs is in a temp folder (or
    is an interpreter given a script there)."""
    for placed in launched(words, 0):
        texts = [t for _k, t in placed]
        if _in_temp(texts[0]) or (INTERPRETERS.fullmatch(texts[0].rsplit("/", 1)[-1]) and len(texts) > 1
                                  and _in_temp(texts[1])):  # fmt: skip
            return True
    return False


def overlong(listed: list[tuple[str, str, str, list[str] | None]]) -> bool:
    """A cron line too long to analyse: the cron family cannot claim complete coverage."""
    return any(len(line) > MAX_LINE for _p, _u, _m, lines in listed for line in lines or [])


def _command(line: str, kind: str) -> str:
    """The command of a cron line: after the five time fields (or one @keyword) and the user in
    /etc/crontab and /etc/cron.d; after period, delay and id in anacrontab; a run-parts script's
    lines are commands already."""
    if kind == "script":
        return line
    skip = 3 if kind == "anacron" else (1 if line.lstrip().startswith("@") else 5) + (1 if kind == "system" else 0)
    parts = line.split(None, skip)
    return parts[skip] if len(parts) > skip else ""


def _cron_kind(path: str) -> str:
    if path.startswith("/var/spool/cron"):
        return "user"
    if path == "/etc/anacrontab":
        return "anacron"
    if re.match(r"^/etc/cron\.(?:hourly|daily|weekly|monthly)/", path):
        return "script"
    return "system"


def cron(host_id: str, listed: list[tuple[str, str, str, list[str] | None]]) -> list[dict[str, Any]]:
    found = []
    for path, _uid, _mode, lines in listed:
        kind = _cron_kind(path)
        for line in lines or []:
            text = line.strip()
            if (
                not text
                or text.startswith("#")
                or (kind != "script" and re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", text))
            ):
                continue
            digest = hashlib.sha256(text.encode()).hexdigest()[:16]
            where = _text(path, 80)
            if FETCH_RUN.search(text):
                base = _rule("triage.cron_fetch_and_run", "high",
                             f"a cron line in {where} downloads and runs code: {text[:150]}", INTEGRITY)  # fmt: skip
            elif _runs_from_temp(_command(text, kind)):
                base = _rule("triage.cron_temp_path", "high",
                             f"a cron line in {where} runs something from a temporary directory: {text[:150]}", INTEGRITY)  # fmt: skip
            else:
                continue
            found.append(_finding(host_id, base, path, digest))
    return found


def capabilities(host_id: str, stdout: str) -> list[dict[str, Any]]:
    found = []
    for line in stdout.splitlines():
        match = re.match(r"^(?P<path>/\S+)\s+(?:=\s+)?(?P<caps>\S.*)$", line.strip())
        if not match:
            continue
        risky = sorted({cap for cap in RISKY_CAPS if re.search(rf"\b{cap}\b", match["caps"].lower())})
        if risky:
            found.append(_finding(host_id, _rule("triage.risky_capability", "high",
                                                 f"{match['path']} has {', '.join(risky)}: root powers without setuid",
                                                 INTEGRITY), match["path"], match["caps"]))  # fmt: skip
    return found


def _address(hexed: str) -> str:
    """/proc/net's address: IPv4 as one little-endian word, IPv6 as four."""
    import ipaddress

    raw = bytes.fromhex(hexed)
    if len(raw) == 4:
        return ".".join(str(b) for b in raw[::-1])
    words = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
    return f"[{ipaddress.IPv6Address(words).compressed}]"


def listening(host_id: str, tables: list[tuple[str, str, str, list[str] | None]]) -> list[dict[str, Any]]:
    """/proc/net/{tcp,tcp6,udp,udp6}: one observation per listening address and port (TCP in LISTEN,
    UDP bound), loopback ones too."""
    found, seen = [], set()
    for path, _uid, _mode, lines in tables:
        proto = "tcp" if "tcp" in path.rsplit("/", 1)[-1] else "udp"
        for line in (lines or [])[1:]:
            parts = line.split()
            if len(parts) < 4 or ":" not in parts[1] or parts[3] != ("0A" if proto == "tcp" else "07"):
                continue
            hexed, _, port_hex = parts[1].partition(":")
            try:
                address, port = _address(hexed), int(port_hex, 16)
            except ValueError:
                continue
            if (proto, address, port) in seen:
                continue
            seen.add((proto, address, port))
            loopback = address.startswith("127.") or address == "[::1]"
            title = f"{proto}/{port} listening on {address}" + (" (loopback)" if loopback else "")
            found.append(
                _finding(host_id, _rule("triage.listening", "info", title, TRIAGE), f"{proto}/{port}", address)
            )
    return found


def sshd(
    host_id: str,
    listed: list[tuple[str, str, str, list[str] | None]],
    partial: bool = False,
    config: SshdConfig | None = None,
) -> list[dict[str, Any]]:
    """sshd's hardening findings. With a gap, from parsing or (`partial`) from the collector, a
    setting may be unread: no default stands in for it. `config`: the host's, read once."""
    config = config or read_sshd(listed)
    if config.main is None:
        return []
    values, matched, gaps = {**config.values, **config.every}, config.matched, config.gaps
    checks = (("permitrootlogin", "yes", "triage.sshd_root_login", "medium", "sshd lets root log in with a password"),
              ("passwordauthentication", "yes", "triage.sshd_password_auth", "low", "sshd accepts password logins"),
              ("permitemptypasswords", "yes", "triage.sshd_empty_passwords", "high", "sshd accepts empty passwords"),
              ("hostbasedauthentication", "yes", "triage.sshd_hostbased_auth", "medium",
               "sshd lets users of trusted hosts log in with no password or key of their own"),
              ("ignorerhosts", "no", "triage.sshd_rhosts_honoured", "low",
               "sshd honours users' .rhosts and .shosts files for host-based logins"))  # fmt: skip
    defaults = {
        "permitrootlogin": "prohibit-password",
        "passwordauthentication": "yes",
        "permitemptypasswords": "no",
        "hostbasedauthentication": "no",
        "ignorerhosts": "yes",
    }
    found = []
    ca = values.get("trustedusercakeys")
    if ca and ca != "none":  # certificate logins: who may log in is not in authorized_keys
        found.append(_finding(host_id, _rule("triage.sshd_user_ca", "info", f"sshd trusts user certificates signed by "
                                             f"the CA keys in {_text(ca, 100)}", TRIAGE), "sshd", ca))  # fmt: skip
    for key, bad, rule, severity, title in checks:
        # a read with gaps (the family is partial) may have missed the setting: no default stands in
        seen = values.get(key, None if gaps or partial else defaults[key])
        if seen == bad or (key == "ignorerhosts" and seen == "shosts-only"):  # shosts-only still reads .shosts
            found.append(_finding(host_id, _rule(rule, severity, title, HARDENING), "sshd", seen))
        elif bad in matched.get(key, []):
            found.append(_finding(host_id, _rule(rule, severity, f"{title} for some connections (a Match block)",
                                                 HARDENING), "sshd", f"{bad} (Match)"))  # fmt: skip
    return found


def sshd_gaps(listed: list[tuple[str, str, str, list[str] | None]], config: SshdConfig | None = None) -> list[str]:
    return (config or read_sshd(listed)).gaps


def keys_gap(sshd_listed: list[tuple[str, str, str, list[str] | None]], config: SshdConfig | None = None) -> str | None:
    """sshd reading keys from elsewhere (AuthorizedKeysFile, AuthorizedKeysCommand) or a
    configuration posture could not read: the keys posture lists may not be all of them. Only the
    files sshd reads count (a stray file in sshd_config.d that no Include names does not)."""
    config = config or read_sshd(sshd_listed)
    if config.main is None:
        return "sshd's configuration was not readable: keys it reads from elsewhere are unknown"
    if config.gaps:
        return f"sshd reads files posture did not ({config.gaps[0]}): keys it names there are unknown"
    files: set[str] = set()
    for key, args in config.keys:
        if key == "authorizedkeyscommand" and args[0].lower() != "none":
            return "sshd runs an AuthorizedKeysCommand: the keys it returns are not listed"
        if key == "authorizedkeysfile":
            files |= set(args)
    # absolute AuthorizedKeysFile locations are collected (collect: authkeys) and listed by
    # extra_keys; only a non-default *relative* location (searched under homes by pattern) may be missed
    relative = {f for f in files if not f.startswith("/") and f not in DEFAULT_KEYS_FILE}
    if relative:
        return f"sshd reads keys from another AuthorizedKeysFile posture did not list: {sorted(relative)[0]}"
    return None

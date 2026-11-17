"""Exercise triage (plan §14): what an attacker on a Linux host changes first, read in seconds.

Input: the outputs of collect_triage.yml (getent, find + base64 with a per-run marker, getcap, the
kernel's socket tables). Every byte comes from a host that may be compromised: data, never
instructions. Each file arrives as a header line carrying a marker posture chose for this run,
then its content in base64 on one line, so no file content can pass for a header.

Findings (ruleset `posture`, scanners `posture-triage-<family>`):
- integrity layer, IR leads (an attacker's first changes):
  - `triage.uid0_account`: an account other than root with user id 0;
  - `triage.root_ssh_key`: a key that may log in to an account with user id 0 (one per key);
  - `triage.sudo_nopasswd_all`: a sudo rule giving everything without a password to anyone but
    root (tags, aliases and trailing comments resolved); `triage.sudo_no_authenticate`
    (`Defaults !authenticate`); `triage.sudo_include` (an include outside /etc/sudoers.d);
  - `triage.cron_fetch_and_run` / `triage.cron_temp_path`: a cron line that downloads and runs
    code, or runs a program or script from /tmp, /var/tmp or /dev/shm;
  - `triage.risky_capability`: a file capability that grants root powers;
- triage layer, what is there now (a new one shows as new): every other authorized SSH key,
  members of root-equivalent groups (sudo, wheel, admin; docker, lxd, disk), listening sockets;
- hardening layer: sshd allowing root login, password logins or empty passwords (also when only
  a Match block allows it).
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import re
from typing import Any

RULESET, SCANNER = "posture", "posture-triage"
INTEGRITY, TRIAGE, HARDENING = "integrity", "triage", "hardening"
ADMIN_GROUPS = {"sudo": "low", "wheel": "low", "admin": "low", "docker": "medium", "lxd": "medium", "disk": "medium"}
RISKY_CAPS = ("cap_setuid", "cap_setgid", "cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_dac_override",
              "cap_dac_read_search", "cap_chown", "cap_fowner", "cap_sys_rawio", "cap_setfcap", "cap_setpcap",
              "cap_bpf")  # fmt: skip
TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
INTERPRETERS = re.compile(r"(?:ba|da|z|k|c|tc)?sh|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node|lua[0-9.]*")
RUNNERS = {"sudo", "nohup", "exec", "env", "nice", "ionice", "timeout", "setsid", "stdbuf", "chroot", "busybox"}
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
    """(path, owner uid, mode, lines or None if unreadable) for each file a header introduced."""
    header = re.compile(rf"^==> {re.escape(marker)} (?P<path>/[^\t]*)\t(?P<uid>\d+)\t(?P<mode>[0-7]+)$")
    found: list[tuple[str, str, str, list[str] | None]] = []
    expecting = False
    for line in stdout.splitlines():  # a header with no content line after it: the file was not readable
        match = header.match(line)
        if match:
            found.append((match["path"], match["uid"], match["mode"], None))
            expecting = True
        elif expecting and found:
            try:
                content: str | None = base64.b64decode(line, validate=True).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                content = None
            path, uid, mode, _ = found[-1]
            found[-1] = (path, uid, mode, content.splitlines() if content is not None else None)
            expecting = False
    return found


def _rule(rule: str, severity: str, title: str, layer: str) -> dict[str, Any]:
    return {"layer": layer, "rule": {"id": rule, "severity": severity, "ruleset": RULESET}, "title": _text(title, 300)}


def _finding(host_id: str, base: dict[str, Any], name: str, version: str = "") -> dict[str, Any]:
    return {"host_id": host_id, "confidence": "high", **base,
            "package": {"name": _text(name, 256) or "-", "version": _text(version, 256), "type": "host_object"}}  # fmt: skip


def most_severe(items: list[dict[str, Any]], limit: int = MAX_ITEMS) -> list[dict[str, Any]]:
    """At most `limit` findings, the most severe first: a flood of observations never hides a lead."""
    return sorted(items, key=lambda f: SEVERITY_ORDER.get(f["rule"]["severity"], 9))[:limit]


def accounts(host_id: str, passwd: str, group: str) -> list[dict[str, Any]]:
    found = []
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[2] == "0" and parts[0] != "root":
            found.append(_finding(host_id, _rule("triage.uid0_account", "critical",
                                                 f"account {_text(parts[0], 64)} has user id 0 (root's powers)", INTEGRITY), parts[0]))  # fmt: skip
    for line in group.splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0] in ADMIN_GROUPS:
            for member in filter(None, parts[3].split(",")):
                found.append(_finding(host_id, _rule("triage.admin_group_member", ADMIN_GROUPS[parts[0]],
                                                     f"{_text(member, 64)} is in {parts[0]}", TRIAGE), member, parts[0]))  # fmt: skip
    return found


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
        owners = homes.get(path.rsplit("/.ssh/", 1)[0], [])
        root = any(uid == "0" for _, uid in owners)
        names = [name for name, uid in owners if uid == "0" or not root]
        account = ",".join(names) if names else (path.split("/")[2] if path.count("/") > 2 else "?")
        who = _text(account, 64)
        for line in lines or []:
            tokens = line.split()
            index = next((i for i, token in enumerate(tokens) if KEY_TYPES.fullmatch(token)), None)
            fingerprint = _fingerprint(tokens[index + 1]) if index is not None and index + 1 < len(tokens) else None
            if index is None or fingerprint is None:
                continue
            options = " with options" if index else ""
            if root:
                base = _rule("triage.root_ssh_key", "high",
                             f"a {tokens[index]} key{options} may log in as {who} (user id 0): {fingerprint}", INTEGRITY)  # fmt: skip
            else:
                base = _rule("triage.ssh_key", "info", f"a {tokens[index]} key{options} may log in as {who}", TRIAGE)
            found.append(_finding(host_id, base, account, fingerprint))
    return found


_COMMENT = re.compile(r"\s+#(?!\d).*$")  # `#123` is a user id in sudoers, not a comment
_DEFAULTS = re.compile(r"^Defaults(?:[\s:!>@]|$)")
_TAG = re.compile(
    r"^(NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|NOLOG_OUTPUT|MAIL|NOMAIL|"
    r"FOLLOW|NOFOLLOW|INTERCEPT|NOINTERCEPT)\s*:\s*"
)


def _sudo_lines(lines: list[str]) -> list[str]:
    """Logical sudoers lines: continuations joined, trailing comments cut (includes kept)."""
    joined, current = [], ""
    for line in lines:
        stripped = line.strip()
        if stripped.endswith("\\"):
            current += stripped[:-1] + " "
            continue
        joined.append(current + stripped)
        current = ""
    kept = []
    for line in joined:
        if re.match(r"^[#@]include(?:dir)?\s", line):
            kept.append(line)
        elif line and not line.startswith("#"):
            kept.append(_COMMENT.sub("", line))
    return kept


def _all_aliases(lines: list[str]) -> set[str]:
    aliases: set[str] = set()
    for line in lines:
        match = re.match(r"^Cmnd_Alias\s+(.*)$", line)
        for part in match[1].split(":") if match else []:
            name, _, value = part.partition("=")
            if any(v.strip() == "ALL" or v.strip() in aliases for v in value.split(",")):
                aliases.add(name.strip())
    return aliases


def _nopasswd_all(spec: str, aliases: set[str]) -> bool:
    """Whether a user spec's commands include ALL (or an alias of it) under NOPASSWD."""
    nopasswd = False
    for part in spec.split(","):
        text = re.sub(r"^\s*\([^)]*\)\s*", "", part.strip())  # runas
        while tag := _TAG.match(text):
            nopasswd = True if tag[1] == "NOPASSWD" else (False if tag[1] == "PASSWD" else nopasswd)
            text = text[tag.end() :]
        if nopasswd and (text.strip() == "ALL" or text.strip() in aliases):
            return True
    return False


def sudo(host_id: str, listed: list[tuple[str, str, str, list[str] | None]]) -> list[dict[str, Any]]:
    found = []
    every = [(path, line) for path, _u, _m, lines in listed for line in _sudo_lines(lines or [])]
    aliases = _all_aliases([line for _, line in every])
    for path, line in every:
        where = _text(path, 80)
        include = re.match(r"^[#@]include(?:dir)?\s+(\S+)", line)
        if include:
            target = include[1]
            if not (target in ("/etc/sudoers", "/etc/sudoers.d") or target.startswith("/etc/sudoers.d/")):
                found.append(_finding(host_id, _rule("triage.sudo_include", "high",
                                                     f"{where} makes sudo read {_text(target, 100)}", INTEGRITY), target, where))  # fmt: skip
            continue
        if _DEFAULTS.match(line):
            if re.search(r"(?:^|[\s,])!\s*authenticate\b", line[8:]):
                found.append(_finding(host_id, _rule("triage.sudo_no_authenticate", "high",
                                                     f"{where} turns off sudo's password check: {line[:120]}", INTEGRITY),
                                      "Defaults", where))  # fmt: skip
            continue
        if re.match(r"^(?:Cmnd|User|Host|Runas)_Alias\s", line):
            continue
        who, _, rest = line.partition(" ")
        spec = rest.partition("=")[2]
        if who in ("root", "%root") or not spec or not _nopasswd_all(spec, aliases):
            continue
        found.append(_finding(host_id, _rule("triage.sudo_nopasswd_all", "high",
                                             f"{_text(who, 64)} may run everything as root without a password ({where})",
                                             INTEGRITY), who, where))  # fmt: skip
    return found


def _normal(text: str) -> str:
    """Paths as the shell resolves them: //x and /./x are /x."""
    previous = None
    while previous != text:
        previous, text = text, re.sub(r"/\./", "/", re.sub(r"/{2,}", "/", text))
    return text


def _in_temp(word: str) -> bool:
    word = _normal(word.strip("'\""))
    return any(word == d or word.startswith(d + "/") for d in TEMP_DIRS)


def _runs_from_temp(command: str) -> bool:
    """A command segment's program, or the script its interpreter runs, is under a temp dir; or it
    changes into one and runs something relative (`cd /tmp && ./x`)."""
    in_temp_dir = False
    for segment in re.split(r"&&|\|\||[;|&]", command):
        words = segment.split()
        while words and (words[0] in RUNNERS or "=" in words[0] or words[0].startswith("-") or words[0].isdigit()):
            words = words[1:]
        if not words:
            continue
        program = words[0]
        if program == "cd":
            in_temp_dir = len(words) > 1 and _in_temp(words[1])
            continue
        if _in_temp(program) or (in_temp_dir and program.startswith("./")):
            return True
        name = program.rsplit("/", 1)[-1]
        args = [w for w in words[1:] if not w.startswith("-")]
        if (
            INTERPRETERS.fullmatch(name)
            and args
            and (_in_temp(args[0]) or (in_temp_dir and not args[0].startswith("/")))
        ):
            return True
    return False


def _command(line: str, system: bool) -> str:
    """A crontab line's command: after the five time fields (or one @keyword) and, in /etc/crontab
    and /etc/cron.d, the user."""
    words = line.split(None, 7)
    skip = (1 if words and words[0].startswith("@") else 5) + (1 if system else 0)
    return line.split(None, skip)[skip] if len(line.split(None, skip)) > skip else ""


def cron(host_id: str, listed: list[tuple[str, str, str, list[str] | None]]) -> list[dict[str, Any]]:
    found = []
    for path, _uid, _mode, lines in listed:
        system = not path.startswith("/var/spool/cron")
        for line in lines or []:
            text = line.strip()
            if not text or text.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", text):
                continue
            digest = hashlib.sha256(text.encode()).hexdigest()[:16]
            where = _text(path, 80)
            if FETCH_RUN.search(text):
                base = _rule("triage.cron_fetch_and_run", "high",
                             f"a cron line in {where} downloads and runs code: {text[:150]}", INTEGRITY)  # fmt: skip
            elif _runs_from_temp(_normal(_command(text, system))):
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


def _directive(line: str) -> tuple[str, str] | None:
    """(keyword, first value) of an sshd_config line: `Key value`, `Key=value`, quotes removed."""
    if line.lstrip().startswith("#"):
        return None
    match = re.match(r"^\s*([A-Za-z]+)\s*(?:=\s*|\s+)(.*)$", line)
    if not match:
        return None
    value = match[2].strip()
    value = value[1:].split('"', 1)[0] if value.startswith('"') else (value.split()[0] if value.split() else "")
    return match[1].lower(), value


def sshd_settings(
    listed: list[tuple[str, str, str, list[str] | None]],
) -> tuple[dict[str, str], dict[str, list[str]], list[str]]:
    """(global values, {keyword: values set in Match blocks}, gaps), as sshd reads its files:
    Include in place (relative to /etc/ssh, glob patterns), first value wins, Match ends the global part."""
    by_path = {path: lines for path, _u, _m, lines in listed}
    values: dict[str, str] = {}
    matched: dict[str, list[str]] = {}
    gaps: list[str] = []

    def read(lines: list[str], depth: int, in_match: bool) -> bool:
        for line in lines:
            parsed = _directive(line)
            if parsed is None:
                continue
            key, value = parsed
            if key == "match":
                in_match = True
                continue
            if key == "include" and depth < 8:
                for pattern in re.split(r"\s+", re.sub(r"^\s*include\s*=?\s*", "", line, flags=re.I).strip()):
                    pattern = pattern if pattern.startswith("/") else "/etc/ssh/" + pattern
                    hits = sorted(p for p in by_path if fnmatch.fnmatchcase(p, pattern))
                    if not hits and not pattern.startswith("/etc/ssh/sshd_config.d/"):
                        gaps.append(f"sshd includes {_text(pattern, 80)}, which posture did not read")
                    for path in hits:
                        if by_path[path] is None:
                            gaps.append(f"{_text(path, 80)} is not readable")
                        else:
                            in_match = read(by_path[path] or [], depth + 1, in_match)
                continue
            if in_match:
                matched.setdefault(key, []).append(value.lower())
            else:
                values.setdefault(key, value.lower())
        return in_match

    read(by_path.get("/etc/ssh/sshd_config") or [], 0, False)
    return values, matched, gaps


def sshd(host_id: str, listed: list[tuple[str, str, str, list[str] | None]]) -> list[dict[str, Any]]:
    if not any(path == "/etc/ssh/sshd_config" and lines is not None for path, _u, _m, lines in listed):
        return []
    values, matched, _gaps = sshd_settings(listed)
    checks = (("permitrootlogin", "yes", "triage.sshd_root_login", "medium", "sshd lets root log in with a password"),
              ("passwordauthentication", "yes", "triage.sshd_password_auth", "low", "sshd accepts password logins"),
              ("permitemptypasswords", "yes", "triage.sshd_empty_passwords", "high", "sshd accepts empty passwords"))  # fmt: skip
    defaults = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "permitemptypasswords": "no"}
    found = []
    for key, bad, rule, severity, title in checks:
        if values.get(key, defaults[key]) == bad:
            found.append(_finding(host_id, _rule(rule, severity, title, HARDENING), "sshd", bad))
        elif bad in matched.get(key, []):
            found.append(_finding(host_id, _rule(rule, severity, f"{title} for some connections (a Match block)",
                                                 HARDENING), "sshd", f"{bad} (Match)"))  # fmt: skip
    return found


def sshd_gaps(listed: list[tuple[str, str, str, list[str] | None]]) -> list[str]:
    return sshd_settings(listed)[2]


def keys_gap(sshd_listed: list[tuple[str, str, str, list[str] | None]]) -> str | None:
    """sshd reading keys from elsewhere (AuthorizedKeysFile, AuthorizedKeysCommand) or a
    configuration posture could not read: the keys posture lists may not be all of them."""
    if not any(p == "/etc/ssh/sshd_config" and lines is not None for p, _u, _m, lines in sshd_listed):
        return "sshd's configuration was not readable: keys it reads from elsewhere are unknown"
    files: set[str] = set()
    for _p, _u, _m, lines in sshd_listed:
        for line in lines or []:
            match = re.match(r"^\s*(AuthorizedKeys(?:File|Command))\s*(?:=\s*|\s+)(.*)$", line, re.I)
            if not match:
                continue
            if match[1].lower() == "authorizedkeyscommand" and match[2].strip().lower() != "none":
                return "sshd runs an AuthorizedKeysCommand: the keys it returns are not listed"
            files |= set(match[2].split())
    if files - DEFAULT_KEYS_FILE:
        return "sshd reads keys from another AuthorizedKeysFile: those are not listed"
    return None

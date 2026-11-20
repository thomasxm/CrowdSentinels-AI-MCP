"""Exercise triage: what an attacker on a Linux host changes first, read in seconds.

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
import posixpath
import re
import shlex
from typing import Any

RULESET, SCANNER = "posture", "posture-triage"
INTEGRITY, TRIAGE, HARDENING = "integrity", "triage", "hardening"
ADMIN_GROUPS = {"sudo": "low", "wheel": "low", "admin": "low", "docker": "medium", "lxd": "medium", "disk": "medium"}
RISKY_CAPS = ("cap_setuid", "cap_setgid", "cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_dac_override",
              "cap_dac_read_search", "cap_chown", "cap_fowner", "cap_sys_rawio", "cap_setfcap", "cap_setpcap",
              "cap_bpf")  # fmt: skip
TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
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
    "time",
    "flock",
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
        path, uid, mode, lines = found[current]
        if lines is None and content is not None:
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
        if path.rsplit("/", 1)[-1] not in ("authorized_keys", "authorized_keys2"):
            continue  # a backup copy is not read by sshd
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
        parts = line.split(None, 1)
        who, rest = (parts[0], parts[1]) if len(parts) == 2 else (line, "")
        groups = re.split(r"\s+:\s*(?=[^\s=:,]+\s*=)", rest)  # `host=cmds : host=cmds`
        if who in ("root", "%root") or not any(_nopasswd_all(g.partition("=")[2], aliases) for g in groups):
            continue
        found.append(_finding(host_id, _rule("triage.sudo_nopasswd_all", "high",
                                             f"{_text(who, 64)} may run everything as root without a password ({where})",
                                             INTEGRITY), who, where))  # fmt: skip
    return found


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


_RUNNER_ARGS = {"sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R", "-T"},
                "nice": {"-n"}, "ionice": {"-c", "-n", "-p"}, "timeout": {"-k", "-s"}, "xargs": {"-I", "-n", "-P", "-d", "-a"},
                "env": {"-u", "-C", "-S", "--split-string", "--unset", "--chdir"}, "stdbuf": {"-i", "-o", "-e"},
                "flock": {"-w", "-E", "--wait", "--timeout", "--conflict-exit-code"}}  # fmt: skip
_SU_SHORT_ARGS = "sgGwc"  # su's short options that take a value
_SU_LONG = {"--shell": "s", "--group": "g", "--supp-group": "G", "--whitelist-environment": "w", "--command": "c",
            "--session-command": "c"}  # fmt: skip


SHELL_WORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "!", "{", "}", "time"}
MAX_LINE = (
    4096  # longer cron lines are not analysed: the family is partial instead (a hostile line cannot stall triage)
)


def _walk(words: list[str]) -> tuple[list[str], list[str]]:
    """The words of a command from its program on (shell keywords, variable assignments and
    launchers with their options and arguments skipped), and the command strings launchers carry
    (`env -S S`, `flock FILE -c S`). Walks by index: a million assignments cost one pass."""
    i, n, inner = 0, len(words), []
    while i < n:
        word = words[i]
        name = word.rsplit("/", 1)[-1]
        if word in SHELL_WORDS or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", word):
            i += 1
            continue
        if name not in RUNNERS:
            return words[i:], inner
        i += 1
        while i < n and words[i].startswith("-"):
            option = words[i]
            if name == "env" and option in ("-S", "--split-string") and i + 1 < n:
                inner.append(words[i + 1])
            elif name == "env" and option.startswith("--split-string="):
                inner.append(option.split("=", 1)[1])
            elif name == "env" and option.startswith("-S") and len(option) > 2:  # -SCOMMAND
                inner.append(option[2:])
            i += 2 if option in _RUNNER_ARGS.get(name, set()) else 1
        if name in ("timeout", "chroot", "flock") and i < n:
            i += 1  # the duration, the new root, the lock file
        if name == "flock" and i < n and words[i] in ("-c", "--command"):  # flock FILE -c COMMAND
            inner += words[i + 1 : i + 2]
            return [], inner
    return [], inner


def _program(words: list[str]) -> list[str]:
    return _walk(words)[0]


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
    """su's command strings (-c in any form, anywhere) and the programs it runs: a shell given
    with -s, or a script after the user (su passes it to the user's shell)."""
    inner, programs, positional, i = [], [], [], 1
    while i < len(words):
        word = words[i]
        if word == "-" or not word.startswith("-"):
            positional.append(word)
            i += 1
            continue
        option, value, i = _su_option(words, i)
        if option == "c":
            inner.append(value)
        elif option == "s":
            programs.append(value)
    users = [w for w in positional if w != "-"]
    if not inner and len(users) > 1:
        programs.append(users[1])
    return inner, programs


def _inner(raw: list[str]) -> list[str]:
    """Command strings a command runs: `$(S)` / backticks anywhere; those its launchers carry;
    `sh -c S`, `su ... -c S`, `eval S...` and `find ... -exec CMD ;`."""
    found = []
    for word in raw:
        found += [a or b for a, b in re.findall(r"\$\(([^()]*)\)|`([^`]*)`", word)]
    words, carried = _walk(raw)
    found += carried
    name = words[0].rsplit("/", 1)[-1] if words else ""
    if name == "eval":
        found.append(" ".join(words[1:]))
    elif name == "su":
        found += _su(words)[0]
    elif name == "find":
        for k, word in enumerate(words):
            if word in ("-exec", "-execdir", "-ok", "-okdir"):
                rest = words[k + 1 :]
                end = next((m for m, w in enumerate(rest) if w in (";", "+", "{}")), len(rest))
                found.append(shlex.join(rest[:end]))
    elif "-c" in words[1:] and INTERPRETERS.fullmatch(name):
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
        if (INTERPRETERS.fullmatch(name) or program in (".", "source")) and "-c" not in words[1:]:
            if args and (_in_temp(args[0]) or (in_temp_dir and not args[0].startswith("/"))):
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


MAX_SSHD_WORK = 20_000  # lines, include patterns and included files, each counted every time it is read
MAX_INCLUDE_PATTERNS = 256  # distinct include patterns (a real configuration has one or two)
MAX_INCLUDE_DEPTH = 16  # as sshd's own limit (servconf.c SERVCONF_MAX_DEPTH)


def _directive(line: str) -> tuple[str, str] | None:
    """(keyword, first value) of an sshd_config line: `Key value`, `Key=value`, quotes removed."""
    if line.lstrip().startswith("#"):
        return None
    match = re.match(r"^\s*([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.*)$", line)  # X11Forwarding too
    if not match:
        return None
    value = match[2].strip()
    value = value[1:].split('"', 1)[0] if value.startswith('"') else (value.split()[0] if value.split() else "")
    return match[1].lower(), value


SSHD_DROP_INS = "/etc/ssh/sshd_config.d"  # the collector lists this folder itself, one level deep
_GLOB = re.compile(r"[*?\[]")


def _glob_part(name: str, pattern: str) -> bool:
    """One path part matched as sshd's glob(3) matches it: no leading dot unless the pattern has
    one, and `[^...]` negates as `[!...]` does (each part alone, so `*` never crosses a `/`)."""
    if name.startswith(".") and not pattern.startswith("."):
        return False
    return fnmatch.fnmatchcase(name, pattern.replace("[^", "[!"))


def _include_targets(pattern: str, paths: set[str]) -> tuple[list[str], str | None]:
    """(the collected files an sshd Include names, why posture cannot know them all or None). The
    collector lists /etc/ssh/sshd_config, sshd_config.d (one level) and a few named files: any
    other folder, a wildcard in a folder name or a `..` (sshd resolves it on disk, through links)
    names files posture did not see."""
    full = pattern if pattern.startswith("/") else "/etc/ssh/" + pattern
    parts = full.split("/")[1:]
    if not parts or any(part in ("", ".", "..") for part in parts):
        return [], f"sshd includes {_text(full, 80)}, which posture did not read (sshd resolves it on the host)"
    folder, name = "/" + "/".join(parts[:-1]), parts[-1]
    if folder == SSHD_DROP_INS and not _GLOB.search(folder):
        return sorted(
            p for p in paths if posixpath.dirname(p) == folder and _glob_part(posixpath.basename(p), name)
        ), None
    if _GLOB.search(full):
        return [], f"sshd includes {_text(full, 80)}, which posture did not read"
    return ([full], None) if full in paths else ([], f"sshd includes {_text(full, 80)}, which posture did not read")


def _include_patterns(line: str) -> list[str] | None:
    """The patterns of an Include line as sshd splits them (quotes, a trailing comment), or None."""
    try:
        return shlex.split(re.sub(r"^\s*include\s*=?\s*", "", line, flags=re.I), comments=True)
    except ValueError:
        return None


def _parsed(lines: list[str]) -> list[tuple[str, str, list[str] | None]]:
    """(keyword, lower-cased value, Include patterns) of each directive: parsed once per file."""
    found = []
    for line in lines:
        parsed = _directive(line)
        if parsed:
            key, value = parsed
            found.append((key, value.lower(), _include_patterns(line) if key == "include" else None))
    return found


def sshd_settings(
    listed: list[tuple[str, str, str, list[str] | None]],
) -> tuple[dict[str, str], dict[str, list[str]], list[str]]:
    """(global values, {keyword: values set in Match blocks}, gaps), as sshd reads its files:
    Include in place (relative to /etc/ssh, glob(3) patterns), first value wins, Match ends the
    global part of the file it is in. A Match inside an included file ends at that file's end: the
    file that included it goes on in the state it was in (as `sshd -T` shows). What is read is
    bounded: every directive, include pattern and included file costs one unit, each file is parsed
    once, and at most MAX_INCLUDE_PATTERNS distinct patterns are resolved."""
    by_path = {path: lines for path, _u, _m, lines in listed}
    paths, parsed_of, targets_of = set(by_path), {}, {}
    values: dict[str, str] = {}
    matched: dict[str, list[str]] = {}
    gaps: list[str] = []
    budget = [MAX_SSHD_WORK]

    def gap(message: str) -> None:
        if message not in gaps:
            gaps.append(message)

    def spend() -> bool:
        budget[0] -= 1
        if budget[0] < 0:
            gap(f"sshd's configuration and includes hold more than {MAX_SSHD_WORK} directives, patterns and "
                "files: the rest was not read")  # fmt: skip
            return False
        return True

    def targets(pattern: str) -> list[str]:
        if pattern not in targets_of:
            if len(targets_of) >= MAX_INCLUDE_PATTERNS:
                gap(f"sshd includes more than {MAX_INCLUDE_PATTERNS} patterns: the rest was not read")
                return []
            targets_of[pattern] = _include_targets(pattern, paths)
        hits, why = targets_of[pattern]
        if why:
            gap(why)
        return hits

    def read(path: str, depth: int, in_match: bool) -> None:
        if path not in parsed_of:
            parsed_of[path] = _parsed(by_path.get(path) or [])
        for key, value, patterns in parsed_of[path]:
            if not spend():
                return
            if key == "match":
                in_match = True
            elif key != "include":
                (matched.setdefault(key, []).append(value) if in_match else values.setdefault(key, value))
            elif depth >= MAX_INCLUDE_DEPTH:
                gap(f"sshd includes nest deeper than {MAX_INCLUDE_DEPTH}: the deeper files were not read")
            elif patterns is None:
                gap("an sshd Include line posture cannot split (an unclosed quote?)")
            else:
                for target in (t for pattern in patterns if spend() for t in targets(pattern)):
                    if not spend():
                        return
                    if by_path[target] is None:
                        gap(f"{_text(target, 80)} is not readable")
                    else:
                        read(target, depth + 1, in_match)

    read("/etc/ssh/sshd_config", 0, False)
    return values, matched, gaps


def sshd(
    host_id: str, listed: list[tuple[str, str, str, list[str] | None]], partial: bool = False
) -> list[dict[str, Any]]:
    """sshd's hardening findings. With a gap, from parsing or (`partial`) from the collector, a
    setting may be unread: no default stands in for it."""
    if not any(path == "/etc/ssh/sshd_config" and lines is not None for path, _u, _m, lines in listed):
        return []
    values, matched, gaps = sshd_settings(listed)
    checks = (("permitrootlogin", "yes", "triage.sshd_root_login", "medium", "sshd lets root log in with a password"),
              ("passwordauthentication", "yes", "triage.sshd_password_auth", "low", "sshd accepts password logins"),
              ("permitemptypasswords", "yes", "triage.sshd_empty_passwords", "high", "sshd accepts empty passwords"))  # fmt: skip
    defaults = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "permitemptypasswords": "no"}
    found = []
    ca = values.get("trustedusercakeys")
    if ca and ca != "none":  # certificate logins: who may log in is not in authorized_keys
        found.append(_finding(host_id, _rule("triage.sshd_user_ca", "info", f"sshd trusts user certificates signed by "
                                             f"the CA keys in {_text(ca, 100)}", TRIAGE), "sshd", ca))  # fmt: skip
    for key, bad, rule, severity, title in checks:
        # a read with gaps (the family is partial) may have missed the setting: no default stands in
        if values.get(key, None if gaps or partial else defaults[key]) == bad:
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
    unread = sshd_gaps(sshd_listed)
    if unread:
        return f"sshd reads files posture did not ({unread[0]}): keys it names there are unknown"
    files: set[str] = set()
    for _p, _u, _m, lines in sshd_listed:
        for line in lines or []:
            match = re.match(r"^\s*(AuthorizedKeys(?:File|Command))\s*(?:=\s*|\s+)(.*)$", line, re.I)
            if not match:
                continue
            if match[1].lower() == "authorizedkeyscommand" and match[2].strip().lower() != "none":
                return "sshd runs an AuthorizedKeysCommand: the keys it returns are not listed"
            files |= {word.strip('"') for word in match[2].split()}
    if files - DEFAULT_KEYS_FILE:
        return "sshd reads keys from another AuthorizedKeysFile: those are not listed"
    return None

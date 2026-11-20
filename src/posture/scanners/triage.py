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


MAX_SSHD_WORK = 20_000  # directives, include patterns and included files, each counted every time it is read
MAX_INCLUDE_PATTERNS = 256  # distinct include patterns (a real configuration has one or two)
MAX_INCLUDE_DEPTH = 16  # as sshd's own limit (servconf.c SERVCONF_MAX_DEPTH)
SSHD_DROP_INS = "/etc/ssh/sshd_config.d"  # the collector lists this folder itself, one level deep
_WHITESPACE = " \t\r\n"


def _strdelim(text: str) -> tuple[str, str] | None:
    """OpenSSH's strdelim (misc.c, split_equals): (the first word, the rest). A word may be in
    double quotes; one `=` may stand for the space. None for a quote that is not closed."""
    cut = next((i for i, c in enumerate(text) if c in _WHITESPACE + '"='), None)
    if cut is None:
        return text, ""
    if text[cut] == '"':
        text = text[:cut] + text[cut + 1 :]
        close = text.find('"', cut)
        return None if close < 0 else (text[:close], text[close + 1 :].lstrip(_WHITESPACE))
    word, rest = text[:cut], text[cut + 1 :].lstrip(_WHITESPACE)
    if text[cut] != "=" and rest.startswith("="):
        rest = rest[1:].lstrip(_WHITESPACE)
    return word, rest


def _argv_split(text: str) -> list[str] | None:
    """OpenSSH's argv_split (misc.c) with comments: words, single or double quotes removed, a
    backslash before a quote, a backslash or (unquoted) a space taken literally, any other kept; a
    word starting with `#` ends the line. None for a quote that is not closed (sshd refuses it)."""
    args, i, n = [], 0, len(text)
    while i < n:
        if text[i] in " \t":
            i += 1
            continue
        if text[i] == "#":
            break
        quote, word = "", []
        while i < n:
            c, nxt = text[i], text[i + 1] if i + 1 < n else ""
            if c == "\\" and (nxt in ("'", '"', "\\") or (not quote and nxt == " ")) and nxt:
                word.append(nxt)
                i += 1
            elif not quote and c in " \t":
                break
            elif not quote and c in "\"'":
                quote = c
            elif quote and c == quote:
                quote = ""
            else:
                word.append(c)
            i += 1
        if quote:
            return None
        args.append("".join(word))
    return args


def _directive(line: str) -> tuple[str, list[str] | None] | None:
    """(keyword, its arguments) of an sshd_config line as servconf.c splits it; arguments None for
    quotes sshd refuses; None for a blank or comment line, and for a keyword whose quote is not
    closed (sshd skips that line)."""
    first = _strdelim(line)
    if first is not None and first[0] == "":  # leading whitespace
        first = _strdelim(first[1])
    if first is None:
        return None
    keyword, rest = first
    if not keyword or keyword.startswith("#"):
        return None
    return keyword.lower(), _argv_split(rest)


# What posture reads exactly is a plain subset of sshd's syntax; anything else is a gap (the host
# is partial: nothing retires), never a guess. A host that can plant sshd_config can make the
# collector say anything, so exactness matters for real configurations, and boundedness for all.
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")  # NUL, form feed, ...: sshd cuts or glues lines
_PLAIN_PATTERN = re.compile(r"[A-Za-z0-9._/@+,:=~%*?!\[\]-]{1,1024}")  # no quote, escape or space
MAX_DROP_INS = 1_000  # files in sshd_config.d (a real host has a handful)


def _glob_tokens(part: str) -> list[tuple[str, Any]] | None:
    """One path part of a plain Include pattern as OpenBSD glob reads it: ("*",), ("?",), a set
    ("set", negated, [(low, high)]) or a literal byte. A `]` first in a set is a member, `a-z` a
    range unless `]` follows the `-`, `!` negates (`^` is a plain byte), a `[` with no closing `]`
    is a plain byte. None for a character class ([:alpha:]), which posture does not model."""
    raw, tokens, i = part.encode(), [], 0
    if b"[:" in raw:
        return None
    while i < len(raw):
        c = raw[i]
        if c == ord("*"):
            if not tokens or tokens[-1] != ("*", None):  # a run of stars is one star
                tokens.append(("*", None))
        elif c == ord("?"):
            tokens.append(("?", None))
        elif c == ord("[") and (close := raw.find(b"]", i + 2 + (raw[i + 1 : i + 2] == b"!"))) > 0:
            negate = raw[i + 1 : i + 2] == b"!"
            body, spans, j = raw[i + 1 + negate : close], [], 0
            while j < len(body):
                if j + 2 < len(body) and body[j + 1] == ord("-"):
                    spans.append((body[j], body[j + 2]))
                    j += 3
                else:
                    spans.append((body[j], body[j]))
                    j += 1
            tokens.append(("set", (negate, spans)))
            i = close
        else:
            tokens.append(("byte", c))
        i += 1
    return tokens


def _glob_match(tokens: list[tuple[str, Any]], name: bytes) -> bool:
    """glob.c's match(): one backtrack point (the last star), so time is linear in the name for each
    token, never exponential."""
    t = n = 0
    star_t, star_n = -1, 0
    while n < len(name):
        if t < len(tokens) and tokens[t][0] == "*":
            star_t, star_n, t = t, n, t + 1
            continue
        if t < len(tokens) and _one(tokens[t], name[n]):
            t, n = t + 1, n + 1
            continue
        if star_t < 0:
            return False
        star_n += 1
        t, n = star_t + 1, star_n
    return all(kind == "*" for kind, _ in tokens[t:])


def _one(token: tuple[str, Any], byte: int) -> bool:
    kind, value = token
    if kind == "?":
        return True
    if kind == "byte":
        return value == byte
    negate, spans = value
    return any(low <= byte <= high for low, high in spans) != negate


def _include_targets(pattern: str, drop_ins: list[str], paths: set[str]) -> tuple[list[str], str | None]:
    """(the collected files an sshd Include names, why posture cannot know them all or None). The
    collector lists /etc/ssh/sshd_config, sshd_config.d (one level) and a few named files: another
    folder, a wildcard in a folder, a `.` or `..` part (sshd resolves it on disk), a pattern outside
    the plain subset or a character class names files posture did not see."""
    full = pattern if pattern.startswith("/") else "/etc/ssh/" + pattern
    unread = f"sshd includes {_text(full, 80)}, which posture did not read"
    parts = full.split("/")[1:]
    if not _PLAIN_PATTERN.fullmatch(full) or any(part in ("", ".", "..") for part in parts):
        return [], unread + " (a path posture does not resolve)"
    folder, name = "/" + "/".join(parts[:-1]), parts[-1]
    if folder == SSHD_DROP_INS:
        tokens = _glob_tokens(name)
        if tokens is None:
            return [], unread + " (a character class)"
        if len(drop_ins) > MAX_DROP_INS:
            return [], f"{SSHD_DROP_INS} holds more than {MAX_DROP_INS} files: posture did not read them"
        dotted = name.startswith(".")  # glob: a leading dot only by a pattern's own dot
        found = [f"{folder}/{d}" for d in drop_ins if (dotted or not d.startswith("."))
                 and _glob_match(tokens, d.encode("utf-8", "surrogateescape"))]  # fmt: skip
        return found, None
    if re.search(r"[*?\[\]]", full):
        return [], unread
    return ([full], None) if full in paths else ([], unread)


def _parsed(lines: list[str]) -> list[tuple[str, list[str] | None]] | None:
    """(keyword, arguments) of each directive, parsed once per file; None when a line holds a
    control character (sshd cuts a line at a NUL and strips some others): posture does not guess."""
    if any(_CONTROL.search(line) for line in lines):
        return None
    return [found for found in map(_directive, lines) if found]


def _scope(args: list[str], scope: str) -> str | None:
    """The scope after a Match line: "all" for a plain `Match all` reached from the global part,
    "some" otherwise; None for an `all` posture does not read exactly (`Match all ""`). A file
    included from a conditional Match never applies to every connection (sshd: SSHCFG_NEVERMATCH)."""
    words = [a.lower() for a in args]
    if words == ["all"]:
        return "some" if scope == "nevermatch" else "all"
    if words and words[0] == "all":
        return None
    return "some"


def sshd_settings(
    listed: list[tuple[str, str, str, list[str] | None]],
) -> tuple[dict[str, str], dict[str, list[str]], list[str]]:
    """(values for every connection, {keyword: values set in conditional Match blocks}, gaps), as
    sshd reads its files (servconf.c): Include in place (relative to /etc/ssh, OpenBSD glob), first
    value wins, a Match ends the global part of the file it is in (an included file's Match ends at
    that file's end), and `Match all` applies to every connection, over the global value. Bounded:
    each file parsed once; directives, include patterns and included files cost MAX_SSHD_WORK."""
    by_path = {path: lines for path, _u, _m, lines in listed}
    paths, parsed_of, targets_of = set(by_path), {}, {}
    drop_ins = sorted(posixpath.basename(p) for p in paths if posixpath.dirname(p) == SSHD_DROP_INS)
    values: dict[str, str] = {}
    every: dict[str, str] = {}  # Match all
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
        return budget[0] >= 0

    def targets(pattern: str) -> list[str]:
        if pattern not in targets_of:
            if len(targets_of) >= MAX_INCLUDE_PATTERNS:
                gap(f"sshd includes more than {MAX_INCLUDE_PATTERNS} patterns: the rest was not read")
                return []
            targets_of[pattern] = _include_targets(pattern, drop_ins, paths)
        hits, why = targets_of[pattern]
        if why:
            gap(why)
        return hits

    def read(path: str, depth: int, scope: str) -> None:
        # scope: "" the global part, "all" a plain Match all, "some" a conditional Match, and
        # "nevermatch" a file included from a conditional Match (its settings are conditional too)
        if path not in parsed_of:
            parsed_of[path] = _parsed(by_path.get(path) or [])
        if parsed_of[path] is None:
            gap(f"{_text(path, 80)} holds control characters posture does not interpret")
            return
        for key, args in parsed_of[path]:
            if not spend():
                return
            if args is None:
                gap(f"{_text(path, 80)} has a line with quotes sshd refuses")
            elif key == "match":
                after = _scope(args, scope)
                if after is None:
                    gap(f"{_text(path, 80)} has a Match all posture does not read exactly")
                    return
                scope = after if scope != "nevermatch" or after == "some" else scope
            elif key == "include":
                if depth >= MAX_INCLUDE_DEPTH:
                    gap(f"sshd includes nest deeper than {MAX_INCLUDE_DEPTH}: the deeper files were not read")
                    continue
                for target in (t for pattern in args if spend() for t in targets(pattern)):
                    if not spend():
                        return
                    if by_path[target] is None:
                        gap(f"{_text(target, 80)} is not readable")
                    else:
                        read(target, depth + 1, "nevermatch" if scope in ("some", "nevermatch") else scope)
            elif args:
                value = args[0].lower()
                if scope in ("some", "nevermatch"):
                    matched.setdefault(key, []).append(value)
                else:
                    (every if scope == "all" else values).setdefault(key, value)

    read("/etc/ssh/sshd_config", 0, "")
    return {**values, **every}, matched, gaps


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
        for key, args in _parsed(lines or []):  # as sshd splits them: quotes, `=`, comments
            if key == "authorizedkeyscommand" and (args or ["none"])[0].lower() != "none":
                return "sshd runs an AuthorizedKeysCommand: the keys it returns are not listed"
            if key == "authorizedkeysfile":
                files |= set(args or [])
    if files - DEFAULT_KEYS_FILE:
        return "sshd reads keys from another AuthorizedKeysFile: those are not listed"
    return None

"""Exercise triage (plan §14): what an attacker on a Linux host changes first, read in seconds.

Input: the outputs of collect_triage.yml (getent, find + cat with a per-run marker, ss, getcap).
Every byte comes from the host: data, never instructions. File contents arrive behind a header
line that carries a marker posture chose for this run, so a file cannot fake another file's header.

Findings (ruleset `posture`, scanner `posture-triage`):
- integrity layer, IR leads (an attacker's first changes):
  - `triage.uid0_account`: an account other than root with user id 0;
  - `triage.root_ssh_key`: a key that may log in as root (one finding per key: a new key is new);
  - `triage.sudo_nopasswd_all`: a sudo rule giving everything without a password to anyone but root;
  - `triage.cron_fetch_and_run` / `triage.cron_temp_path`: a cron line that downloads and runs
    code, or runs something from /tmp, /var/tmp or /dev/shm;
  - `triage.risky_capability`: a file capability that grants root powers (setuid, sys_admin, ...);
- triage layer, what is there now (a new one shows as new): every other authorized SSH key,
  members of root-equivalent groups (sudo, wheel, admin; docker, lxd, disk), listening sockets;
- hardening layer: sshd allowing root login, password logins or empty passwords.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any

RULESET, SCANNER = "posture", "posture-triage"
INTEGRITY, TRIAGE, HARDENING = "integrity", "triage", "hardening"
ADMIN_GROUPS = {"sudo": "low", "wheel": "low", "admin": "low", "docker": "medium", "lxd": "medium", "disk": "medium"}
RISKY_CAPS = ("cap_setuid", "cap_setgid", "cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_dac_override",
              "cap_dac_read_search", "cap_chown", "cap_fowner", "cap_sys_rawio")  # fmt: skip
TEMP = re.compile(r"(?<![\w/.-])/(?:tmp|var/tmp|dev/shm)/")
FETCH_RUN = re.compile(r"\b(?:curl|wget|fetch)\b[^|;&]*\|\s*(?:ba|da|z|k)?sh\b|\bbase64\s+-d[^|]*\|\s*(?:ba)?sh\b")
KEY_TYPES = re.compile(
    r"(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)"
)
MAX_ITEMS = 500  # findings of one kind on one host; beyond that the host is partial


def _text(value: Any, limit: int = 200) -> str:
    return "".join(c for c in str(value or "") if c.isprintable())[:limit]


def files(stdout: str, marker: str) -> list[tuple[str, str, str, list[str]]]:
    """(path, owner uid, mode, lines) for each file a `find -printf` header introduced."""
    header = re.compile(rf"^==> {re.escape(marker)} (?P<path>/[^\t]*)\t(?P<uid>\d+)\t(?P<mode>[0-7]+)\t[0-9.]+$")
    found: list[tuple[str, str, str, list[str]]] = []
    for line in stdout.splitlines():
        match = header.match(line)
        if match:
            found.append((match["path"], match["uid"], match["mode"], []))
        elif found:
            found[-1][3].append(line)
    return found


def _rule(rule: str, severity: str, title: str, layer: str) -> dict[str, Any]:
    return {"layer": layer, "rule": {"id": rule, "severity": severity, "ruleset": RULESET}, "title": title[:300]}


def _finding(host_id: str, base: dict[str, Any], name: str, version: str = "") -> dict[str, Any]:
    return {"host_id": host_id, "confidence": "high", **base,
            "package": {"name": _text(name, 256) or "-", "version": _text(version, 256), "type": "host_object"}}  # fmt: skip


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
    except ValueError:
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def keys(host_id: str, listed: list[tuple[str, str, str, list[str]]], passwd: str) -> list[dict[str, Any]]:
    """One finding per authorized key: on root's account an IR lead, on anyone else's an observation."""
    homes = {}
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 7:
            homes.setdefault(parts[5].rstrip("/"), (parts[0], parts[2]))
    found = []
    for path, _uid, _mode, lines in listed:
        account, uid = homes.get(path.rsplit("/.ssh/", 1)[0], (path.split("/")[2] if path.count("/") > 2 else "?", "?"))
        for line in lines:
            tokens = line.split()
            index = next((i for i, token in enumerate(tokens) if KEY_TYPES.fullmatch(token)), None)
            if index is None or index + 1 >= len(tokens):
                continue
            fingerprint = _fingerprint(tokens[index + 1])
            if fingerprint is None:
                continue
            options = " with options" if index > 0 else ""
            if uid == "0":
                base = _rule("triage.root_ssh_key", "high", f"a {tokens[index]} key{options} may log in as {account} "
                             f"(uid 0): {fingerprint}", INTEGRITY)  # fmt: skip
            else:
                base = _rule(
                    "triage.ssh_key", "info", f"a {tokens[index]} key{options} may log in as {account}", TRIAGE
                )
            found.append(_finding(host_id, base, account, fingerprint))
    return found


def _sudo_lines(lines: list[str]) -> list[str]:
    """Logical sudoers lines: backslash continuations joined; comments and Defaults dropped."""
    joined, current = [], ""
    for line in lines:
        stripped = line.strip()
        if stripped.endswith("\\"):
            current += stripped[:-1] + " "
            continue
        joined.append(current + stripped)
        current = ""
    return [line for line in joined if line and not line.startswith(("#", "Defaults", "@include", "@includedir"))]


def sudo(host_id: str, listed: list[tuple[str, str, str, list[str]]]) -> list[dict[str, Any]]:
    found = []
    for path, _uid, _mode, lines in listed:
        for line in _sudo_lines(lines):
            who = line.split()[0] if line.split() else ""
            spec = line[len(who) :]
            if (
                who in ("root", "%root")
                or "NOPASSWD" not in spec
                or not re.search(r"(?:^|[:,\s])ALL\s*$", spec.strip())
            ):
                continue
            found.append(_finding(host_id, _rule("triage.sudo_nopasswd_all", "high",
                                                 f"{_text(who, 64)} may run everything as root without a password ({_text(path, 80)})",
                                                 INTEGRITY), who, _text(path, 120)))  # fmt: skip
    return found


def cron(host_id: str, listed: list[tuple[str, str, str, list[str]]]) -> list[dict[str, Any]]:
    found = []
    for path, _uid, _mode, lines in listed:
        for line in lines:
            text = line.strip()
            if not text or text.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", text):
                continue
            digest = hashlib.sha256(text.encode()).hexdigest()[:16]
            if FETCH_RUN.search(text):
                base = _rule("triage.cron_fetch_and_run", "high", f"a cron line in {_text(path, 80)} downloads and runs "
                             f"code: {_text(text, 150)}", INTEGRITY)  # fmt: skip
            elif TEMP.search(text):
                base = _rule("triage.cron_temp_path", "high", f"a cron line in {_text(path, 80)} runs from a temporary "
                             f"directory: {_text(text, 150)}", INTEGRITY)  # fmt: skip
            else:
                continue
            found.append(_finding(host_id, base, _text(path, 200), digest))
    return found


def capabilities(host_id: str, stdout: str) -> list[dict[str, Any]]:
    found = []
    for line in stdout.splitlines():
        match = re.match(r"^(?P<path>/\S+)\s+(?:=\s+)?(?P<caps>\S.*)$", line.strip())
        if not match:
            continue
        risky = sorted({cap for cap in RISKY_CAPS if cap in match["caps"].lower()})
        if risky:
            found.append(_finding(host_id, _rule("triage.risky_capability", "high",
                                                 f"{_text(match['path'], 120)} has {', '.join(risky)}: root powers "
                                                 "without setuid", INTEGRITY), match["path"], _text(match["caps"], 120)))  # fmt: skip
    return found


def _address(hexed: str) -> str:
    """/proc/net's address: IPv4 as one little-endian word, IPv6 as four."""
    raw = bytes.fromhex(hexed)
    if len(raw) == 4:
        return ".".join(str(b) for b in raw[::-1])
    words = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
    import ipaddress

    return f"[{ipaddress.IPv6Address(words).compressed}]"


def listening(host_id: str, tables: list[tuple[str, str, str, list[str]]]) -> list[dict[str, Any]]:
    """/proc/net/{tcp,tcp6,udp,udp6}: one observation per listening address and port (TCP in LISTEN,
    UDP bound), loopback ones too."""
    found, seen = [], set()
    for path, _uid, _mode, lines in tables:
        proto = "tcp" if "tcp" in path.rsplit("/", 1)[-1] else "udp"
        for line in lines[1:]:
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


def _sshd_values(listed: list[tuple[str, str, str, list[str]]]) -> dict[str, str]:
    """The first value of each directive, as sshd reads it: Include files in place, Match ends it."""
    by_path = {path: lines for path, _u, _m, lines in listed}
    values: dict[str, str] = {}

    def read(lines: list[str], depth: int = 0) -> bool:
        for line in lines:
            words = line.split()
            if not words or words[0].startswith("#"):
                continue
            key = words[0].lower()
            if key == "match":
                return False
            if key == "include" and depth < 4:
                for pattern in words[1:]:
                    regex = re.compile("^" + re.escape(pattern).replace(r"\*", "[^/]*") + "$")
                    for path in sorted(p for p in by_path if regex.match(p)):
                        if read(by_path[path], depth + 1) is False:
                            return False
                continue
            values.setdefault(key, " ".join(words[1:2]).lower())
        return True

    read(by_path.get("/etc/ssh/sshd_config", []))
    return values


def sshd(host_id: str, listed: list[tuple[str, str, str, list[str]]]) -> list[dict[str, Any]]:
    if not any(path == "/etc/ssh/sshd_config" for path, *_ in listed):
        return []
    values = _sshd_values(listed)
    checks = (("permitrootlogin", "yes", "triage.sshd_root_login", "medium", "sshd lets root log in with a password"),
              ("passwordauthentication", "yes", "triage.sshd_password_auth", "low", "sshd accepts password logins"),
              ("permitemptypasswords", "yes", "triage.sshd_empty_passwords", "high", "sshd accepts empty passwords"))  # fmt: skip
    defaults = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "permitemptypasswords": "no"}
    return [_finding(host_id, _rule(rule, severity, title, HARDENING), "sshd", values.get(key, defaults[key]))
            for key, bad, rule, severity, title in checks if values.get(key, defaults[key]) == bad]  # fmt: skip

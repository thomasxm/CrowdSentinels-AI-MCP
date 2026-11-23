"""The new content of a file a Linux host fix edits (src/posture/remediation/host_fix.py), computed
on the controller from the exact bytes the host check read, and proved with posture's own scanner
code: after the edit, the scanner that reported the finding must no longer see it, or the edit is
refused. Lines are disabled (commented out with posture's mark and the plan id), never removed, so
the change reads as what it is and the undo (the old bytes, kept on the host) restores it exactly.

Every input is host bytes: data only. Lines split on "\\n", as cron, sudo, sshd and apt read them.
"""

from __future__ import annotations

import configparser
import hashlib
import re

from src.posture.scanners import integrity, logins, privilege, provenance_refs, triage

MAX_FILE = 1 << 20  # bytes of one file posture edits (the check reads no more)


def mark(plan_id: str) -> bytes:
    return f"# disabled by CrowdSentinel posture ({plan_id}): ".encode()


def _lines(content: bytes) -> list[bytes]:
    return content.split(b"\n")


def _text(line: bytes) -> str:
    return line.decode("utf-8", "replace")


def _disable(lines: list[bytes], numbers: set[int], plan_id: str) -> bytes:
    return b"\n".join(mark(plan_id) + line if index in numbers else line for index, line in enumerate(lines))


def cron(content: bytes, path: str, digest: str, plan_id: str) -> bytes | None:
    """The cron file with every line of this digest disabled; None when no line has it, or the
    scanner would still report it."""
    lines = _lines(content)
    hits = {
        i for i, line in enumerate(lines) if hashlib.sha256(_text(line).strip().encode()).hexdigest()[:16] == digest
    }
    if not hits:
        return None
    new = _disable(lines, hits, plan_id)
    left = triage.cron("h", [(path, "0", "644", _text(new).split("\n"))])
    return None if any(f["package"]["version"] == digest for f in left) else new


def key(content: bytes, fingerprint: str, plan_id: str) -> bytes | None:
    """The authorized_keys file with the lines of this key disabled."""
    lines = _lines(content)
    hits = {i for i, line in enumerate(lines) if _key_of(_text(line)) == fingerprint}
    if not hits:
        return None
    new = _disable(lines, hits, plan_id)
    return None if any(_key_of(_text(line)) == fingerprint for line in _lines(new)) else new


def _key_of(line: str) -> str | None:
    """The key's fingerprint, read as the triage scan reads an authorized_keys line."""
    if line.lstrip().startswith("#"):
        return None
    tokens = line.split()
    index = next((i for i, token in enumerate(tokens) if triage.KEY_TYPES.fullmatch(token)), None)
    return triage._fingerprint(tokens[index + 1]) if index is not None and index + 1 < len(tokens) else None


_MATCH = re.compile(rb"^\s*match\s", re.IGNORECASE)


def sshd(content: bytes, keyword: str, value: str, in_match: bool, plan_id: str) -> bytes | None:
    """sshd_config with `keyword value` first (sshd takes the first value it reads, so it wins over
    the file's own line and any included file), or, for a value set in a Match block, those
    lines disabled. sshd itself checks the result on the host (`sshd -t`, then `sshd -T`)."""
    lines = _lines(content)
    wanted = keyword.lower().encode()
    if not in_match:
        head = f"# set by CrowdSentinel posture ({plan_id})\n{keyword} {value}\n".encode()
        return head + content
    inside, hits = False, set()
    for index, line in enumerate(lines):
        inside = inside or bool(_MATCH.match(line))
        words = line.strip().replace(b"=", b" ").split()
        if inside and len(words) >= 2 and words[0].lower() == wanted and words[1].lower() == b"yes":
            hits.add(index)
    return _disable(lines, hits, plan_id) if hits else None


def sudo(files: dict[str, bytes], principal: str, digest: str, plan_id: str) -> dict[str, bytes] | None:
    """{path: new content} for the sudo files whose rules grant `principal` the rule of this digest,
    those rules' lines disabled; None when no line does, or posture's reading still finds it."""
    listed: list[tuple[str, str, str, list[str] | None]] = [
        (path, "0", "440", _text(content).split("\n")) for path, content in files.items()
    ]
    aliases = [line for _p, _u, _m, lines in listed for line in triage._sudo_lines(lines or [])
               if privilege._ALIAS_LINE.match(line)]  # fmt: skip
    changed: dict[str, bytes] = {}
    for path, content in files.items():
        lines = _lines(content)
        hits = {n for start, end, logical in _logical(lines) if _grants(path, aliases, logical, principal, digest)
                for n in range(start, end + 1)}  # fmt: skip
        if hits:
            changed[path] = _disable(lines, hits, plan_id)
    if not changed:
        return None
    after = {**files, **changed}
    after_listed: list[tuple[str, str, str, list[str] | None]] = [
        (p, "0", "440", _text(c).split("\n")) for p, c in after.items()
    ]
    reading = privilege.parse(after_listed)
    still = any(principal in rule.principals and _digest(rule) == digest for rule in reading.rules)
    return None if still else changed


def _digest(rule: privilege.Rule) -> str:
    return hashlib.sha256(f"{rule.nopasswd}\0{', '.join(rule.commands)}".encode()).hexdigest()[:12]


def _grants(path: str, aliases: list[str], logical: str, principal: str, digest: str) -> bool:
    reading = privilege.parse([(path, "0", "440", [*aliases, logical])])
    return any(principal in rule.principals and _digest(rule) == digest for rule in reading.rules)


def _logical(lines: list[bytes]) -> list[tuple[int, int, str]]:
    """(first line, last line, the logical line) for each line a continuation joins, as sudo reads
    them; comment lines stand alone."""
    found, start, current = [], None, ""
    for index, raw in enumerate(lines):
        line = _text(raw)
        stripped = line.strip()
        if start is None and stripped.startswith("#") and not re.match(r"^#(?:\d|include)", stripped):
            continue
        start = index if start is None else start
        if stripped.endswith("\\"):
            current += stripped[:-1] + " "
            continue
        found.append((start, index, current + stripped))
        start, current = None, ""
    if start is not None:
        found.append((start, len(lines) - 1, current))
    return found


def apt(content: bytes, path: str, plan_id: str) -> bytes | None:
    """The apt source with its insecure options taken out: from a one-line entry's [options], and
    deb822 `Trusted: yes`-style fields disabled."""
    lines, changed = _lines(content), False
    out = []
    for raw in lines:
        line = _text(raw)
        body = line.split("#", 1)[0].strip()
        if body.startswith(("deb ", "deb-src ")) and (m := integrity._APT_OPTIONS.search(line)):
            kept = [o for o in m["options"].split() if not _insecure(o)]
            if len(kept) != len(m["options"].split()):
                options = f"[{' '.join(kept)}] " if kept else ""
                line = (line[: m.start()] + options + line[m.end():].lstrip()).rstrip()  # fmt: skip
                changed = True
                out.append(line.encode())
                continue
        elif ":" in body and not body.startswith(("deb ", "deb-src ")):
            key, _, value = body.partition(":")
            if integrity._INSECURE_APT.get(key.strip().lower()) == value.strip().lower():
                changed = True
                out.append(mark(plan_id) + raw)
                continue
        out.append(raw)
    if not changed:
        return None
    new = b"\n".join(out)
    return None if integrity._apt_findings("h", path, _text(new)) else new


def _insecure(option: str) -> bool:
    key, _, value = option.partition("=")
    return integrity._INSECURE_APT.get(key.lower()) == value.lower()


def dnf(content: bytes, path: str, section: str, setting: str, main_gpgcheck: bool, plan_id: str) -> bytes | None:
    """The dnf repository file with `setting=1` in `section` (gpgcheck or sslverify): its own line
    replaced, or a line added right after the section's header."""
    lines, inside, done, out = _lines(content), False, False, []
    header = re.compile(rf"^\s*\[{re.escape(section)}\]\s*$")
    own = re.compile(rf"^\s*{setting}\s*=", re.IGNORECASE)
    for raw in lines:
        line = _text(raw)
        if line.lstrip().startswith("["):
            inside = bool(header.match(line))
            out.append(raw)
            if inside and not done:  # configparser keeps an inline comment in the value: its own line
                out += [f"# set by CrowdSentinel posture ({plan_id})".encode(), f"{setting}=1".encode()]
                done = True
            continue
        if inside and own.match(line):
            out.append(mark(plan_id) + raw)
            continue
        out.append(raw)
    if not done:
        return None
    new = b"\n".join(out)
    rule = "hardening.repo_unsigned" if setting == "gpgcheck" else "hardening.repo_tls_unverified"
    try:
        left = integrity._dnf_findings("h", path, _text(new), main_gpgcheck)
    except configparser.Error:
        return None
    return None if any(f["rule"]["id"] == rule and f"[{section}]" in f["package"]["path"] for f in left) else new


def pam(files: dict[str, bytes], target: str, plan_id: str) -> dict[str, bytes] | None:
    """{path: new content} for the PAM files whose lines load or run `target` (read as posture's
    autostart check reads a PAM line), those lines disabled ({} when no line does); None when the
    edit would let anyone in without a password where they could not before (posture's own login
    judge, src/posture/scanners/logins.py, on the stacks before and after)."""
    changed: dict[str, bytes] = {}
    for path, content in files.items():
        lines = _lines(content)
        hits = {i for i, line in enumerate(lines) if _loads(_text(line), target)}
        if hits:
            changed[path] = _disable(lines, hits, plan_id)
    if not changed:
        return {}
    after = {**files, **changed}
    if any(_loads(_text(line), target) for content in after.values() for line in _lines(content)):
        return None
    return changed if _routes(after) <= _routes(files) else None


def _loads(line: str, target: str) -> bool:
    try:
        refs = provenance_refs._pam(line)
    except provenance_refs.Over:
        return True  # more than posture follows: count it as loading the target (never left behind)
    return any(target in ref.candidates for ref in refs)


def _routes(files: dict[str, bytes]) -> set[tuple[str, str, tuple[str, ...]]]:
    """Every way in with no password the PAM stacks give (file, who, services)."""
    stacks = logins.services({p.rsplit("/", 1)[-1]: _text(c).split("\n") for p, c in files.items()})
    routes, _readers, _problems = logins.judge(stacks, logins.Trusts(), logins.Facts())
    return {(r.file, r.who, r.services) for r in routes}

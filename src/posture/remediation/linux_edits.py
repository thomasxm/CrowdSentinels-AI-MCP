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


_PAM_MODULE_LINE = re.compile(r"\s*-?(auth|account|password|session)\s")
_PAM_INCLUDE = re.compile(r"\s*(?:@include\b|-?\w+\s+(?:include|substack)\b)")


def _disable_pam(lines: list[bytes], numbers: set[int], plan_id: str) -> bytes:
    """The PAM lines disabled, each module line followed by a counted no-op of its type
    (`[default=ignore] pam_permit.so`): a jump over it (success=N) still lands where it did."""
    out: list[bytes] = []
    for index, line in enumerate(lines):
        if index not in numbers:
            out.append(line)
            continue
        out.append(mark(plan_id) + line)
        last = index + 1 not in numbers or not _text(lines[index]).rstrip(" \t\r").endswith("\\")
        start = index
        while start - 1 in numbers and _text(lines[start - 1]).rstrip(" \t\r").endswith("\\"):
            start -= 1
        kind = _PAM_MODULE_LINE.match(_text(lines[start]))
        if last and kind and not _PAM_INCLUDE.match(_text(lines[start])):
            out.append(f"{kind[1]} [default=ignore] pam_permit.so".encode())
    return b"\n".join(out)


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
    the file's own line and any included file), or, for a value set in a Match block, that line
    disabled and the safe value set in its place, in the block (so the block still decides for its
    connections, never falling back to a stricter global value). sshd checks the result on the
    host (`sshd -t`)."""
    lines = _lines(content)
    wanted = keyword.lower().encode()
    if not in_match:
        head = f"# set by CrowdSentinel posture ({plan_id})\n{keyword} {value}\n".encode()
        return head + content
    inside, out, hit = False, [], False
    for line in lines:
        inside = inside or bool(_MATCH.match(line))
        words = line.strip().replace(b"=", b" ").split()
        if inside and len(words) >= 2 and words[0].lower() == wanted and words[1].lower() == b"yes":
            indent = line[: len(line) - len(line.lstrip())]
            out += [mark(plan_id) + line, indent + f"{keyword} {value}".encode()]  # the safe value, in the block
            hit = True
            continue
        out.append(line)
    return b"\n".join(out) if hit else None


def sudo(files: dict[str, bytes], principal: str, digest: str, plan_id: str,
         keep: str | None = None) -> dict[str, bytes] | None:  # fmt: skip
    """{path: new content} for the sudo files whose rules grant `principal` the rule of this digest,
    those rules' lines disabled; None when no line does, posture's reading still finds it, or the
    edit would take root from `keep` (posture's own patch account: its NOPASSWD ALL rule must stay).
    The aliases are read once for all the files, and one budget of expanded items is shared."""
    listed: list[tuple[str, str, str, list[str] | None]] = [
        (path, "0", "440", _text(content).split("\n")) for path, content in files.items()
    ]
    aliases = privilege._aliases([line for _p, _u, _m, lines in listed for line in triage._sudo_lines(lines or [])])
    budget = [privilege.MAX_EXPANDED]
    changed: dict[str, bytes] = {}
    for path, content in files.items():
        lines = _lines(content)
        hits: set[int] = set()
        for start, end, logical in _logical(lines):
            rules = privilege.line_rules(path, logical, aliases, budget)
            if any(principal in rule.principals and _digest(rule) == digest for rule in rules):
                hits.update(range(start, end + 1))
        if hits:
            changed[path] = _disable(lines, hits, plan_id)
    if not changed or budget[0] <= 0:
        return None  # nothing to disable, or more aliases than posture follows: never a guess
    after = {**files, **changed}
    after_listed: list[tuple[str, str, str, list[str] | None]] = [
        (p, "0", "440", _text(c).split("\n")) for p, c in after.items()
    ]
    reading = privilege.parse(after_listed)
    still = any(principal in rule.principals and _digest(rule) == digest for rule in reading.rules)
    if still or (keep and not _root_for(keep, reading)):
        return None
    return changed


def _root_for(account: str, reading: privilege.Sudoers) -> bool:
    """`account` may still run everything as root without a password, by a rule naming it."""
    return any(account in rule.principals and rule.nopasswd and "ALL" in rule.commands for rule in reading.rules)


def _digest(rule: privilege.Rule) -> str:
    return hashlib.sha256(f"{rule.nopasswd}\0{', '.join(rule.commands)}".encode()).hexdigest()[:12]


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
    autostart check reads a PAM line), those lines disabled ({} when no line does); None when
    posture's own login judge (src/posture/scanners/logins.py) finds a way in with no password the
    stacks did not give before, or someone the stacks let in with the right password is no longer
    let in (`_safe`), or it cannot tell."""
    changed: dict[str, bytes] = {}
    for path, content in files.items():
        lines = _lines(content)
        starts = {_start(lines, i) for i, line in enumerate(lines) if _loads(_text(line), target)}
        if any(not _may_go(_text(lines[i])) for i in starts):
            return None  # an account, session or password line that may decide its stack: by hand
        hits = {n for i in starts for n in _continued(lines, i)}
        if hits:
            changed[path] = _disable_pam(lines, hits, plan_id)
    if not changed:
        return {}
    after = {**files, **changed}
    if any(_loads(_text(line), target) for content in after.values() for line in _lines(content)):
        return None
    return changed if _safe(files, after) and _other_types_kept(files, after) else None


_TYPED = re.compile(r"\s*-?(\w+)\s+(\S+)")


def _may_go(text: str) -> bool:
    """An auth line (judged with posture's login model), or an optional account, session or password
    line: an optional module never decides a stack that has another module that does (and a stack
    it alone decided is caught by `_other_types_kept`)."""
    typed = _TYPED.match(text)
    if typed is None or typed[1].lower() not in ("account", "session", "password"):
        return True
    return typed[2].lower() == "optional"


def _start(lines: list[bytes], index: int) -> int:
    """The first physical line of the logical PAM line that `index` is part of."""
    while index > 0 and "#" not in _text(lines[index - 1]) and _text(lines[index - 1]).rstrip(" \t\r").endswith("\\"):
        index -= 1
    return index


def _passes(files: dict[str, bytes], kind: str) -> set[tuple[str, str]] | None:
    """(service, reading) for each account, session or password stack that lets someone through, run
    as libpam runs it (posture's login model, src/posture/scanners/logins.py): pam_deny refuses,
    pam_permit passes (posture's no-op is ignored by its own control), pam_nologin is ignored (no
    nologin file), and every other module once passes ("success") and once does nothing ("ignore").
    None: posture cannot tell."""
    stacks = logins.services({p.rsplit("/", 1)[-1]: _text(c).split("\n") for p, c in files.items()}, kind)
    used = sorted(
        {line.module for stack in stacks.values() if stack for line in stack if line.module in logins.SECRETS}
    )
    steps, found = [logins.MAX_STEPS], set()
    for service, stack in stacks.items():
        if stack is None:
            return None
        for who in [*used, "-"]:  # each directory or password module knowing the account in turn (sssd does
            for other in ("success", "ignore"):  # not know a local one), and none of them
                codes = tuple(_through(line, other, who) for line in stack)
                try:
                    if logins._run(stack, codes, steps)[0]:
                        found.add((service, f"{who}/{other}"))
                except logins.Spent:
                    return None
    return found


def _through(line: logins.Line, other: str, who: str = "-") -> str:
    if line.header:
        return "-"
    if not line.module:
        return logins.MUST_FAIL
    if line.module in logins.SECRETS:
        return "success" if line.module == who else "user_unknown"
    if line.module == "pam_deny.so":
        return "perm_denied"
    if line.module == "pam_permit.so":
        return "success"  # posture's no-op ([default=ignore]) turns it into ignore by its own control
    if line.module in ("pam_nologin.so", "pam_env.so", "pam_faildelay.so"):
        return "ignore"
    return other


def _other_types_kept(before: dict[str, bytes], after: dict[str, bytes]) -> bool:
    """Every service whose account, session or password stack lets someone through still does, in
    the same reading (posture's login judge reads auth stacks only: sshd runs the account and
    session stacks for a key login too, and libpam refuses everyone when one lets no one through);
    and a stack the edit changes that let someone through still does with every module posture does
    not know doing nothing (pam_motd ignores: the removed module may have been its only success)."""
    for kind in ("account", "session", "password"):
        was, now = _passes(before, kind), _passes(after, kind)
        if was is None or now is None or not was <= now:
            return False
        read = {p.rsplit("/", 1)[-1]: _text(c).split("\n") for p, c in before.items()}
        stacks_before = logins.services(read, kind)
        stacks_after = logins.services({p.rsplit("/", 1)[-1]: _text(c).split("\n") for p, c in after.items()}, kind)
        changed = {name for name, stack in stacks_before.items() if stack != stacks_after.get(name)}
        for name in changed:  # per account: a directory module letting its own users through stands in for none
            whos = {reading.split("/")[0] for service, reading in was if service == name}
            if any((name, f"{who}/ignore") not in now for who in whos):
                return False
    return True


def _loads(line: str, target: str) -> bool:
    try:
        refs = provenance_refs._pam(line)
    except provenance_refs.Over:
        return True  # more than posture follows: count it as loading the target (never left behind)
    return any(target in ref.candidates for ref in refs)


def _routes(files: dict[str, bytes]) -> set[tuple[str, str, tuple[str, ...]]] | None:
    """Every way in with no password the PAM stacks give (file, who, services); None when the judge
    could not follow every stack (never taken as safe)."""
    judged = _judged(files)
    return None if judged is None else {(r.file, r.who, r.services) for r in judged}


def _safe(before: dict[str, bytes], after: dict[str, bytes]) -> bool:
    """The edit gives no way in with no password the stacks did not give; keeps every login a known
    secret-checking module (logins.SECRETS) grants; and leaves every service that let someone in
    with a secret still letting someone in with one (a module posture does not know may be a
    planted alternative, or the only way in: removing the only way in is refused). False when
    posture cannot tell."""
    routes_before, routes_after = _routes(before), _routes(after)
    kept_before, kept_after = _with_secret(before), _with_secret(after)
    if routes_before is None or routes_after is None or kept_before is None or kept_after is None:
        return False
    known = {pair for pair in kept_before if pair[1] != "-"}
    services = {service for service, _who in kept_after}
    ignored_before, ignored_after = _with_secret(before, "ignore"), _with_secret(after, "ignore")  # modules
    # posture does not know may as well do nothing (pam_cap returns PAM_IGNORE for most accounts)
    if ignored_before is None or ignored_after is None:
        return False
    return (routes_after <= routes_before and known <= kept_after and ignored_before <= ignored_after
            and all(s in services for s, _who in kept_before))  # fmt: skip


MAX_PAM_TRIES = 32  # lines of one PAM file posture tries disabling, one at a time


def pam_route(files: dict[str, bytes], path: str, plan_id: str) -> dict[str, bytes] | None:
    """{path: new content}: lines of this PAM file disabled so posture's login judge finds no way in
    with no password through it, and none it did not find before, while everyone the stacks let in
    with the right password is still let in (`_safe`). The lines the judge names come first, then
    each of the file's own auth lines alone; None when none of these passes, or posture cannot tell."""
    name = path.rsplit("/", 1)[-1]
    content, judged = files.get(path), _judged(files)
    if content is None or judged is None:
        return None
    lines = _lines(content)
    first = {n for start in {r.number for r in judged if r.file == name} for n in _continued(lines, start - 1)}
    if not first:
        return None
    tries = [first, *[set(_continued(lines, i)) for i in _auth_lines(lines) if i not in first][:MAX_PAM_TRIES]]
    for numbers in tries:
        after = {**files, path: _disable_pam(lines, numbers, plan_id)}
        still = _judged(after)
        if still is not None and not any(r.file == name for r in still) and _safe(files, after):
            return {path: after[path]}
    return None


def _auth_lines(lines: list[bytes]) -> list[int]:
    """The 0-based first lines of this file's auth lines (a continuation's first line only)."""
    found, joined = [], False
    for index, raw in enumerate(lines):
        text = _text(raw).strip()
        if not joined and re.match(r"-?auth\s", text) and not _PAM_INCLUDE.match(text):
            found.append(index)
        joined = "#" not in text and text.endswith("\\")
    return found


def _secret_return(line: logins.Line, who: str, other: str = "success") -> str:
    """What a module returns to someone whose right secret `who` (a secret-checking module of
    logins.SECRETS, or "-": a module posture does not know) accepts: that module succeeds and every
    other secret-checking module does not know them; pam_deny (and an untrusted pam_rhosts)
    refuses, the modules that only set things up are ignored, pam_permit passes, and any other
    module returns `other`."""
    if line.header:
        return "-"
    if not line.module:
        return logins.MUST_FAIL
    if line.module in logins.SECRETS:
        return "success" if line.module == who else "user_unknown"
    if line.module in ("pam_deny.so", "pam_rhosts.so"):
        return "auth_err"
    if line.module in ("pam_env.so", "pam_faildelay.so"):
        return "ignore"
    return "success" if line.module == "pam_permit.so" else other


def _lets_in(stack: list[logins.Line], who: str, other: str, steps: list[int]) -> bool:
    return logins._run(stack, tuple(_secret_return(line, who, other) for line in stack), steps)[0]


def _with_secret(files: dict[str, bytes], other: str = "success") -> set[tuple[str, str]] | None:
    """(service, what knows them) for each way the stacks let in someone with the right secret:
    each module of logins.SECRETS the stacks use in turn, the others not knowing them (a local
    account is not sssd's); and "-", someone only a module posture does not know accepts, counted
    only where such a module is needed (the stack refuses when every unknown module refuses: a way
    in with no secret at all is not a password login to keep). An edit must keep every pair; None:
    posture cannot tell."""
    stacks = logins.services({p.rsplit("/", 1)[-1]: _text(c).split("\n") for p, c in files.items()})
    used = sorted(
        {line.module for stack in stacks.values() if stack for line in stack if line.module in logins.SECRETS}
    )
    steps, found = [logins.MAX_STEPS], set()
    for service, stack in stacks.items():
        if stack is None:
            return None  # longer than posture follows
        try:
            found |= {(service, who) for who in used if _lets_in(stack, who, other, steps)}
            if (
                other == "success"
                and _lets_in(stack, "-", "success", steps)
                and not _lets_in(stack, "-", "auth_err", steps)
            ):
                found.add((service, "-"))
        except logins.Spent:
            return None
    return found


def _judged(files: dict[str, bytes]) -> list[logins.Route] | None:
    """The judge's ways in with no password; None when it could not follow every stack."""
    stacks = logins.services({p.rsplit("/", 1)[-1]: _text(c).split("\n") for p, c in files.items()})
    routes, _trusted, problems = logins.judge(stacks, logins.Trusts(), logins.Facts())
    return None if problems else routes


def _continued(lines: list[bytes], index: int) -> list[int]:
    """The physical lines (0-based) of the logical PAM line starting at `index`, as libpam joins
    them: a line ending in a backslash, with no `#`, continues onto the next."""
    found = []
    while 0 <= index < len(lines):
        found.append(index)
        raw = _text(lines[index])
        if "#" in raw or not raw.rstrip(" \t\r\n").endswith("\\"):
            break
        index += 1
    return found

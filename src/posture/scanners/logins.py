"""Who may log in with no password, shown by effect (part of the integrity layer's autostart reading,
src/posture/scanners/provenance.py, which collects every file of /etc/pam.d and the trust files).

Two things decide it, each read the way the host's own code reads it:
- each PAM service's auth stack, run as libpam runs it (libpam/pam_handlers.c, pam_dispatch.c,
  libpam_internal/pam_line.c): its line reading, control flags, `[code=action]` lists, includes,
  substacks, jumps, and the lines libpam keeps as ones that always fail. Each module returns what
  its source returns to someone who has no password: pam_permit success; pam_deny auth_err;
  pam_env and pam_faildelay ignore; pam_nologin ignore while there is no nologin file; pam_securetty
  success for every account but root (and for root too where there is no securetty file);
  pam_rhosts success where a trust file lets the account in. A module that checks a secret fails,
  with any failure code; any other module may return anything. A stack is said to let someone in
  only when it does so whatever each module may return.
- the trust files glibc's ruserok(3) reads (inet/rcmd.c): /etc/hosts.equiv for accounts other
  than root, then the account's ~/.rhosts, each only when it is a regular file, not hard-linked,
  owned by root (or the account) and writable by no one else. The remote account name is the
  caller's to choose, so a `+` host lets anyone in from anywhere. sshd's host-based login reads
  /etc/ssh/shosts.equiv and ~/.shosts by its own rules: those are said with that condition.

No list of services, accounts or hosts is known here: only how libpam and ruserok decide.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

# libpam's return codes, by the names its control lists use (libpam/pam_tokens.h)
RETURNS = ("success", "open_err", "symbol_err", "service_err", "system_err", "buf_err", "perm_denied", "auth_err",
           "cred_insufficient", "authinfo_unavail", "user_unknown", "maxtries", "new_authtok_reqd", "acct_expired",
           "session_err", "cred_unavail", "cred_expired", "cred_err", "no_module_data", "conv_err", "authtok_err",
           "authtok_recover_err", "authtok_lock_busy", "authtok_disable_aging", "try_again", "ignore", "abort",
           "authtok_expired", "module_unknown", "bad_item", "conv_again", "incomplete")  # fmt: skip
ACTIONS = ("ignore", "ok", "done", "bad", "die", "reset")
MUST_FAIL = "perm_denied"  # PAM_MUST_FAIL_CODE
MAX_LEVEL = 16  # PAM_SUBSTACK_MAX_LEVEL: an include or substack nested deeper is a line that fails
MAX_STACK = 1024  # lines one service's auth stack may expand to: beyond, nothing is said of it
MAX_RUNS = 65536  # ways one stack is run (each module's possible returns): beyond, it is said, never claimed
MAX_LINES = 50_000  # lines all of one host's stacks may expand to (each service once): beyond, said
MAX_CHARS = 8 << 20  # characters of PAM lines one host's stacks may tokenize: beyond, said
MAX_STEPS = 4_000_000  # lines one host's stacks may run in all
MAX_TRUST_LINES = 4096
# what the lookup is asked, so pam_securetty and pam_nologin answer as their sources do
SECURETTY = ("/etc/securetty", "/usr/etc/securetty")
NOLOGIN = ("/run/nologin", "/var/run/nologin", "/etc/nologin")
FACTS = (*SECURETTY, *NOLOGIN)
# modules that check a secret the caller must give (a password, a token, a key, a finger)
SECRETS = {"pam_unix.so", "pam_userdb.so", "pam_sss.so", "pam_ldap.so", "pam_krb5.so", "pam_winbind.so",
           "pam_google_authenticator.so", "pam_oath.so", "pam_u2f.so", "pam_yubico.so", "pam_radius_auth.so",
           "pam_duo.so", "pam_pkcs11.so", "pam_p11.so", "pam_fprintd.so", "pam_systemd_home.so", "pam_tacplus.so"}  # fmt: skip
_SIMPLE = {  # pam_handlers.c: each flag's actions, and the action of every code it does not name
    "required": ({"success": "ok", "new_authtok_reqd": "ok", "ignore": "ignore"}, "bad"),
    "requisite": ({"success": "ok", "new_authtok_reqd": "ok", "ignore": "ignore"}, "die"),
    "optional": ({"success": "ok", "new_authtok_reqd": "ok"}, "ignore"),
    "sufficient": ({"success": "done", "new_authtok_reqd": "done"}, "ignore"),
}
_TYPES = ("auth", "account", "session", "password")
_TOKEN = re.compile(r"\[[^\]]*\]|[^\s\[]+")
_PAIR = re.compile(r"\s*([a-z_]+)\s*=\s*([a-z]+|[0-9]+)\s*")


@dataclass(frozen=True, eq=False)
class Line:
    file: str
    number: int
    level: int  # 0, and one more inside each substack
    explicit: dict[str, str]  # return code -> action
    default: str  # the action of every code not named
    module: str  # its file name; "" for a line libpam keeps as one that always fails
    args: tuple[str, ...] = ()
    header: bool = False  # a substack's own line: libpam runs nothing for it
    marks: frozenset[str] = frozenset()  # the arguments _returns reads (see _marks), worked out once

    def action(self, code: str) -> str:
        return self.explicit.get(code, self.default)


INT_MAX = 2**31 - 1


_MARKS = ("nullok", "successok")


def _marks(args: tuple[str, ...]) -> frozenset[str]:
    """The arguments that change what a module returns: nullok, successok, and a file= of its own."""
    return frozenset(
        [*(a for a in _MARKS if a in args), *(["file="] if any(a.startswith("file=") for a in args) else [])]
    )


def _jump(word: str) -> bool:
    """A jump libpam accepts: a positive number up to INT_MAX, leading zeros allowed."""
    digits = word.lstrip("0") if word.isascii() and word.isdigit() else ""
    return 0 < len(digits) <= 10 and int(digits) <= INT_MAX


def _control(word: str) -> tuple[dict[str, str], str] | None:
    """A control's actions as libpam parses them (pam_misc.c _pam_parse_control), or None for
    include and substack. A list it cannot parse makes every action bad."""
    simple = _SIMPLE.get(word.lower())
    if simple is not None:
        return dict(simple[0]), simple[1]
    if word.lower() in ("include", "substack"):
        return None
    if not (word.startswith("[") and word.endswith("]")):
        return {}, "bad"
    explicit: dict[str, str] = {}
    default, rest, at = None, word[1:-1], 0
    end = len(rest.rstrip())
    while at < end:  # one pass: each pair matched where the last ended
        match = _PAIR.match(rest, at)
        if not match or not (match[1] in RETURNS or match[1] == "default"):
            return {}, "bad"
        jump = match[2]
        if not (jump in ACTIONS or _jump(jump)):
            return {}, "bad"
        jump = jump if jump in ACTIONS else jump.lstrip("0")  # at most 10 digits from here on
        if match[1] == "default":
            default = default or jump  # it fills the codes not named yet: a later default fills none
        else:
            explicit[match[1]] = jump
        at = match.end()
    return explicit, default or "bad"


def _logical(lines: list[str]) -> tuple[list[tuple[int, str]], bool]:
    """Lines as libpam reads them (pam_line.c): leading blanks skipped, a comment from the first #,
    a backslash at the end continuing the line when the line holds no #. (lines, whether the file
    ends inside a continued line, which libpam cannot read)."""
    found, held, start = [], "", 0
    for number, raw in enumerate(lines, 1):
        if not held:
            start = number
        body = raw.rstrip(" \t\r\n")
        if "#" not in raw and body.endswith("\\"):
            held += body[:-1] + " "
            continue
        held += raw.split("#", 1)[0]
        if held.strip():
            found.append((start, held.strip()))
        held = ""
    return found, bool(held)


def _fails(name: str, number: int, level: int, control: tuple[dict[str, str], str] | None = None) -> Line:
    explicit, default = control or ({}, "bad")
    return Line(name, number, level, explicit, default, "")


@dataclass
class _Reading:
    files: dict[str, list[str]]
    left: int = MAX_STACK
    total: list[int] = field(default_factory=lambda: [MAX_LINES])  # shared by every service of the host
    parsed: dict[str, tuple[list[tuple[int, str]], bool]] = field(default_factory=dict)  # each file read once
    expanded: dict[tuple[str, int, int], tuple[list[Line], int, int]] = field(default_factory=dict)  # see _stack
    chars: list[int] = field(default_factory=lambda: [MAX_CHARS])  # characters tokenized for the host
    kind: str = "auth"  # the type of stack read (posture's fixes read the others too)


def _stack(reading: _Reading, name: str, depth: int, level: int) -> list[Line] | None:
    """The auth lines of one file, includes inlined and substacks nested (pam_handlers.c); None
    when the stack is longer than posture follows. A file expanded in full is kept per (depth,
    level) with what reading it cost (lines, characters): including it again charges exactly that
    and shares its lines. A hit that would overspend a budget reads afresh, so the budgets end
    where a fresh reading leaves them, and a reading a budget cut short is never kept."""
    key = (name, depth, level)
    kept = reading.expanded.get(key)
    if kept is not None and reading.left >= kept[1] and reading.total[0] >= kept[1] and reading.chars[0] >= kept[2]:
        reading.left -= kept[1]
        reading.total[0] -= kept[1]
        reading.chars[0] -= kept[2]
        return kept[0]
    left, chars = reading.left, reading.chars[0]
    found = _expand(reading, name, depth, level)
    if found is not None:
        reading.expanded[key] = (found, left - reading.left, chars - reading.chars[0])
    return found


def _spend(reading: _Reading, text: str) -> bool:
    """One line charged to the service's, the host's and the characters' budgets: False past any."""
    reading.left -= 1
    reading.total[0] -= 1
    reading.chars[0] -= len(text)
    return reading.left >= 0 and reading.total[0] >= 0 and reading.chars[0] >= 0


def _expand(reading: _Reading, name: str, depth: int, level: int) -> list[Line] | None:  # noqa: C901 - pam_handlers.c's parser, case for case
    if name not in reading.parsed:
        reading.parsed[name] = _logical(reading.files[name])
    lines, broken = reading.parsed[name]
    if broken:
        return [_fails(name, len(reading.files[name]), level)]  # a file libpam cannot read lets no one in
    found: list[Line] = []
    for number, text in lines:
        if not _spend(reading, text):
            return None
        tokens = _TOKEN.findall(text) or [""]  # a lone `[`: no type, a line libpam keeps as one that fails
        if tokens[0] == "@include":  # Debian's: the named file's lines, as `include`
            inner = _included(reading, tokens[1:2], name, number, depth, level, substack=False)
            if inner is None:
                return None
            found += inner
            continue
        kind = tokens[0].removeprefix("-").lower()
        if kind in _TYPES and kind != reading.kind:
            continue
        control = _control(tokens[1]) if len(tokens) > 1 else ({}, "bad")
        if kind not in _TYPES or len(tokens) < 2:  # an illegal type is an auth line that fails (the most sensitive)
            if kind in _TYPES or reading.kind == "auth":  # libpam keeps a line of no known type with auth only
                found.append(_fails(name, number, level, control))
            continue
        if control is None:
            inner = _included(reading, tokens[2:3], name, number, depth, level, tokens[1].lower() == "substack")
            if inner is None:
                return None
            found += inner
            continue
        if len(tokens) < 3:  # no module: a line that fails, with its own control
            found.append(_fails(name, number, level, control))
            continue
        explicit, default = control
        args = tuple(tokens[3:])
        found.append(
            Line(name, number, level, explicit, default, tokens[2].rsplit("/", 1)[-1], args, marks=_marks(args))
        )
    return found


def _included(
    reading: _Reading, target: list[str], name: str, number: int, depth: int, level: int, substack: bool
) -> list[Line] | None:
    head = [Line(name, number, level, {}, "ignore", "(substack)", tuple(target), header=True)] if substack else []
    if not target or target[0] not in reading.files or depth + 1 >= MAX_LEVEL:
        return [*head, _fails(name, number, level)]  # it cannot be read: a line that fails
    inner = _stack(reading, target[0], depth + 1, level + (1 if substack else 0))
    return None if inner is None else [*head, *inner]


def services(files: dict[str, list[str]], kind: str = "auth") -> dict[str, list[Line] | None]:
    """Every PAM service's `kind` stack (auth unless said), from the files of /etc/pam.d by name
    (None: too long to follow, or past the lines posture expands for one host). Each file is read
    once."""
    total: list[int] = [MAX_LINES]
    chars: list[int] = [MAX_CHARS]
    parsed: dict[str, tuple[list[tuple[int, str]], bool]] = {}
    expanded: dict[tuple[str, int, int], tuple[list[Line], int, int]] = {}
    return {name: _stack(_Reading(files, MAX_STACK, total, parsed, expanded, chars, kind), name, 0, 0)
            for name in sorted(files)}  # fmt: skip


@dataclass(frozen=True)
class Facts:
    """What the lookup said of the files pam_securetty and pam_nologin read (None: not known)."""

    securetty: bool | None = None  # a securetty file is there
    nologin: bool | None = None  # a nologin file is there


def _failures(line: Line) -> list[str]:
    """Every failure code the line names, and one it does not (which takes its default action)."""
    named = [c for c in line.explicit if c not in ("success", "ignore", "new_authtok_reqd", "incomplete")]
    other = next((c for c in RETURNS if c not in line.explicit and c not in ("success", "ignore", "incomplete")), None)
    return list(dict.fromkeys([*([other] if other else []), *named]))


def _returns(line: Line, root: bool, trusted: bool, facts: Facts) -> tuple[str, ...]:
    """What the module may return to someone with no password (its source); a refusal first."""
    name, marks = line.module, line.marks
    if not name:
        return (MUST_FAIL,)
    if name == "pam_permit.so" or (name == "pam_rhosts.so" and trusted):
        return ("success",)
    if name in ("pam_deny.so", "pam_rhosts.so"):
        return ("auth_err",)
    if name in ("pam_env.so", "pam_faildelay.so"):
        return ("ignore",)
    if name == "pam_nologin.so" and "file=" not in marks and facts.nologin is not None:
        if facts.nologin and not root:
            return ("auth_err",)
        return ("success",) if "successok" in marks else ("ignore",)  # no file, or root (who is let in)
    if name == "pam_securetty.so":  # it refuses only root, and root only when a securetty file is there
        return (
            ("success",)
            if not root or facts.securetty is False
            else ("auth_err", "service_err", "user_unknown", "success")
        )
    if name in SECRETS and not (name == "pam_unix.so" and "nullok" in marks):
        return tuple(_failures(line))
    return tuple(dict.fromkeys([*_failures(line), "ignore", "success", *line.explicit]))


class Spent(Exception):
    """More lines run than posture spends on one host."""


def _end_of_level(lines: list[Line], i: int, level: int) -> int:
    while i + 1 < len(lines) and lines[i + 1].level >= level:
        i += 1
    return i


def _run(lines: list[Line], codes: tuple[str, ...], steps: list[int]) -> tuple[bool, Line | None]:  # noqa: C901, PLR0912 - libpam's dispatch, branch for branch
    """One run of the stack, line i returning codes[i] (pam_dispatch.c _pam_dispatch_aux, as for
    authentication): (whether it lets the caller in, the line that made it so)."""
    impression, status, decider = None, MUST_FAIL, None
    saved: dict[int, tuple[bool | None, str]] = {}
    i, before = 0, 0
    while i < len(lines):
        steps[0] -= 1
        if steps[0] < 0:
            raise Spent
        line, level = lines[i], lines[i].level
        if before < level:
            saved[level] = (impression, status)  # the state a reset in this substack returns to
        before = level
        if line.header:
            i += 1
            continue
        code = codes[i]
        action = line.action(code)
        if action == "reset":
            impression, status = saved.get(level, (None, MUST_FAIL))
        elif action in ("ok", "done"):
            if impression is None or (impression is True and status == "success"):
                impression, status = True, code
                decider = line if code == "success" else decider
            if impression is True and action == "done":
                i = _end_of_level(lines, i, level)
        elif action in ("bad", "die"):
            if impression is not False:
                impression, status = False, (MUST_FAIL if code == "ignore" else code)
            if action == "die":
                i = _end_of_level(lines, i, level)
        elif action != "ignore":
            left = int(action)  # a jump over this many modules of its own level
            while i + 1 < len(lines) and lines[i + 1].level >= level and left > 0:
                i += 1
                while i + 1 < len(lines) and lines[i + 1].level > level:
                    i += 1
                left -= 1
            if left:  # past the end of the stack: libpam's "bad jump"
                impression, status = False, MUST_FAIL
        i += 1
    return impression is True and status == "success", decider


class TooMany(Exception):
    """A stack with more ways to run than posture follows: said, never taken as safe."""


def lets_in(lines: list[Line], root: bool, trusted: bool, facts: Facts, steps: list[int] | None = None) -> Line | None:
    """The line that lets someone with no password in, when the stack does so whatever each module
    may return; None when it does not. Raises TooMany past MAX_RUNS, Spent past the steps."""
    steps = steps if steps is not None else [MAX_STEPS]
    steps[0] -= len(lines)  # working out each line's returns costs a step a line too
    if steps[0] < 0:
        raise Spent
    options = [("-",) if line.header else _returns(line, root, trusted, facts) for line in lines]
    runs = 1
    for choice in options:
        runs *= len(choice)
        if runs > MAX_RUNS:
            raise TooMany
    decider = None
    for codes in itertools.product(*options):
        ok, at = _run(lines, codes, steps)
        if not ok:
            return None
        decider = decider or at
    return decider


@dataclass(frozen=True)
class Trust:
    path: str
    any_host: bool  # a `+` host: anyone, from anywhere (they choose the remote account's name)
    hosts: tuple[str, ...]  # else the hosts (or netgroups) it names


def _trust(path: str, lines: list[str]) -> Trust | None:
    """The entries ruserok honours (rcmd.c __validuser2_sa): it stops at a line that starts with a
    blank; a `-` entry refuses only what it names, which a caller avoids by choosing another remote
    account or host."""
    hosts, any_host = [], False
    for line in lines[:MAX_TRUST_LINES]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0] in " \t":
            break
        words = line.split()
        host, user = words[0].lower(), (words[1] if len(words) > 1 else "")
        if host.startswith("-") or user.startswith("-"):
            continue
        if host == "+":
            any_host = True
        else:
            hosts.append(host.removeprefix("+"))
    if not any_host and not hosts:
        return None
    return Trust(path, any_host, tuple(dict.fromkeys(hosts))[:5])


@dataclass(frozen=True)
class Marks:
    """What the collection says of a trust file: a link or not, its link count, whose home holds it."""

    link: bool
    links: int = 1
    accounts: tuple[tuple[str, str], ...] = ()  # (name, user id); none for /etc's


@dataclass
class Trusts:
    equiv: list[Trust] = field(default_factory=list)  # /etc/hosts.equiv: accounts other than root
    own: dict[str, list[Trust]] = field(default_factory=dict)  # account -> its ~/.rhosts
    root: set[str] = field(default_factory=set)  # the accounts of user id 0 among them
    ssh: list[tuple[str, Trust]] = field(default_factory=list)  # (who, trust) of shosts.equiv and ~/.shosts


def trusts(items: list[tuple[str, str, int, Marks, list[str]]]) -> Trusts:
    """From (path, owner user id, mode, marks, lines): what ruserok (iruserfopen) would honour."""
    found = Trusts()
    for path, owner, mode, marks, lines in items:
        base = path.rsplit("/", 1)[-1]
        trust = _trust(path, lines)  # read once, whatever number of accounts share the home
        if trust is None:
            continue
        for name, uid in marks.accounts or (("", "0"),):
            if marks.link or marks.links != 1 or owner not in ("0", uid) or mode & 0o022:
                continue  # not a regular file, hard-linked, another's, or writable by another
            if base in ("shosts.equiv", ".shosts"):
                found.ssh.append((name or "any account other than root", trust))
            elif not marks.accounts:
                found.equiv.append(trust)
            else:
                found.own.setdefault(name, []).append(trust)
                found.root |= {name} if uid == "0" else set()
    return found


@dataclass(frozen=True)
class Route:
    file: str  # the file of /etc/pam.d whose line lets someone in
    number: int
    who: str
    services: tuple[str, ...]


def _whom(found: Trusts) -> list[tuple[str, bool, tuple[str, ...]]]:
    """Who each stack is run for, and through which trust files: root and another account with
    none, then each trust's account."""
    whom: list[tuple[str, bool, tuple[str, ...]]] = [("root", True, ()), ("an account other than root", False, ())]
    if found.equiv:
        whom.append(("any account other than root", False, tuple(t.path for t in found.equiv)))
    for name, items in found.own.items():
        whom.append((name, name in found.root, tuple(t.path for t in items)))
    return whom


def _readers(found: Trusts, trusted_in: dict[bool, list[str]]) -> dict[str, tuple[str, ...]]:
    """{trust file: the services its accounts' kind gets in by}: each file once, and one sorted tuple
    per kind of account (root, other, both) shared by every file of that kind."""
    kinds: dict[str, set[bool]] = {}
    for _who_name, root, files in _whom(found):
        for path in files:
            kinds.setdefault(path, set()).add(root)
    shared = {frozenset(k): tuple(sorted({s for root in k for s in trusted_in[root]}))
              for k in ({True}, {False}, {True, False})}  # fmt: skip
    return {path: shared[frozenset(k)] for path, k in kinds.items() if shared[frozenset(k)]}


def judge(
    stacks: dict[str, list[Line] | None], found: Trusts, facts: Facts
) -> tuple[list[Route], dict[str, tuple[str, ...]], list[str]]:
    """(each way in that needs no trust file, {trust file: the services that let someone in with it},
    what posture could not tell)."""
    routes: dict[tuple[str, int, str], list[str]] = {}
    any_trust = bool(found.equiv or found.own)  # with none, what a trust file lets in is never asked
    long = sorted(name for name, s in stacks.items() if s is None)
    problems = [
        f"{len(long)} PAM services expand to more lines than posture follows ({', '.join(long[:3])} ...)"
    ] * bool(long)
    steps, too_many = [MAX_STEPS], []
    trusted_in: dict[bool, list[str]] = {True: [], False: []}  # root or not -> services a trust file lets in
    try:
        for service, lines in stacks.items():
            if not lines:
                continue  # a stack posture could not expand: said in `problems`
            rhosts = any_trust and any(line.module == "pam_rhosts.so" for line in lines)
            for root in (True, False):  # lets_in depends only on (root, trusted): each run once
                try:
                    line = lets_in(lines, root, False, facts, steps)
                except TooMany:
                    too_many.append(service)
                    continue
                if line is not None:
                    who = "root" if root else "an account other than root"
                    routes.setdefault((line.file, line.number, who), []).append(service)
                if not any_trust:
                    continue
                try:  # trusted changes only pam_rhosts' return: without one, the same run gives the same answer
                    trusted_line = lets_in(lines, root, True, facts, steps) if rhosts else line
                except TooMany:
                    too_many.append(service)
                    continue
                if trusted_line is not None:
                    trusted_in[root].append(service)
    except Spent:
        problems.append("the PAM stacks take more steps than posture spends on one host")
    readers = _readers(found, trusted_in)
    if too_many := list(dict.fromkeys(too_many)):
        problems.append(f"{len(too_many)} PAM services have more ways to run than posture follows "
                        f"({', '.join(too_many[:3])} ...)")  # fmt: skip
    return (
        [Route(f, n, who, tuple(sorted(s))) for (f, n, who), s in routes.items()],
        readers,
        list(dict.fromkeys(problems)),
    )


def findings(
    entries: list[tuple[str, str, str]],
    marks: dict[str, Marks],
    answer: Callable[[str], Any],
    exists: Callable[[str], bool | None],
    why: Callable[[Any], str | None],
) -> tuple[list[tuple[str, str, str, str]], list[str]]:
    """(rule, path, title, severity) for each way in with no password, and what posture could not
    tell. `entries`: the autostart collection's (mechanism, path, text); `answer(path)`: the
    lookup's answer (owner, mode); `exists(path)`: there, not there, or not known; `why(answer)`:
    why a file is not its package's, or None."""
    pam = {path.rsplit("/", 1)[-1]: text.split("\n") for m, path, text in entries
           if m == "pam" and path.startswith("/etc/pam.d/")}  # fmt: skip
    facts = Facts(_any(map(exists, SECURETTY)), _any(map(exists, NOLOGIN)))
    items = [(path, info.uid, info.mode, marks[path], text.split("\n")) for m, path, text in entries
             if m == "trust" and path in marks and (info := answer(path)) is not None]  # fmt: skip
    found_trust = trusts(items)
    routes, readers, problems = judge(services(pam), found_trust, facts)
    found = []
    by_file: dict[str, list[Route]] = {}
    for route in routes:  # one pass
        by_file.setdefault(route.file, []).append(route)
    for file, ways in by_file.items():
        path = f"/etc/pam.d/{file}"
        info = answer(path)
        if info is None:  # not looked up (the lookup step's gap says why): neither claimed nor cleared
            problems.append(f"{path} lets someone in with no password, and was not looked up")
            continue
        not_its = why(info)
        how = not_its or "as its package ships it (the programs that use these services choose who logs in)"
        names = sorted({s for way in ways for s in way.services})
        who = " and ".join(f"{way.who} (line {way.number})" for way in ways)
        found.append(("access.passwordless_login", path, f"{', '.join(names[:8])}: {who} may log in with no "
                      f"password: {path} decides, {how}", "high" if not_its else "info"))  # fmt: skip
    rhosts = [("any account other than root", t) for t in found_trust.equiv]
    rhosts += [(name, t) for name, items in found_trust.own.items() for t in items]
    for who, trust in rhosts:
        where = "any host" if trust.any_host else ", ".join(trust.hosts)
        through = readers.get(trust.path, ())  # sorted, shared
        read = f"through {', '.join(through[:6])}" if through else "no service lets anyone in through it now"
        severity = ("high" if trust.any_host else "medium") if through else "low"
        found.append(("access.host_trust", trust.path, f"{trust.path} lets {who} log in from {where} with no "
                      f"password ({read})", severity))  # fmt: skip
    for who, trust in found_trust.ssh:
        where = "any host" if trust.any_host else ", ".join(trust.hosts)
        found.append(("access.host_trust", trust.path, f"{trust.path} lets {who} log in from {where} with no "
                      "password where sshd's HostbasedAuthentication is on", "medium" if trust.any_host else "low"))  # fmt: skip
    return found, problems


def _any(seen: Any) -> bool | None:
    """There (any of them), not there (none of them), or not known."""
    seen = list(seen)
    return True if True in seen else (False if seen and all(s is False for s in seen) else None)

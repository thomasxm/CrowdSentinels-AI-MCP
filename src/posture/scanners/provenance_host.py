"""What the host says in the two steps of the autostart check (src/posture/scanners/provenance.py):
the collection's lines (collect_integrity.yml: autostart files, links to nothing, listening
processes) and the lookup's answers (collect_provenance.yml), read into plain data. Host data
only: every field is bounded and checked here, and nothing is judged.
"""

from __future__ import annotations

import base64
import binascii
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from src.posture.scanners import logins
from src.posture.scanners.integrity import MAX_PATH

MAX_ENTRY_BYTES = 1 << 20  # what the host sends of each file
MAX_CMDLINE = 4096  # bytes of a process's command line the host sends (it reads one more, to say a cut)
MAX_TEXT_BYTES = 16384  # what the lookup sends of a file root's shell reads in (R)
_SNAP_MOUNT = re.compile(r"/snap/[a-z0-9][a-z0-9-]{0,39}(?:_[a-z0-9]{1,40})?/[A-Za-z0-9.]{1,20}")
_INODE = re.compile(r"[0-9]{1,20}:[0-9]{1,20}")
_MODE = re.compile(r"[0-7]{1,5}")


def lines(output: dict[str, Any] | None) -> list[str]:
    """The host's lines, split at line feeds only: any other control character stays in its line."""
    return str((output or {}).get("stdout") or "").split("\n")


def b64(text: str, limit: int) -> str | None:
    try:
        return base64.b64decode(text, validate=True)[:limit].decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return None


@dataclass(frozen=True)
class Answer:
    owner: str  # O a package's, U no package's, L put in a package's place by a local diversion
    mode: int
    uid: str
    gid: str
    kind: str  # x executable, s script, e ELF, d folder, c device, - other
    real: str
    inode: str = "-"  # device:inode


@dataclass(frozen=True)
class Listener:
    pid: str
    port: str
    unit: str
    argv: tuple[str, ...]  # its command line, word by word (as the process keeps it)
    inode: str  # device:inode of the program the process runs
    cwd: str
    namespace: str  # same: the host's own mount namespace; other: a container's or a private one
    exe: str
    cut: bool = False  # its command line is longer than the host sends


def _argv(text: str) -> tuple[tuple[str, ...], bool]:
    """A command line sent as base64 of its bytes (words end at NUL): (its words, whether it was cut)."""
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return (), False
    words = raw[:MAX_CMDLINE].split(b"\0")
    if words and words[-1] == b"":
        words = words[:-1]
    return tuple(w.decode("utf-8", "replace") for w in words), len(raw) > MAX_CMDLINE


@dataclass
class Collected:
    entries: list[tuple[str, str, str]] = field(default_factory=list)  # (mechanism, path, text)
    sizes: dict[str, int] = field(default_factory=dict)
    listeners: list[Listener] = field(default_factory=list)
    identity: str | None = None
    expected: int | None = None
    broken: int = 0
    unreadable: list[str] = field(default_factory=list)
    odd_names: list[str] = field(default_factory=list)  # folders holding a name with a line break or a tab
    dangling: dict[str, str] = field(default_factory=dict)  # link -> its target, which does not exist
    repeated: int = 0  # lines a whole reading has once (I, N, P) seen again: the output was tampered with
    cut_listeners: bool = False
    socket_lines: bool = False  # the socket list holds a line posture cannot read
    sockets: str | None = None  # ok, or why there is no socket list
    snaps: list[str] = field(default_factory=list)  # mount points of the snap images snapd mounted
    trust: dict[str, logins.Marks] = field(default_factory=dict)  # trust file -> a link or not, whose home holds it
    cut_trust: bool = False
    trust_lines: int = 0
    homes: dict[str, list[tuple[str, str]]] = field(default_factory=dict)  # trust file -> the accounts, while read


MAX_TRUST_LINES = 10000  # trust lines the collector sends at most (more: said, `cut_trust`)


def number(text: str) -> int | None:
    """A count or a request number the host sent: ASCII digits only, at most 18 of them."""
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 18 else None


def _identity(found: Collected, rest: str) -> None:
    found.repeated += found.identity is not None
    found.identity = rest.strip()[:12]


def _expected(found: Collected, rest: str) -> None:
    if (count := number(rest)) is not None:
        found.repeated += found.expected is not None
        found.expected = count


def _size(found: Collected, rest: str) -> None:
    size, _, path = rest.partition("\t")
    found.sizes[path[:MAX_PATH]] = value if (value := number(size)) is not None else -1


def _entry(found: Collected, rest: str) -> None:
    parts = rest.split("\t", 2)
    text = b64(parts[1], MAX_ENTRY_BYTES) if len(parts) == 3 and parts[2].startswith("/") else None
    if text is None:
        found.broken += 1
    else:
        found.entries.append((parts[0][:16], parts[2][:MAX_PATH], text))


def _dangling(found: Collected, rest: str) -> None:
    target, _, link = rest.partition("\t")
    if link.startswith("/") and (text := b64(target, MAX_PATH)) is not None:
        found.dangling[link[:MAX_PATH]] = posixpath.join(posixpath.dirname(link), text)
    else:
        found.broken += 1


def _sockets(found: Collected, rest: str) -> None:
    found.repeated += found.sockets is not None
    found.sockets = rest.strip()[:16]


def _listener(found: Collected, rest: str) -> None:
    parts = rest.split("\t")
    exe = b64(parts[7], MAX_PATH) if len(parts) == 8 and parts[0].isdigit() else None
    if exe is None:
        found.broken += 1
        return
    argv, cut = _argv(parts[3])
    found.listeners.append(Listener(parts[0], parts[1][:8], (b64(parts[2], 256) or "").strip(), argv,
                                    parts[4] if _INODE.fullmatch(parts[4]) else "-",
                                    b64(parts[5], MAX_PATH) or "", parts[6][:8], exe, cut))  # fmt: skip


def _cut(found: Collected, rest: str) -> None:
    found.cut_listeners = found.cut_listeners or rest == "listeners"
    found.socket_lines = found.socket_lines or rest == "socketlines"
    found.cut_trust = found.cut_trust or rest == "trust"


def _trust(found: Collected, rest: str) -> None:
    """A trust file: user id (- for /etc's), account (base64), l (a link) or f, link count, path."""
    found.trust_lines += 1
    if found.trust_lines > MAX_TRUST_LINES:  # the collector's own bound, held here too
        found.cut_trust = True
        return
    parts = rest.split("\t", 4)
    links = number(parts[3]) if len(parts) == 5 else None
    if len(parts) != 5 or not parts[4].startswith("/") or parts[2] not in ("l", "f") or links is None:
        found.broken += 1
        return
    path, name = parts[4][:MAX_PATH], (b64(parts[1], 256) if parts[1] else "") or ""
    found.trust.setdefault(path, logins.Marks(parts[2] == "l", links))
    accounts = found.homes.setdefault(path, [])
    if number(parts[0]) is not None and name:
        accounts.append((name, parts[0]))


_COLLECTED: dict[str, Callable[[Collected, str], None]] = {
    "I": _identity,
    "N": _expected,
    "Z": _size,
    "E": _entry,
    "R": lambda found, rest: found.unreadable.append(rest[:MAX_PATH]),
    "W": lambda found, rest: found.odd_names.append(rest[:MAX_PATH]),
    "G": _dangling,
    "P": _sockets,
    "L": _listener,
    "T": _cut,
    "U": _trust,
    "S": lambda found, rest: found.snaps.append(rest) if _SNAP_MOUNT.fullmatch(rest) else None,
}


def parse(output: dict[str, Any] | None) -> Collected:
    """The collection's lines (collect_integrity.yml, `collect: autorun`), each kind by its reader."""
    found = Collected()
    for line in lines(output):
        kind, _, rest = line.partition("\t")
        if (reader := _COLLECTED.get(kind)) is not None:
            reader(found, rest)
    for path, accounts in found.homes.items():  # each trust file's accounts, gathered once (linear in lines)
        mark = found.trust[path]
        found.trust[path] = logins.Marks(mark.link, mark.links, tuple(dict.fromkeys(accounts)))
    found.homes = {}
    return found


@dataclass
class Answers:
    files: dict[int, Answer] = field(default_factory=dict)
    missing: set[int] = field(default_factory=set)
    unreadable: set[int] = field(default_factory=set)
    listed: set[int] = field(default_factory=set)
    libraries: dict[int, list[tuple[str, bool, Answer]]] = field(default_factory=dict)
    cut: set[int] = field(default_factory=set)
    count: int | None = None
    conflicts: set[int] = field(default_factory=set)  # numbers answered twice (0: the count itself)
    linefeed: set[int] = field(default_factory=set)  # paths that are really a file whose name holds a line feed
    nearest: dict[int, Answer] = field(default_factory=dict)  # a path not there: the nearest folder of it that is
    leads_nowhere: dict[int, list[tuple[str, Answer]]] = field(default_factory=dict)  # library links to nothing
    texts: dict[int, tuple[str, bool]] = field(default_factory=dict)  # a file's text (R), and whether it is cut


def _folder(fields: list[str]) -> Answer | None:
    """`mode uid gid` and a base64 folder (the lookup's M and H lines) as the folder's answer."""
    stat = fields[0].split(" ") if fields else []
    folder = b64(fields[1], MAX_PATH) if len(fields) > 1 else None
    if len(stat) != 3 or not _MODE.fullmatch(stat[0]) or not folder or not folder.startswith("/"):
        return None
    return Answer("-", int(stat[0], 8), stat[1][:12], stat[2][:12], "d", folder)


def _file(found: Answers, n: int, parts: list[str]) -> None:
    if len(parts) >= 9 and _MODE.fullmatch(parts[3]):
        found.files[n] = Answer(parts[2][:1], int(parts[3], 8), parts[4][:12], parts[5][:12], parts[6][:1],
                                "\t".join(parts[8:])[:MAX_PATH], parts[7] if _INODE.fullmatch(parts[7]) else "-")  # fmt: skip


def _library(found: Answers, n: int, parts: list[str]) -> None:
    if len(parts) >= 8 and _MODE.fullmatch(parts[4]):
        library = Answer(
            parts[2][:1], int(parts[4], 8), parts[5][:12], parts[6][:12], "e", "\t".join(parts[7:])[:MAX_PATH]
        )
        found.libraries.setdefault(n, []).append((library.real, parts[3] == "1", library))


def _missing(found: Answers, n: int, parts: list[str]) -> None:
    found.missing.add(n)
    if (near := _folder(parts[2:4])) is not None:
        found.nearest[n] = near


def _leads_nowhere(found: Answers, n: int, parts: list[str]) -> None:
    if len(parts) == 5 and (near := _folder(parts[2:4])) and (link := b64(parts[4], MAX_PATH)):
        found.leads_nowhere.setdefault(n, []).append((link, near))


def _text(found: Answers, n: int, parts: list[str]) -> None:
    if len(parts) == 4 and parts[2] in ("0", "1") and (text := b64(parts[3], MAX_TEXT_BYTES)) is not None:
        found.texts[n] = (text, parts[2] == "1")


def _count(found: Answers, n: int, _parts: list[str]) -> None:
    found.conflicts |= {0} if found.count is not None else set()
    found.count = n


_ANSWERS: dict[str, Callable[[Answers, int, list[str]], None]] = {
    "C": _file,
    "D": _library,
    "M": _missing,
    "H": _leads_nowhere,
    "X": lambda found, n, _parts: found.unreadable.add(n),
    "N": lambda found, n, _parts: found.linefeed.add(n),
    "K": lambda found, n, _parts: found.listed.add(n),
    "T": lambda found, n, _parts: found.cut.add(n),
    "R": _text,
    "Q": _count,
}
_ONCE = ("C", "M", "X", "K", "N", "R")  # what answers a request whole: a second one is a conflict


def answers(output: dict[str, Any] | None) -> Answers:
    """The lookup's answers by request number. A number answered twice (C, M, X, K, N or R) means
    the output was tampered with: `conflicts` (a gap), and neither answer is used."""
    found = Answers()
    once: dict[int, int] = {}
    for line in lines(output):
        parts = line.split("\t")
        reader = _ANSWERS.get(parts[0])
        n = number(parts[1]) if len(parts) >= 2 else None
        if reader is None or n is None:
            continue
        if parts[0] in _ONCE:
            once[n] = once.get(n, 0) + 1
        reader(found, n, parts)
    found.conflicts |= {n for n, seen in once.items() if seen > 1}
    for n in found.conflicts:
        found.files.pop(n, None)
        found.missing.discard(n)
        found.linefeed.discard(n)
        found.nearest.pop(n, None)
        found.texts.pop(n, None)
    return found

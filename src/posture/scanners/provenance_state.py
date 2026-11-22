"""What a shell script has set so far, as posture reads it (scanners/provenance_shell.py): its
variables and which of them posture cannot be sure of, its PATH, the folders it may be in, the
descriptors it opened, and the one budget every reading of an entry shares.

Order of reading is no order of running (a substitution is read after its line, a branch may not
run), so what a script sets only adds: a variable keeps every value it was given, the script may
be in every folder it changed to, and its PATH holds every folder any of its PATHs named.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

from src.posture.scanners import shell_read
from src.posture.scanners.provenance_paths import MAX_DIRS

PARAMETER = re.compile(
    r"\$(?:(?P<name>[A-Za-z_]\w{0,63})|\{(?P<braced>[A-Za-z_]\w{0,63})(?::?[-=](?P<default>[^}$`]{0,256}))?\})"
)
_ASSIGNED_DEFAULT = re.compile(r"\$\{([A-Za-z_]\w{0,63}):?=([^}$`]{0,256})\}")  # ${x:=value} sets x
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_DECLARE = frozenset({"export", "readonly", "declare", "typeset", "local"})
_UNKNOWABLE = re.compile(r"[$`]|[<>]\(")  # what is left of a word after its variables: no value posture knows
MAX_VALUES = 8  # values of one variable posture keeps: past it, it is not sure of the variable
MAX_NAMES = 256  # variables of one script posture keeps the values of (past it, it is sure of none)
MAX_FDS = 64  # descriptors a script opens that posture keeps (past it, what it reads on another is said)
MAX_VALUE = 4096  # characters of one value posture keeps
MAX_HOPS = 8  # descriptors one duplicate may lead through (`0<&3 3<&4 ...`)
MAX_FOLDERS = 8  # folders one script may be in that posture keeps
WORK_PER_CHARACTER = 3  # an entry's reading may parse, read again and expand this many times its length
WORK_BASE = 256 << 10  # and this many characters more (a short entry may read its text again a few times)


class Spent(Exception):
    """An entry's reading spent its budget."""


_WORK: ContextVar[list[int] | None] = ContextVar("provenance_shell_work", default=None)


@contextmanager
def entry_budget(size: int) -> Iterator[None]:
    """One budget for every reading of one entry of `size` characters (all its lines, every
    command string, here-document and file read again in it)."""
    token = _WORK.set([WORK_PER_CHARACTER * size + WORK_BASE])
    try:
        yield
    finally:
        _WORK.reset(token)


@contextmanager
def fallback_budget(size: int) -> Iterator[None]:
    """A budget for a reading no entry's budget covers (a caller reading one text on its own)."""
    token = _WORK.set([WORK_PER_CHARACTER * size + WORK_BASE]) if _WORK.get() is None else None
    try:
        yield
    finally:
        if token is not None:
            _WORK.reset(token)


def charge(cost: int) -> None:
    left = _WORK.get()
    if left is not None:
        left[0] -= cost
        if left[0] < 0:
            raise Spent


def _dirs(value: str, cwds: list[str]) -> tuple[list[str], bool]:
    """A PATH value's folders, and whether all are known: an empty or relative entry is the
    script's folder (or under it), which posture knows only when it knows where the script is."""
    found, known = [], True
    for written in value.split(":"):
        entry = written or "."
        if entry.startswith("/"):
            found.append(posixpath.normpath(entry))
        elif cwds:
            found += [posixpath.normpath(f"{cwd}/{entry}") for cwd in cwds]
        else:
            known = False
    return found, known


@dataclass
class Shell:
    """What a script has set so far (each reading has its own: `copy` before handing it on)."""

    base: tuple[str, ...]  # the folders bare names are found in until the script sets PATH
    values: dict[str, tuple[str, ...]] = field(default_factory=lambda: {"HOME": ("/root",)})  # root's own
    unsure: set[str] = field(default_factory=set)  # variables posture cannot be sure of
    blind: bool = False  # something set variables posture does not follow (eval, a sourced file)
    looped: set[str] = field(default_factory=set)  # `for` variables: inside the loop they are its values
    cwds: list[str] = field(default_factory=list)  # the folders it may be in (cd)
    lost: bool = False  # it may be in a folder posture does not know
    paths: list[str] = field(default_factory=list)  # every folder its PATHs named
    path_unsure: bool = False  # a PATH it set holds what posture does not know (a relative entry too)
    fds: dict[str, tuple[str, ...] | None] = field(default_factory=dict)  # descriptors it opened: their texts
    fd_files: dict[str, str] = field(default_factory=dict)  # descriptors it opened on a file (`exec 3<f`)
    shadowed: bool = False  # it defines cat or tee itself (a function, an alias): what they write is its own

    def copy(self) -> Shell:
        return Shell(self.base, dict(self.values), set(self.unsure), self.blind, set(self.looped), list(self.cwds),
                     self.lost, list(self.paths), self.path_unsure, dict(self.fds), dict(self.fd_files),
                     self.shadowed)  # fmt: skip

    @property
    def dirs(self) -> tuple[str, ...]:
        """Where bare names are found: every folder its PATHs named, then the caller's (uncut: the
        one place a reference is made counts what it leaves out)."""
        return tuple(dict.fromkeys((*self.paths, *self.base)))

    def where(self) -> tuple[list[str], bool]:
        """The folders the script may be in, and whether posture knows every one."""
        return list(self.cwds), bool(self.cwds) and not self.lost

    def chdir(self, values: list[str], sure: bool) -> None:
        """`cd`: the script may now be in each folder named (relative to each it may be in)."""
        for value in values:
            if value.startswith("/"):
                folders = [posixpath.normpath(value)]
            else:
                folders = [posixpath.normpath(f"{cwd}/{value}") for cwd in self.cwds]
                self.lost = self.lost or not self.cwds
            self.cwds = list(dict.fromkeys((*self.cwds, *folders)))[:MAX_FOLDERS]
        self.lost = self.lost or not sure or not values or len(self.cwds) >= MAX_FOLDERS

    def loop(self, name: str) -> None:
        """A `for` variable: inside its loop it holds the loop's values (past MAX_NAMES, it is not kept
        and so counts as unsure once something posture does not follow sets variables)."""
        if len(self.looped) < MAX_NAMES:
            self.looped.add(name)

    def doubt(self, name: str) -> None:
        if len(self.unsure) < MAX_NAMES:
            self.unsure.add(name)
        else:
            self.blind = True

    def set(self, name: str, values: list[str], sure: bool) -> None:
        """NAME may hold these values (posture keeps every value it was given)."""
        kept = [v for v in values if len(v) <= MAX_VALUE]
        known = self.values.get(name, ())
        merged = tuple(dict.fromkeys((*known, *kept)))
        room = bool(known) or len(self.values) < MAX_NAMES
        if not sure or len(kept) < len(values) or len(merged) > MAX_VALUES or not room:
            self.doubt(name)
        if room:
            self.values[name] = merged[:MAX_VALUES]
        if name == "PATH":
            for value in kept:
                folders, known_all = _dirs(value, self.cwds)
                every = list(dict.fromkeys((*self.paths, *folders)))
                self.paths = every[:MAX_DIRS]
                self.path_unsure = self.path_unsure or not known_all or len(every) > MAX_DIRS
            self.path_unsure = self.path_unsure or not sure or len(kept) < len(values)

    def assign(self, words: tuple[shell_read.Word, ...]) -> None:
        """A command that only sets variables (`NAME=value`, `export NAME=value`); `NAME+=` posture
        is not sure of. Assignments before a program are its own environment, not the script's."""
        rest = list(words)
        if rest and rest[0].plain and rest[0].text in _DECLARE:
            self.blind = self.blind or any(w.text.startswith("-") and "n" in w.text for w in rest[1:])  # a nameref
            rest = [w for w in rest[1:] if ASSIGNMENT.match(w.text)]
        elif not all(ASSIGNMENT.match(w.text) for w in rest):
            return
        for word in rest:
            name, _, value = word.text.partition("=")
            if name.endswith("+"):  # NAME+=value appends: what NAME then holds posture does not follow
                self.doubt(name[:-1])
                continue
            self.set(name, *self.expand(shell_read.Word(value, word.literal, False)))

    def follow(self, texts: list[str]) -> None:
        """What a command sets that posture does not follow: those variables may hold anything."""
        name = texts[0] if texts else ""
        if name in ("eval", ".", "source"):
            self.blind = True
            # what eval runs posture reads apart (its assignments stay there): PATH may be anything after it.
            # A file `.` reads in is judged itself (an entry, its text, who installed it)
            self.path_unsure = self.path_unsure or name == "eval"
        elif name in ("read", "getopts", "mapfile", "readarray"):
            for each in [*(w for w in texts[1:] if NAME.fullmatch(w)), "REPLY", "MAPFILE", "OPTARG"]:
                self.doubt(each)
        elif name == "printf" and "-v" in texts[1:-1]:
            self.doubt(texts[texts.index("-v") + 1])
        for match in (m for text in texts for m in _ASSIGNED_DEFAULT.finditer(text)):
            self.set(match[1], [match[2]], True)

    def _of(self, name: str) -> list[str]:
        return [":".join(self.dirs)] if name == "PATH" else list(self.values.get(name, ()))

    def expand(self, word: shell_read.Word) -> tuple[list[str], bool]:
        """The values a word may have, and whether posture is sure of them: itself when nothing in
        it expands; with `$NAME`, `${NAME}` and `${NAME:-default}` replaced by each value the
        script gives NAME (and the default). None when anything else expands in it (a
        substitution, a positional parameter, a NAME never set, a value too long); not sure when a
        variable may hold what posture does not know, or a value would be split into words."""
        if word.literal:
            return [word.text], True
        text = "${HOME}" + word.text[1:] if word.text == "~" or word.text.startswith("~/") else word.text
        found, at, sure = [""], 0, True
        for match in PARAMETER.finditer(text):
            name = match["name"] or match["braced"]
            values = self._of(name)
            if (default := match["default"]) is not None:
                values.append(default)
            literal = text[at : match.start()]
            if not values or _UNKNOWABLE.search(literal):
                return [], False
            charge(len(found) * len(values) + sum(map(len, found)) * len(values) + sum(map(len, values)) * len(found))
            product = [p for f in found for v in values if len(p := f"{f}{literal}{v}") <= MAX_VALUE]
            if not product:
                return [], False
            blinded = self.blind and name not in self.looped
            sure = sure and not blinded and name not in self.unsure and len(product) <= MAX_VALUES
            found, at = product[:MAX_VALUES], match.end()
        tail = text[at:]
        if _UNKNOWABLE.search(tail):
            return [], False
        values = list(dict.fromkeys(f + tail for f in found))
        split = "IFS" in self.values or "IFS" in self.unsure or any(re.search(r"\s", v) for v in values)
        return values, sure and not split

    def open_fds(self, command: shell_read.Command) -> None:
        """`exec` with only redirections opens them for the rest of the script."""
        if [w.text for w in command.words] != ["exec"]:
            return
        last = last_redirects(command)
        for fd in last:
            if fd not in self.fds and len(self.fds) >= MAX_FDS:
                continue  # not kept: what the script reads on it is said, never guessed (copies stay bounded)
            self.fds[fd] = redirected(command, fd, self, last)[1]
            if (file := opened_file(command, fd, last)) is not None:
                self.fd_files[fd] = file
            else:
                self.fd_files.pop(fd, None)  # reopened on a text: no longer that file


def last_redirects(command: shell_read.Command) -> dict[str, shell_read.Redirect]:
    """Each input descriptor a command redirects, and the last redirection of it (the one that counts)."""
    return {r.fd or "0": r for r in command.redirects if r.op in ("<<", "<<-", "<<<", "<&", "<", "<>")}


def opened_file(command: shell_read.Command, fd: str, last: dict[str, shell_read.Redirect] | None = None) -> str | None:
    """The file a command opens on descriptor `fd` (`3<file`), when it names one as written."""
    r = (last if last is not None else last_redirects(command)).get(fd)
    return (
        r.target.text if r is not None and r.op in ("<", "<>") and r.target is not None and r.target.literal else None
    )


def redirected(
    command: shell_read.Command, fd: str, state: Shell, last: dict[str, shell_read.Redirect] | None = None
) -> tuple[bool, tuple[str, ...] | None]:
    """Whether a command's own redirections set descriptor `fd`, and the texts it then reads (None:
    what posture cannot read: a file, an unknown descriptor). A duplicate (`<&3`) is followed
    through at most MAX_HOPS descriptors."""
    last = last if last is not None else last_redirects(command)
    wanted = fd
    for _ in range(MAX_HOPS):
        r = last.get(fd)
        if r is None:
            return (False, None) if fd == wanted else (True, state.fds.get(fd))
        if r.op in ("<<", "<<-"):
            return True, (r.body,) if r.body is not None else None
        if r.op == "<<<":
            return True, (r.target.text,) if r.target is not None else None
        if r.op != "<&" or r.target is None or not r.target.text.isdigit():
            return True, None  # a file (read as code elsewhere), a closed or unknown descriptor
        fd = r.target.text
    return True, None

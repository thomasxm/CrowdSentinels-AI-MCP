"""What a shell command line, or a whole script, makes root run (scanners/provenance_refs.py),
from the shell's own reading of it (scanners/shell_read.py).

The rule: what posture can name it names (a reference the host looks up); whatever it cannot be
sure of is said (an UNTRACED note), never guessed. Said, for example: a program, file or text an
expansion holds that something posture does not follow may have set (`read`, `eval`, a sourced
file, a substitution), a value with blanks in it (split into words), a pipe through a command
that changes what passes, a descriptor posture cannot follow. Every reading of one entry shares
one budget (`entry_budget`: WORK_PER_CHARACTER times the entry's length, and WORK_BASE more, in
characters parsed, read again and expanded): past it the reading stops, says so, and keeps what
it found.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace

from src.posture.scanners import interpreted, shell_read
from src.posture.scanners.provenance_paths import (
    MAX_DIRS,
    PATH_DIRS,
    RUN,
    SOURCED,
    UNTRACED,
    Ref,
    _abs,
    _bare,
    _found,
    _ref,
)
from src.posture.scanners.triage import _inner, _program

_PARAMETER = re.compile(
    r"\$(?:(?P<name>[A-Za-z_]\w{0,63})|\{(?P<braced>[A-Za-z_]\w{0,63})(?::?[-=](?P<default>[^}$`]{0,256}))?\})"
)
_ASSIGNED_DEFAULT = re.compile(r"\$\{([A-Za-z_]\w{0,63}):?=([^}$`]{0,256})\}")  # ${x:=value} sets x
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_DECLARE = frozenset({"export", "readonly", "declare", "typeset", "local"})
_FD_PATH = re.compile(r"/dev/stdin|/dev/fd/(\d{1,4})|/proc/(?:self|thread-self)/fd/(\d{1,4})")
_UNKNOWABLE = re.compile(r"[$`]|[<>]\(")  # what is left of a word after its variables: no value posture knows
_PROMPTS = ("PROMPT_COMMAND", "PS0", "PS1", "PS2", "PS4")  # bash runs or expands them (interactive, or set -x)
_STARTUP = ("BASH_ENV", "ENV")  # files a shell this one starts reads in
MAX_DEPTH = 4  # command strings inside command strings (`sh -c "sh -c ..."`) posture follows
MAX_VALUES = 8  # values of one variable posture keeps: past it, it is not sure of the variable
MAX_NAMES = 256  # variables of one script posture keeps the values of
MAX_VALUE = 4096  # characters of one value posture keeps
MAX_HOPS = 8  # descriptors one duplicate may lead through (`0<&3 3<&4 ...`)
WORK_PER_CHARACTER = 3  # an entry's reading may parse, read again and expand this many times its length
WORK_BASE = 256 << 10  # and this many characters more (a short entry may read its text again a few times)


def note(text: str) -> Ref:
    """Code root runs that posture cannot name: said (scanners/provenance.py), never looked up."""
    return Ref((), UNTRACED, text[:300])


class _Spent(Exception):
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


def _charge(cost: int) -> None:
    left = _WORK.get()
    if left is not None:
        left[0] -= cost
        if left[0] < 0:
            raise _Spent


@dataclass
class _Shell:
    """What a script has set so far, as it is read: its folder (`cd`), its variables' values and
    which of them posture cannot be sure of, its own PATH, and the descriptors it opened for the
    rest of it (`exec 3<<EOF`: their texts, None for one posture cannot read)."""

    base: tuple[str, ...]  # the folders bare names are found in until the script sets PATH
    cwd: str | None = None
    values: dict[str, tuple[str, ...]] = field(default_factory=lambda: {"HOME": ("/root",)})  # root's own
    unsure: frozenset[str] = frozenset()
    blind: bool = False  # something set variables posture does not follow (eval, a sourced file)
    looped: frozenset[str] = frozenset()  # `for` variables: set after anything blinded, by the loop itself
    path: tuple[str, ...] | None = None
    fds: dict[str, tuple[str, ...] | None] = field(default_factory=dict)

    @property
    def dirs(self) -> tuple[str, ...]:
        return self.path if self.path is not None else self.base

    def set(self, name: str, values: list[str], sure: bool) -> None:
        """NAME may hold these values (posture keeps every value it was given)."""
        kept = [v for v in values if len(v) <= MAX_VALUE]
        known = self.values.get(name, ())
        merged = tuple(dict.fromkeys((*known, *kept)))
        if (
            not sure
            or len(kept) < len(values)
            or len(merged) > MAX_VALUES
            or not (known or len(self.values) < MAX_NAMES)
        ):
            self.unsure = self.unsure | {name}
        if known or len(self.values) < MAX_NAMES:
            self.values = {**self.values, name: merged[:MAX_VALUES]}
        if name == "PATH" and kept:
            self.path = tuple(d for d in map(_abs, kept[-1].split(":")) if d)[:MAX_DIRS]

    def loop(self, command: shell_read.Command) -> None:
        """A `for` loop's own assignment: inside the loop its variable is one of the listed values,
        whatever a sourced file set before."""
        name = command.words[0].text.partition("=")[0]
        self.looped = self.looped | {name}

    def assign(self, words: tuple[shell_read.Word, ...]) -> None:
        """A command that only sets variables (`NAME=value`, `export NAME=value`); `NAME+=` posture
        is not sure of. Assignments before a program are its own environment, not the script's."""
        rest = list(words)
        if rest and rest[0].plain and rest[0].text in _DECLARE:
            self.blind = self.blind or any(w.text.startswith("-") and "n" in w.text for w in rest[1:])  # a nameref
            rest = [w for w in rest[1:] if _ASSIGNMENT.match(w.text)]
        elif not all(_ASSIGNMENT.match(w.text) for w in rest):
            return
        for word in rest:
            name, _, value = word.text.partition("=")
            if name.endswith("+"):  # NAME+=value appends: what NAME then holds posture does not follow
                self.unsure = self.unsure | {name[:-1]}
                continue
            self.set(name, *self.expand(shell_read.Word(value, word.literal, False)))

    def follow(self, texts: list[str]) -> None:
        """What a command sets that posture does not follow: those variables may hold anything."""
        name = texts[0] if texts else ""
        if name in ("eval", ".", "source"):
            self.blind = True
        elif name in ("read", "getopts", "mapfile", "readarray"):
            self.unsure = self.unsure | {w for w in texts[1:] if _NAME.fullmatch(w)} | {"REPLY", "MAPFILE", "OPTARG"}
        elif name == "printf" and "-v" in texts[1:-1]:
            self.unsure = self.unsure | {texts[texts.index("-v") + 1]}
        for match in (m for text in texts for m in _ASSIGNED_DEFAULT.finditer(text)):
            self.set(match[1], [match[2]], True)

    def _of(self, name: str) -> list[str]:
        return [":".join(self.dirs)] if name == "PATH" else list(self.values.get(name, ()))

    def expand(self, word: shell_read.Word) -> tuple[list[str], bool]:
        """The values a word may have, and whether posture is sure of them: itself when nothing in
        it expands; with `$NAME`, `${NAME}` and `${NAME:-default}` replaced by each value the
        script gives NAME (and the default). None when anything else expands in it (a
        substitution, a positional parameter, a NAME never set); not sure when a variable may hold
        what posture does not know, or a value would be split into words."""
        if word.literal:
            return [word.text], True
        text = "${HOME}" + word.text[1:] if word.text == "~" or word.text.startswith("~/") else word.text
        found, at, sure = [""], 0, True
        for match in _PARAMETER.finditer(text):
            name = match["name"] or match["braced"]
            values = self._of(name)
            if (default := match["default"]) is not None:
                values.append(default)
            literal = text[at : match.start()]
            if not values or _UNKNOWABLE.search(literal):
                return [], False
            product = [f"{f}{literal}{v}" for f in found for v in values]
            blinded = self.blind and name not in self.looped
            sure = sure and not blinded and name not in self.unsure and len(product) <= MAX_VALUES
            found, at = product[:MAX_VALUES], match.end()
        tail = text[at:]
        if _UNKNOWABLE.search(tail):
            return [], False
        values = list(dict.fromkeys(f + tail for f in found))
        _charge(sum(map(len, values)))
        split = "IFS" in self.values or "IFS" in self.unsure or any(re.search(r"\s", v) for v in values)
        return values, sure and not split

    def open_fds(self, command: shell_read.Command) -> None:
        """`exec` with only redirections opens them for the rest of the script."""
        if [w.text for w in command.words] == ["exec"]:
            for fd in {r.fd or "0" for r in command.redirects}:
                self.fds = {**self.fds, fd: _redirected(command, fd, self)[1]}


@dataclass(frozen=True)
class _At:
    """Where a command is read: what comes down the pipe into it (None: what posture cannot know),
    the script's state so far, how deep in command strings, the dialect, and its words posture
    cannot be sure of."""

    command: shell_read.Command
    piped: tuple[str, ...] | None
    state: _Shell
    depth: int
    bash: bool
    unsure: frozenset[str] = frozenset()


def _inputs(command: shell_read.Command) -> list[str]:
    """The files a command reads as its standard input (`< file`)."""
    return [r.target.text for r in command.redirects
            if r.op in ("<", "<>") and r.fd in ("", "0") and r.target is not None and r.target.literal]  # fmt: skip


def _redirected(command: shell_read.Command, fd: str, state: _Shell) -> tuple[bool, tuple[str, ...] | None]:
    """Whether a command's own redirections set descriptor `fd`, and the texts it then reads (None:
    what posture cannot read: a file, an unknown descriptor). The last redirection of it counts;
    a duplicate (`<&3`) is followed through at most MAX_HOPS descriptors."""
    wanted = fd
    for _ in range(MAX_HOPS):
        last = None
        for r in command.redirects:
            if (r.fd or "0") == fd and r.op in ("<<", "<<-", "<<<", "<&", "<", "<>"):
                last = r
        if last is None:
            return (False, None) if fd == wanted else (True, state.fds.get(fd))
        if last.op in ("<<", "<<-"):
            return True, (last.body,) if last.body is not None else None
        if last.op == "<<<":
            return True, (last.target.text,) if last.target is not None else None
        if last.op != "<&" or last.target is None or not last.target.text.isdigit():
            return True, None  # a file (read as code elsewhere), a closed or unknown descriptor
        fd = last.target.text
    return True, None


def _reads(at: _At, fd: str) -> tuple[str, ...] | None:
    """The texts a command reads on descriptor `fd`, when posture can know them: its own
    redirections, then (standard input) what comes down the pipe, then what the script opened."""
    touched, texts = _redirected(at.command, fd, at.state)
    if touched:
        return texts
    if fd == "0" and at.command.piped:
        return at.piped
    return at.state.fds.get(fd)


def _output(at: _At) -> tuple[str, ...] | None:
    """What a command writes down the pipe, when posture can know it: `cat` and `tee` pass on what
    they read; anything else writes what posture cannot know."""
    words = [w.text for w in at.command.words]
    if words[:1] == ["tee"] or (words[:1] == ["cat"] and all(w == "-" for w in words[1:])):
        return _reads(at, "0")
    return None


def _fd_of(path: str) -> str | None:
    """The descriptor a path names (/dev/stdin, /dev/fd/N, /proc/self/fd/N, written any way)."""
    match = _FD_PATH.fullmatch(posixpath.normpath("/" + path.lstrip("/"))) if path.startswith("/") else None
    return None if match is None else (match[1] or match[2] or "0")


def _folder(cwd: str | None, chdir: str | None) -> str | None:
    """The folder an interpreter finds relative files in: the script's (`cd`), or the one it changes to."""
    if chdir:
        return chdir if chdir.startswith("/") else (f"{cwd}/{chdir}" if cwd else None)
    return cwd


def _code_text(texts: tuple[str, ...] | None, program: str, where: str, at: _At) -> list[Ref]:
    """Code an interpreter (or `.`) reads from a descriptor: a shell's text is read as a script;
    one posture cannot know, or another interpreter's code, is said."""
    if texts is not None and (program in (".", "source") or interpreted.is_shell(program)):
        dialects = (at.bash,) if program in (".", "source") else shell_read.dialects(program)
        return [r for text in texts for r in _inner_shell(text, at, dialects)]
    what = "the file itself" if texts is not None else where
    return [note(f"{program.rsplit('/', 1)[-1]} reads its code from {what}, which posture cannot name")]


def _code_file(word: str, code: interpreted.Code, folder: str | None, program: str, at: _At) -> list[Ref]:
    """One file of code an interpreter is given: a path, a descriptor, or a name relative to a folder."""
    said = [note(f"it runs code from {word[:100]!r}, a name posture cannot be sure of")] if word in at.unsure else []
    if (fd := _fd_of(word)) is not None:
        return said + _code_text(_reads(at, fd), program, word, at)
    if path := _abs(word) or (f"{folder}/{word}" if folder and word and not word.startswith("/") else None):
        return [*said, _ref(RUN, path)]
    if word and not (code.searched and word == code.script):
        return [*said, note(f"it runs {word[:100]!r}, relative to a folder posture does not know")]
    return said


def _interpreter(code: interpreted.Code, program: str, at: _At) -> list[Ref]:
    """The code an interpreter runs: its files (read with its own options, scanners/interpreted.py),
    a file it reads as input, a shell's command string, the code it reads from a here-document, a
    here-string, a descriptor or a pipe, and what posture can only say."""
    folder = _folder(at.state.cwd, code.chdir)
    found = [r for word in code.files for r in _code_file(word, code, folder, program, at)]
    inputs = [p for p in map(_abs, _inputs(at.command)) if p]
    found += [_ref(SOURCED, p) for p in inputs]
    if code.inline is not None and interpreted.is_shell(program):
        found += _inner_shell(code.inline, at, shell_read.dialects(program))
    elif code.stdin:
        found += [] if inputs else _code_text(_reads(at, "0"), program, "its standard input", at)
    elif code.untraced:
        found.append(note(code.untraced))
    return found


def _inner_shell(text: str, at: _At, dialects: tuple[bool, ...] | None = None) -> list[Ref]:
    """A command string's commands, in the dialects of the shell given it (the script's own by
    default), with the script's variables, PATH and folder (a shell it starts inherits them)."""
    if at.depth >= MAX_DEPTH:
        return [note("its command strings nest more deeply than posture reads")]
    return shell(text, at.state.dirs, at.depth + 1, dialects or (at.bash,), env=at.state)


def _sourced(args: list[str], at: _At) -> list[Ref]:
    """The file `.` or `source` reads into the shell: a path, a descriptor, a name relative to the
    script's folder, or a bare name, which they look for in PATH (bash also in its folder)."""
    word = next((a for a in args if a != "--"), None)
    if word is None:
        return []
    said = [note(f"it reads in {word[:100]!r}, a name posture cannot be sure of")] if word in at.unsure else []
    if (fd := _fd_of(word)) is not None:
        return said + _code_text(_reads(at, fd), ".", word, at)
    if path := _abs(word):
        return [*said, _ref(SOURCED, path)]
    cwd = at.state.cwd
    if "/" in word:
        return said + ([_ref(SOURCED, f"{cwd}/{word.removeprefix('./')}")] if cwd else [
            note(f"it reads in {word[:100]!r}, relative to a folder posture does not know")])  # fmt: skip
    if not _bare(word):
        return [*said, note(f"it reads in {word[:100]!r}, which posture cannot name")]
    found = [*said, _ref(SOURCED, word=word, dirs=at.state.dirs)]
    if at.bash:  # bash looks in its own folder too when PATH has no such file
        found.append(_ref(SOURCED, f"{cwd}/{word}") if cwd else note(f"it may read in {word!r} from its own folder"))
    return found


def _runs(program: str, words: list[str], at: _At, root: str | None) -> list[Ref]:
    """What one program word makes the command run (`root`: the folder `chroot` runs it in)."""
    if root is not None:
        inside = f"{root.rstrip('/')}{program}" if program.startswith("/") else None
        return [_ref(RUN, inside)] if inside else [note(f"it runs {program[:100]!r} inside {root[:100]!r}")]
    if program.rsplit("/", 1)[-1] == "cd" and len(words) > 1:
        at.state.cwd = _abs(words[1])
        return []
    if program in (".", "source"):
        return _sourced(words[1:], at)
    if program.startswith(("./", "../")) or ("/" in program and not program.startswith("/")):
        cwd = at.state.cwd
        found = [_ref(RUN, f"{cwd}/{program.removeprefix('./')}")] if cwd else [
            note(f"it runs {program[:100]!r}, relative to a folder posture does not know")]  # fmt: skip
    else:
        found = _found(program, at.state.dirs)
    code = interpreted.code(words, program)
    return found + (_interpreter(code, program, at) if code is not None else [])


def _kept(texts: list[str], at: _At) -> list[Ref]:
    """Command strings the shell keeps to run later: a trap's action, an alias's value."""
    name, rest = (texts[0], texts[1:]) if texts else ("", [])
    strings = []
    if name == "trap":
        rest = rest[1:] if rest[:1] == ["--"] else rest
        if len(rest) >= 2 and not rest[0].isdigit() and rest[0] not in ("-", "-p", "-l"):
            strings.append(rest[0])
    elif name == "alias":
        strings += [w.split("=", 1)[1] for w in rest if "=" in w and not w.startswith("-")]
    return [r for text in strings for r in _inner_shell(text, at)]


def _prompts(texts: list[str], at: _At) -> list[Ref]:
    """Variables bash itself runs or expands (PROMPT_COMMAND, the prompts) or reads in (BASH_ENV)."""
    found = []
    for text in texts:
        name, eq, value = text.partition("=")
        if not eq or not _NAME.fullmatch(name):
            continue
        if name in _PROMPTS:
            found += _inner_shell(value if name == "PROMPT_COMMAND" else f": {value}", at)
        elif name in _STARTUP:
            found += _sourced([value], at)
    return found


def _chroot(texts: list[str]) -> str | None:
    """The folder a `chroot` among a command's launchers runs it in."""
    for i, text in enumerate(texts):
        if text.rsplit("/", 1)[-1] == "chroot":
            return next((t for t in texts[i + 1 :] if not t.startswith("-")), None)
    return None


def _simple(at: _At) -> list[Ref]:
    """What one simple command runs: its program (each value a `$NAME` program may have), the
    command strings it carries (`eval S`, `su -c S`, `find -exec ...`, `env -S S`) or keeps (`trap`,
    `alias`, PROMPT_COMMAND), and what posture cannot be sure of."""
    words = at.command.words
    texts = [w.text for w in words]
    if at.command.loop:
        at.state.loop(at.command)
    at.state.assign(words)
    at.state.open_fds(at.command)
    found = [r for inner in _inner(texts, substitutions=False, interpreters=False) for r in _inner_shell(inner, at)]
    found += _kept(texts, at) + _prompts(texts, at)
    program = _program(texts, keywords=False)
    if not program and any(t.rsplit("/", 1)[-1] == "xargs" for t in texts):  # `xargs env`: the program is xargs's input
        found.append(note("it runs a program xargs reads from its input, which posture cannot name"))
    if program:
        first = len(texts) - len(program)
        argv, unsure = [], set()
        for word in words[first + 1 :]:
            values, sure = at.state.expand(word)
            argv.append(values[0] if values else word.text)
            unsure |= set() if sure else {argv[-1]}
        at = replace(at, unsure=frozenset(unsure))
        names, sure = at.state.expand(words[first])
        if not sure:
            found.append(note(f"it runs {words[first].text[:100]!r}, a program posture cannot be sure of "
                              "(what an expansion holds or a command prints)"))  # fmt: skip
        root = _chroot(texts[:first])
        for name in names[:MAX_VALUES]:
            found += _runs(name, [name, *argv], at, root)
    at.state.follow(program or texts)
    return found


# the shell's own commands that only set or test things: a file of settings runs nothing else
_SETS_ONLY = frozenset({":", "true", "false", "[", "test", "export", "readonly", "declare", "typeset", "local",
                        "unset", "set", "shift", "return", "exit", "echo", "printf", "umask", "ulimit", "shopt",
                        "let", "[[", "]]", "hash", "type"})  # fmt: skip


def commands_run(text: str) -> list[str]:
    """The programs a file read into a shell runs (in either dialect), other than the shell's own
    commands that only set or test things: a file of settings runs none."""
    found = []
    for bash in (False, True):
        for command in shell_read.parse(text, bash).commands:
            words = _program([w.text for w in command.words], keywords=False)
            if words and words[0] not in _SETS_ONLY:
                found.append(words[0][:60])
    return list(dict.fromkeys(found))


def _script(text: str, bash: bool, start: _Shell, depth: int, into: list[Ref]) -> None:
    """One dialect's reading of a text, every finding added to `into` as it is made."""
    _charge(len(text))
    script = shell_read.parse(text, bash)
    if script.cut:
        into.append(note("its commands nest more deeply than posture reads"))
    state = replace(start)
    written: dict[int, tuple[str, ...] | None] = {}
    for command in script.commands:
        at = _At(command, written.get(command.pipeline) if command.piped else None, state, depth, bash)
        into += _simple(at)
        written[command.pipeline] = _output(at)


def shell(
    text: str,
    dirs: tuple[str, ...] = PATH_DIRS,
    depth: int = 0,
    dialects: tuple[bool, ...] = (False, True),
    stdin: str | None = None,
    env: _Shell | None = None,
) -> list[Ref]:
    """What a shell command line, or a whole script, runs, read as the shell reads it: every
    simple command's program, the files of code an interpreter (or `.`) is given, the code a shell
    reads from a command string, a here-document, a here-string, a descriptor or a pipe, every
    substitution's commands, and a note for whatever posture cannot be sure of. `dialects`:
    bash's (True) and/or dash's (False); by default both, as posture cannot know which shell runs
    it. `stdin`: what its commands read as standard input (cron's `%` lines). `env`: the script
    that starts this shell, whose variables, PATH and folder it inherits."""
    token = _WORK.set([WORK_PER_CHARACTER * len(text) + WORK_BASE]) if _WORK.get() is None else None
    found: list[Ref] = []
    try:
        for bash in dialects:
            start = _Shell(dirs, fds={"0": (stdin,)} if stdin is not None else {})
            if env is not None:
                start = replace(
                    start, cwd=env.cwd, values=env.values, unsure=env.unsure, blind=env.blind, path=env.path
                )
            _script(text, bash, start, depth, found)
    except _Spent:
        if depth:
            raise  # the entry's own reading (depth 0) stops and says so, keeping what it found
        found.append(note("it holds more than posture reads: it was read in part"))
    finally:
        if token is not None:
            _WORK.reset(token)
    return list(dict.fromkeys(found))

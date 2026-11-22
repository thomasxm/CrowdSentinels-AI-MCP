"""What an autostart file makes root run, load or read, worked out on the controller from the
file's own text (src/posture/scanners/provenance.py).

Each mechanism's own syntax is read (systemd's Exec lines, cron lines, PAM module lines, the
loader's preload and library folders, udev's programs, apt's hook keys, NSS sources, inetd and
xinetd servers, sysctl's pipe programs, modprobe's install commands, logrotate's scripts, dpkg's
hooks, D-Bus and desktop Exec lines). Each reference is a list of candidate paths in the order
the mechanism searches them: the host then looks up exactly those (collect_provenance.yml), and
the first that exists is the one used. Every other absolute path in a file is looked up too, and
is judged only if the host says it is a program, a script or a library (`named`). No name of any
program, path or package is known here: only where each mechanism looks.

Host data only: every text is the host's, every path a string to look up.
"""

from __future__ import annotations

import base64
import binascii
import posixpath
import re
import shlex
from contextvars import ContextVar
from dataclasses import dataclass, field, replace

from src.posture.scanners import interpreted, shell_read, systemd_read
from src.posture.scanners.triage import SHELL_WORDS, _command, _cron_kind, _inner, _program

# SOURCED: shell code a script reads into itself (`.`, `source`, `sh < file`): the vendor's design when
# the script is its package's own, and judged as code to run otherwise. UNTRACED: code root runs that
# posture cannot name (a module found by searching, code read from a pipe): said, never looked up
RUN, NAMED, READ, FOLDER, SOURCED, UNTRACED = "run", "named", "read", "folder", "sourced", "untraced"
PATH_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
CRON_PATH = ("/usr/bin", "/bin")  # cron's own PATH when a crontab sets none
PAM_DIRS = ("/usr/lib/x86_64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security", "/usr/lib64/security",
            "/lib/x86_64-linux-gnu/security", "/lib/aarch64-linux-gnu/security", "/lib64/security",
            "/lib/security", "/usr/lib/security")  # fmt: skip
# the loader's trusted folders (searched after every folder ld.so.conf names)
TRUSTED_LIB_DIRS = ("/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/lib/x86_64-linux-gnu",
                    "/lib/aarch64-linux-gnu", "/usr/lib64", "/lib64", "/usr/lib", "/lib")  # fmt: skip
TRUSTED_LIB = re.compile(r"/(?:usr/)?lib(?:32|64|x32)?(?:/[a-z0-9_]+-linux-gnu[a-z0-9_]*)?")
UDEV_DIRS = ("/usr/lib/udev", "/lib/udev")
# root's shell start files: shell code like any other, but people keep them (judged by what they run)
SHELL_FILES = ("/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/environment", "/root/.bashrc",
               "/root/.profile", "/root/.bash_profile", "/root/.bash_login", "/root/.bash_logout")  # fmt: skip
NOT_FILES = ("/proc/", "/sys/")  # kernel views, nothing planted there; /dev holds tmpfs folders (/dev/shm)
MAX_TEXT = 1 << 20
_EXEC = re.compile(r"^\s*Exec[A-Za-z]*\s*=\s*(.*)$")
_ENV_FILE = re.compile(r"^\s*EnvironmentFile\s*=\s*-?(\S+)")
_LOADER_VAR = re.compile(r"\bLD_(?:PRELOAD|LIBRARY_PATH|AUDIT)\s*=\s*[\"']?([^\"'\s;]+)")
_UDEV = re.compile(r"\b(RUN|PROGRAM|IMPORT)(\{[^}]*\})?\s*(?:\+=|:=|==|=)\s*\"([^\"]*)\"")
_APT_HOOK = re.compile(r"(?:pre|post)-invoke(?:-success)?$|pre-install-pkgs$|::hooks::|^dir::bin::")
_APT_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|([{};])|([^\s{};"]+)')
_PATHS = re.compile(r"(?<![A-Za-z0-9_.~-])/[^\s'\"`;|&()<>,={}\[\]:*?$]+")
_LOGROTATE = ("prerotate", "postrotate", "firstaction", "lastaction", "preremove")
_TMPFILES_WRITE = re.compile(r"[wfF][-+!~^=]*")  # tmpfiles.d's writes (w, f, F), with any of their modifiers
_PARAMETER = re.compile(
    r"\$(?:(?P<name>[A-Za-z_]\w{0,63})|\{(?P<braced>[A-Za-z_]\w{0,63})(?::?[-=](?P<default>[^}$`]{0,256}))?\})"
)
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_DECLARE = frozenset({"export", "readonly", "declare", "typeset", "local"})
MAX_DEPTH = 4  # command strings inside command strings (`sh -c "sh -c ..."`) posture follows
MAX_VALUES = 8  # values of one variable posture keeps (a program written `$NAME` may be any of them)
MAX_NAMES = 256  # variables of one script posture keeps the values of
MAX_FED = 8  # texts piped into a command posture reads as its input (the last ones: those reach it)
# kernel settings whose value is a program the kernel runs as root (core_pattern runs one only when piped)
_PROGRAM_SETTINGS = ("/proc/sys/kernel/modprobe", "/proc/sys/kernel/hotplug", "/sys/kernel/uevent_helper")


@dataclass(frozen=True)
class Ref:
    candidates: tuple[str, ...]  # where the mechanism looks, in its order: the first that exists is used
    how: str  # RUN: root runs or loads it; NAMED: any path in the text; READ: a file root reads; FOLDER: loader folder
    note: str = ""  # UNTRACED: what root runs that posture cannot name


MAX_CANDIDATE = 1024  # characters in one path to look up
MAX_DIRS = 64  # folders one search list (a crontab's PATH) may name


class Over(Exception):
    """A host's text asks for more lookups, or longer paths, than posture follows (the host is partial)."""


@dataclass
class Budget:
    """Candidate paths one host may cost, charged where every reference is made (`_ref`), before
    any is built: the same reference twice is built once and charged once, so repeating a word
    costs nothing. A path posture cannot name whole (too long, or one of too many folders) is left
    out and counted in `unnamed`: the host is then partial, and everything else is still judged."""

    left: int
    made: dict[tuple, Ref] = field(default_factory=dict)
    unnamed: int = 0


BUDGET: ContextVar[Budget | None] = ContextVar("provenance_budget", default=None)


def _ref(how: str, *paths: str, word: str = "", dirs: tuple[str, ...] = ()) -> Ref:
    """The one place a reference is made: `paths`, or `word` in each of `dirs` (built only once)."""
    budget, key = BUDGET.get(), (how, paths, word, dirs)
    if budget is not None and key in budget.made:
        return budget.made[key]
    if budget is not None:
        budget.left -= min(len(paths) or len(dirs), MAX_DIRS)
        if budget.left < 0:
            raise Over("more paths to look up than posture reads")
    if paths:
        candidates = tuple(p for p in paths if len(p) <= MAX_CANDIDATE)
    else:
        candidates = tuple(f"{d}/{word}" for d in dirs[:MAX_DIRS] if len(d) + len(word) < MAX_CANDIDATE)
    if budget is not None:
        budget.unnamed += (len(paths) or len(dirs)) - len(candidates)
    ref = Ref(candidates, how)
    if budget is not None:
        budget.made[key] = ref
    return ref


def _abs(word: str) -> str | None:
    """An absolute path as written (a glob too: not there as written, it is judged by the folder it
    expands in, where whoever may create a match makes root run it)."""
    word = word.strip("'\"`")
    normal = posixpath.normpath("/" + word.lstrip("/"))  # //proc and /x/../sys are the kernel's views too
    if not word.startswith("/") or "\n" in word or f"{normal}/".startswith(NOT_FILES):
        return None
    return word.rstrip("/") or "/"


# the shell's own words: never a program to look for
_SHELL_WORDS = SHELL_WORDS | {"case", "esac", "in", "function", "select", "[[", "]]"}


def _bare(word: str) -> bool:
    """A command name searched for in PATH: any word without a slash, a quote, an expansion or a
    control character (the host looks up whatever it is, safely)."""
    return (0 < len(word) <= 255 and word not in (".", "..") and word not in _SHELL_WORDS
            and not re.search(r"[/\s'\"`$\\]|[\x00-\x1f\x7f]", word))  # fmt: skip


def _found(word: str, dirs: tuple[str, ...], how: str = RUN) -> list[Ref]:
    """A word as the mechanism finds it: an absolute path as written, a bare name in `dirs`."""
    if path := _abs(word):
        return [_ref(how, path)]
    word = word.strip("'\"`")
    return [_ref(how, word=word, dirs=dirs)] if _bare(word) and dirs else []


def _note(text: str) -> Ref:
    """Code root runs that posture cannot name: said (scanners/provenance.py), never looked up."""
    return Ref((), UNTRACED, text[:300])


_FD_PATH = re.compile(r"/dev/stdin|/dev/fd/(\d{1,4})|/proc/self/fd/(\d{1,4})")  # a descriptor named as a file
_UNKNOWABLE = re.compile(r"[$`]")


@dataclass
class _Shell:
    """What a script has set so far, as it is read: its folder (`cd`), its variables' values, its
    own PATH, and the texts it opened descriptors on for the rest of it (`exec 3<<EOF`)."""

    base: tuple[str, ...]  # the folders bare names are found in until the script sets PATH
    cwd: str | None = None
    values: dict[str, tuple[str, ...]] = field(default_factory=lambda: {"HOME": ("/root",)})  # root's own
    path: tuple[str, ...] | None = None
    fds: dict[str, tuple[str, ...]] = field(default_factory=dict)

    @property
    def dirs(self) -> tuple[str, ...]:
        return self.path if self.path is not None else self.base

    def assign(self, words: tuple[shell_read.Word, ...]) -> None:
        """A command that only sets variables (`NAME=value`, `export NAME=value`): each value it may
        have (other variables in it replaced by theirs); PATH also sets where bare names are found."""
        rest = list(words)
        if rest and rest[0].plain and rest[0].text in _DECLARE:
            rest = [w for w in rest[1:] if _ASSIGNMENT.match(w.text)]
        elif not all(_ASSIGNMENT.match(w.text) for w in rest):
            return
        for word in rest:
            name, _, value = word.text.partition("=")
            for each in self.expand(shell_read.Word(value, word.literal, False)):
                self._keep(name, each)

    def _keep(self, name: str, value: str) -> None:
        known = self.values.get(name, ())
        if value not in known and len(known) < MAX_VALUES and (known or len(self.values) < MAX_NAMES):
            self.values = {**self.values, name: (*known, value)}
        if name == "PATH":
            self.path = tuple(d for d in map(_abs, value.split(":")) if d)[:MAX_DIRS]

    def _of(self, name: str) -> list[str]:
        if name == "PATH":
            return [":".join(self.dirs)]
        return list(self.values.get(name, ()))

    def expand(self, word: shell_read.Word) -> list[str]:
        """The values a word may have: itself when nothing in it expands; with `$NAME`, `${NAME}`
        and `${NAME:-default}` replaced by each value the script gives NAME (and the default); none
        when anything else expands in it (a substitution, a positional parameter, an unset NAME)."""
        if word.literal:
            return [word.text]
        text = "${HOME}" + word.text[1:] if word.text == "~" or word.text.startswith("~/") else word.text
        found, at = [""], 0
        for match in _PARAMETER.finditer(text):
            values = self._of(match["name"] or match["braced"])
            if (default := match["default"]) is not None and not _UNKNOWABLE.search(default):
                values.append(default)
            literal = text[at : match.start()]
            if not values or _UNKNOWABLE.search(literal):
                return []
            found = [f"{f}{literal}{v}" for f in found for v in values][:MAX_VALUES]
            at = match.end()
        tail = text[at:]
        return [] if _UNKNOWABLE.search(tail) else list(dict.fromkeys(f + tail for f in found))

    def open_fds(self, command: shell_read.Command) -> None:
        """`exec` with only redirections opens them for the rest of the script."""
        if [w.text for w in command.words] == ["exec"]:
            for fd in {r.fd or "0" for r in command.redirects}:
                if texts := _redirected(command, fd, self):
                    self.fds = {**self.fds, fd: tuple(texts)}


@dataclass(frozen=True)
class _At:
    """Where a command is read: the texts piped into it, the script's state so far, how deep in
    command strings, and the dialect."""

    command: shell_read.Command
    piped: list[str]  # the here-documents and here-strings of the commands before it in its pipeline (read only)
    state: _Shell
    depth: int
    bash: bool  # read as bash reads it (else as dash does)
    unknown: frozenset[str] = frozenset()  # its words that are expansions posture cannot know


def _inputs(command: shell_read.Command) -> list[str]:
    """The files a command reads as its standard input (`< file`)."""
    return [r.target.text for r in command.redirects
            if r.op in ("<", "<>") and r.fd in ("", "0") and r.target is not None and r.target.literal]  # fmt: skip


def _redirected(command: shell_read.Command, fd: str, state: _Shell, seen: tuple[str, ...] = ()) -> list[str]:
    """The texts a command's own redirections give descriptor `fd`: a here-document or here-string
    on it, or what is on the one duplicated onto it (`<&3`)."""
    found = []
    for r in command.redirects:
        if (r.fd or "0") != fd:
            continue
        if r.op in ("<<", "<<-") and r.body is not None:
            found.append(r.body)
        elif r.op == "<<<" and r.target is not None:
            found.append(r.target.text)
        elif r.op == "<&" and r.target is not None and r.target.text.isdigit() and r.target.text not in (*seen, fd):
            found += _redirected(command, r.target.text, state, (*seen, fd)) or state.fds.get(r.target.text, ())
    return found


def _reads(at: _At, fd: str) -> list[str]:
    """The texts a command reads on descriptor `fd`, when posture can know them: its own
    redirections, then (standard input) what is piped into it, then what the script opened."""
    own = _redirected(at.command, fd, at.state)
    if own:
        return own
    if fd == "0" and at.command.piped:
        return at.piped[-MAX_FED:]
    return list(at.state.fds.get(fd, ()))


def _fd_of(path: str) -> str | None:
    match = _FD_PATH.fullmatch(path)
    return None if match is None else (match[1] or match[2] or "0")


def _folder(cwd: str | None, chdir: str | None) -> str | None:
    """The folder an interpreter finds relative files in: the script's (`cd`), or the one it changes to."""
    if chdir:
        return chdir if chdir.startswith("/") else (f"{cwd}/{chdir}" if cwd else None)
    return cwd


def _code_text(texts: list[str], program: str, where: str, at: _At) -> list[Ref]:
    """Code an interpreter reads from a descriptor: a shell's text is read as a script; else said."""
    name = program.rsplit("/", 1)[-1]
    if texts and (program in (".", "source") or interpreted.is_shell(program)):
        dialects = (at.bash,) if program in (".", "source") else shell_read.dialects(program)
        return [r for text in texts for r in _inner_shell(text, at, dialects)]
    return [_note(f"{name} reads its code from {'the file itself' if texts else where}, which posture cannot name")]


def _code_file(word: str, code: interpreted.Code, folder: str | None, program: str, at: _At) -> list[Ref]:
    """One file of code an interpreter is given: a path, a descriptor (/dev/stdin, /dev/fd/N), or a
    name relative to a folder."""
    if word in at.unknown:
        return [_note(f"it runs code from {word[:100]!r}, a name posture cannot know")]
    if (fd := _fd_of(word)) is not None:
        return _code_text(_reads(at, fd), program, word, at)
    if path := _abs(word) or (f"{folder}/{word}" if folder and word and not word.startswith("/") else None):
        return [_ref(RUN, path)]
    if word and not (code.searched and word == code.script):
        return [_note(f"it runs {word[:100]!r}, relative to a folder posture does not know")]
    return []


def _interpreter(code: interpreted.Code, program: str, at: _At) -> list[Ref]:
    """The code an interpreter runs: its files (read with the interpreter's own options,
    scanners/interpreted.py), a file it reads as input, a shell's command string or the code it
    reads from a here-document, a here-string, a descriptor or a pipe, and what posture can only say."""
    folder = _folder(at.state.cwd, code.chdir)
    found = [r for word in code.files for r in _code_file(word, code, folder, program, at)]
    inputs = [p for p in map(_abs, _inputs(at.command)) if p]
    found += [_ref(SOURCED, p) for p in inputs]
    if code.inline is not None and interpreted.is_shell(program):
        found += _inner_shell(code.inline, at, shell_read.dialects(program))
    elif code.stdin:
        found += [] if inputs else _code_text(_reads(at, "0"), program, "its standard input", at)
    elif code.untraced:
        found.append(_note(code.untraced))
    return found


def _inner_shell(text: str, at: _At, dialects: tuple[bool, ...] | None = None) -> list[Ref]:
    """A command string's commands, in the dialects of the shell given it (the script's own by default)."""
    if at.depth >= MAX_DEPTH:
        return [_note("its command strings nest more deeply than posture reads")]
    return shell(text, at.state.dirs, at.depth + 1, dialects or (at.bash,), env=at.state)


def _sourced(args: list[str], at: _At) -> list[Ref]:
    """The file `.` or `source` reads into the shell: a path, a descriptor, a name relative to the
    script's folder, or a bare name, which they look for in PATH."""
    word = next((a for a in args if a != "--"), None)
    if word is None:
        return []
    if word in at.unknown:
        return [_note(f"it reads in {word[:100]!r}, a name posture cannot know")]
    if (fd := _fd_of(word)) is not None:
        return _code_text(_reads(at, fd), ".", word, at)
    if path := _abs(word):
        return [_ref(SOURCED, path)]
    if "/" in word:
        cwd = at.state.cwd
        return [_ref(SOURCED, f"{cwd}/{word.removeprefix('./')}")] if cwd else [
            _note(f"it reads in {word[:100]!r}, relative to a folder posture does not know")]  # fmt: skip
    return [_ref(SOURCED, word=word, dirs=at.state.dirs)] if _bare(word) else []


def _runs(program: str, words: list[str], at: _At) -> list[Ref]:
    """What one program word makes the command run."""
    if program.rsplit("/", 1)[-1] == "cd" and len(words) > 1:
        at.state.cwd = _abs(words[1])
        return []
    if program in (".", "source"):
        return _sourced(words[1:], at)
    if program.startswith(("./", "../")) or ("/" in program and not program.startswith("/")):
        cwd = at.state.cwd
        found = [_ref(RUN, f"{cwd}/{program.removeprefix('./')}")] if cwd else [
            _note(f"it runs {program[:100]!r}, relative to a folder posture does not know")]  # fmt: skip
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


def _simple(at: _At) -> list[Ref]:
    """What one simple command runs: its program (or each value a `$NAME` program may have), the
    command strings it carries (`eval S`, `su -c S`, `find -exec ...`, `env -S S`) or keeps (`trap`,
    `alias`), and what posture cannot name."""
    words = at.command.words
    texts = [w.text for w in words]
    at.state.assign(words)
    at.state.open_fds(at.command)
    found = [r for inner in _inner(texts, substitutions=False, interpreters=False) for r in _inner_shell(inner, at)]
    found += _kept(texts, at)
    program = _program(texts, keywords=False)
    if not program:
        return found
    first = len(texts) - len(program)
    argv, unknown = [], set()
    for word in words[first + 1 :]:
        values = at.state.expand(word)
        argv.append(values[0] if values else word.text)
        unknown |= set() if values else {word.text}
    at = replace(at, unknown=frozenset(unknown))
    programs = at.state.expand(words[first])
    if not programs:
        return [
            *found,
            _note(
                f"it runs {words[first].text[:100]!r}, a program posture cannot know (what an "
                "expansion names or a command prints)"
            ),
        ]
    for name in programs[:MAX_VALUES]:
        found += _runs(name, [name, *argv], at)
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


def _printed(command: shell_read.Command) -> list[str]:
    """What the shell's own `echo` or `printf` writes, as far as its words say: the text a shell
    later in the pipeline reads as code (`echo cmd | sh`)."""
    words = [w.text for w in command.words]
    if not words or words[0] not in ("echo", "printf"):
        return []
    rest = words[1:]
    while words[0] == "echo" and rest and re.fullmatch(r"-[neE]+", rest[0]):
        rest = rest[1:]
    return [" ".join(rest)] if rest else []


def shell(
    text: str,
    dirs: tuple[str, ...] = PATH_DIRS,
    depth: int = 0,
    dialects: tuple[bool, ...] = (False, True),
    stdin: str | None = None,
    env: _Shell | None = None,
) -> list[Ref]:
    """What a shell command line, or a whole script, runs, read as the shell reads it
    (scanners/shell_read.py): every simple command's program, the files of code an interpreter (or
    `.`/`source`) is given, the code a shell reads from a command string, a here-document, a
    here-string, a descriptor or a pipe, and every substitution's commands. `dialects`: bash's
    (True) and/or dash's (False); by default both, as posture cannot know which shell runs it.
    `stdin`: the text its commands read as standard input (cron's `%` lines). `env`: the script that
    starts this shell, whose variables, PATH and folder it inherits (an at job's PATH reaches its body)."""
    found: list[Ref] = []
    for bash in dialects:
        script = shell_read.parse(text, bash)
        found += [_note("its commands nest more deeply than posture reads")] if script.cut else []
        state = _Shell(dirs, fds={"0": (stdin,)} if stdin is not None else {})
        if env is not None:
            state = replace(state, cwd=env.cwd, values=env.values, path=env.path)
        piped: dict[int, list[str]] = {}
        for command in script.commands:
            earlier = piped.setdefault(command.pipeline, [])
            at = _At(command, earlier, state, depth, bash)
            found += _simple(at)
            # what flows on down the pipe: what it reads (the first reads the script's own input too), what it prints
            earlier += (_redirected(command, "0", state) if command.piped else _reads(at, "0")) + _printed(command)
    return list(dict.fromkeys(found))


def _exec(value: str) -> list[Ref]:
    """An Exec= value's commands, read with systemd's own quoting (scanners/systemd_read.py), each
    one's prefixes taken off (`@` gives argv[0] as the next word); a value systemd's rules refuse
    here is read as shell instead, so nothing in it goes unread."""
    commands = systemd_read.exec_commands(value.strip())
    if commands is None:
        return shell(re.sub(r"^[@\-:+!|]+", "", value.strip()))
    found = []
    for words in commands:
        prefix = words[0][: len(words[0]) - len(words[0].lstrip("@-:+!|"))]
        argv = [words[0][len(prefix) :], *words[2 if "@" in prefix else 1 :]]
        found += shell(shlex.join(argv)) if argv[0] else []
    return found


def _systemd(text: str) -> list[Ref]:
    found = []
    for line in text.splitlines():
        if match := _EXEC.match(line):
            found += _exec(match[1])
        if match := _ENV_FILE.match(line):
            found += _found(match[1], (), READ)
        found += _loader_vars(line)
    return found


def _loader_vars(line: str, dirs: tuple[str, ...] = TRUSTED_LIB_DIRS) -> list[Ref]:
    """LD_PRELOAD / LD_AUDIT libraries and LD_LIBRARY_PATH folders a line sets."""
    found = []
    for match in _LOADER_VAR.finditer(line):
        for word in re.split(r"[\s:]+", match[1]):
            found += [_ref(FOLDER, p) for p in [_abs(word)] if p] if "LIBRARY_PATH" in match[0] else _found(word, dirs)
    return found


def _cron(path: str, text: str) -> list[Ref]:
    kind, found, dialects = _cron_kind(path), list[Ref](), shell_read.dialects("/bin/sh")
    dirs: tuple[str, ...] = CRON_PATH
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if match := re.match(r"^PATH\s*=\s*[\"']?([^\"']*)", stripped):
            dirs = tuple(d for d in (_abs(x) for x in match[1].split(":")) if d) or CRON_PATH
            continue
        if match := re.match(r"^SHELL\s*=\s*[\"']?([^\"'\s]*)", stripped):
            dialects = shell_read.dialects(match[1])  # the shell cron runs its commands with
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", stripped):
            found += _loader_vars(stripped)
            continue
        command, stdin = _cron_input(_command(stripped, kind))
        found += shell(command, dirs, dialects=dialects, stdin=stdin)
    return found


def _cron_input(line: str) -> tuple[str, str | None]:
    """crontab(5): a command's first unescaped `%` ends it, and what follows is its standard input,
    each further `%` a line feed; `\\%` is a `%`."""
    parts: list[list[str]] = [[]]
    i = 0
    while i < len(line):
        if line.startswith("\\%", i):
            parts[-1].append("%")
            i += 2
            continue
        if line[i] == "%":
            parts.append([])
        else:
            parts[-1].append(line[i])
        i += 1
    texts = ["".join(part) for part in parts]
    return texts[0], ("\n".join(texts[1:]) if len(texts) > 1 else None)


def _pam(text: str) -> list[Ref]:
    found = []
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if len(words) < 3 or words[0].lower().lstrip("-") not in ("auth", "account", "password", "session"):
            continue
        end = 2
        if words[1].startswith("["):  # [success=1 default=ignore]
            end = next((i + 1 for i, w in enumerate(words[1:], 1) if w.endswith("]")), len(words))
        if end >= len(words):
            continue
        module, args = words[end], words[end + 1 :]
        if module.startswith("/"):
            found += [_ref(RUN, module)]
        elif module and "\n" not in module:
            found += [_ref(RUN, word=module, dirs=PAM_DIRS)]
        if module.rsplit("/", 1)[-1] == "pam_exec.so":
            rest = [a for a in args if not re.match(r"^(?:debug|expose_authtok|seteuid|quiet|quiet_log|stdout|"
                                                    r"log=\S*|type=\S*)$", a)]  # fmt: skip
            found += shell(" ".join(shlex.quote(a) for a in rest)) if rest else []
        found += [_ref(READ, p) for a in args if (p := _abs(a.partition("=")[2]))]
    return found


def _apt(text: str) -> list[Ref]:
    """apt's configuration as apt reads it (keys any case, `A::B "v";` or nested `A { B { "v"; }; };`):
    the commands its hook keys run, and the programs `Dir::Bin` names."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(("//", "#")))
    found, stack, key = [], [], ""
    for quoted, punct, word in _APT_TOKEN.findall(text[:MAX_TEXT]):
        if word:
            key = word
        elif punct == "{":
            stack.append(key)
            key = ""
        elif punct == "}":
            stack = stack[:-1]
        elif punct == ";":
            key = ""
        elif quoted is not None:
            full = "::".join([*stack, key] if key else stack).lower()
            if _APT_HOOK.search(full):
                found += shell(quoted.replace('\\"', '"'))
    return found


def _sections(text: str, starts: tuple[str, ...], end: str) -> list[str]:
    """The scripts inside `start ... end` blocks (logrotate's), each one whole."""
    found: list[str] = []
    inside: list[str] | None = None
    for line in text.splitlines():
        word = line.strip().split(maxsplit=1)[0] if line.strip() else ""
        if word in starts:
            inside = []
        elif word == end and inside is not None:
            found.append("\n".join(inside))
            inside = None
        elif inside is not None:
            inside.append(line)
    return [*found, "\n".join(inside)] if inside else found


def _kernel_setting(kind: str, target: str, value: str) -> list[Ref]:
    """What a kernel setting written at boot makes root run (sysctl.d, or a tmpfiles.d write; `~`
    in its type means the argument is base64, tmpfiles.d(5)): a value piped to a program
    (core_pattern), or the program a setting names (modprobe, hotplug, uevent_helper)."""
    target = posixpath.normpath("/" + target.lstrip("/"))  # systemd-tmpfiles takes //proc and /proc/./sys too
    if not target.startswith(("/proc/sys/", "/sys/")):
        return []
    if "~" in kind:
        try:
            value = base64.b64decode(value.strip(), validate=True).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            return []
    value = value.strip()
    if value.startswith("|"):
        return shell(value[1:])
    if target in _PROGRAM_SETTINGS:
        return [r for word in value.split()[:1] for r in _found(word, ())]
    return []


def _service_line(path: str, stripped: str, words: list[str], folders: tuple[str, ...]) -> list[Ref] | None:
    """A line naming what a service runs (NSS sources, inetd and xinetd servers, desktop, D-Bus and
    acpi Exec lines), or None."""
    name = path.rsplit("/", 1)[-1]
    if name == "nsswitch.conf" and words and words[0].endswith(":"):
        dirs = (*folders, *TRUSTED_LIB_DIRS)
        return [_ref(RUN, word=f"libnss_{w}.so.2", dirs=dirs) for w in words[1:] if not w.startswith("[")]
    if name == "inetd.conf" and len(words) >= 6:
        return shell(" ".join(shlex.quote(w) for w in words[5:]))
    if "/xinetd" in path and len(words) >= 3 and words[0] == "server" and words[1] == "=":
        return _found(words[2], ())
    if re.match(r"^(?:Exec|action)\s*=", stripped):
        return shell(stripped.split("=", 1)[1])
    return None


def _setting_line(path: str, stripped: str, words: list[str]) -> list[Ref]:
    """A line of the settings that run commands at boot or on events: sysctl.d, tmpfiles.d,
    modprobe's install and remove, dnf's post-transaction actions, dpkg's hooks."""
    if "sysctl" in path and (setting := re.match(r"^-?([A-Za-z0-9_./-]+)\s*=\s*(.*)$", stripped)):
        key = setting[1] if "/" in setting[1] else setting[1].replace(".", "/")  # sysctl.d(5): either separator
        return _kernel_setting("", f"/proc/sys/{key}", setting[2])
    if "modprobe" in path and words and words[0] in ("install", "remove") and len(words) > 2:
        return shell(" ".join(words[2:]))
    if "post-transaction-actions" in path and stripped.count(":") >= 2:  # dnf: glob:state:command
        return shell(stripped.split(":", 2)[2])
    if "tmpfiles" in path and (fields := systemd_read.read(stripped)) and _TMPFILES_WRITE.fullmatch(fields[0]):
        return _kernel_setting(*fields)
    if "dpkg" in path and (hook := re.match(r"^(?:pre-invoke|post-invoke|status-logger)\s*[= ]\s*(.*)$", stripped)):
        return shell(hook[1])
    return []


def _config(path: str, text: str, folders: tuple[str, ...]) -> list[Ref]:
    found: list[Ref] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        words = stripped.split("#", 1)[0].split()
        service = _service_line(path, stripped, words, folders)
        found += service if service is not None else _setting_line(path, stripped, words)
        found += _loader_vars(stripped)
    if "logrotate" in path:
        found += [r for script in _sections(text, _LOGROTATE, "endscript") for r in shell(script)]
    return found


def folders(entries: list[tuple[str, str, str]]) -> tuple[str, ...]:
    """The library folders the loader's configuration names (searched before its trusted ones)."""
    found = []
    for mechanism, _path, text in entries:
        if mechanism != "libpath":
            continue
        for line in text.splitlines():
            words = line.split("#", 1)[0].split()
            if words and words[0] != "include" and (folder := _abs(words[0])):
                found.append(folder)
    return tuple(dict.fromkeys(found))


def _binary(text: str) -> bool:
    """A program the kernel runs (ELF), not text: the shells skip a NUL byte in a script and read on."""
    return text.startswith("\x7fELF")


def _named(text: str) -> list[Ref]:
    """Every other absolute path in the file's lines that are not comments."""
    found = []
    for line in text.splitlines():
        if not line.lstrip().startswith(("#", ";", "//")) or line.startswith("#!"):
            found += [_ref(NAMED, p) for p in (_abs(m) for m in _PATHS.findall(line)) if p]
    return found


@dataclass(frozen=True)
class _Entry:
    path: str
    text: str
    loader: tuple[str, ...]  # the library folders ld.so.conf names on this host
    program: str | None  # the program its `#!` line names


def _shebang(text: str) -> tuple[list[Ref], str | None]:
    """The program a `#!` line names, and the one `env` finds in PATH (the kernel gives it the file:
    the line is no shell command)."""
    words = text[2:].split("\n", 1)[0].split()
    if not words:
        return [], None
    found, program = _found(words[0], ()), words[0]
    if program.rsplit("/", 1)[-1] == "env":
        named = [w for w in words[1:] if not w.startswith("-") and "=" not in w]
        program = named[0] if named else program
        found += _found(program, PATH_DIRS) if named else []
    return found, program


def _preload(entry: _Entry) -> list[Ref]:
    lines = "\n".join(x.split("#", 1)[0] for x in entry.text.splitlines())
    return [
        r for w in dict.fromkeys(re.split(r"[\s:]+", lines)) if w for r in _found(w, (*entry.loader, *TRUSTED_LIB_DIRS))
    ]


def _udev(entry: _Entry) -> list[Ref]:
    """RUN and PROGRAM run a program unless marked {builtin}; IMPORT only {program}."""
    return [r for key, kind, value in _UDEV.findall(entry.text)
            if kind in ("", "{program}") and (key != "IMPORT" or kind == "{program}") for r in shell(value, UDEV_DIRS)]  # fmt: skip


def _script_entry(entry: _Entry) -> list[Ref]:
    """A script, read in both dialects: one a shell reads in (profile, bashrc) is read in that
    shell's dialect, whatever its own `#!` line says."""
    return shell(entry.text) + [r for line in entry.text.splitlines() for r in _loader_vars(line)]


_MECHANISMS = {
    "systemd": lambda e: _systemd(e.text),
    "cron": lambda e: _cron(e.path, e.text),
    "atjob": lambda e: shell(e.text),
    "pam": lambda e: _pam(e.text),
    "preload": _preload,
    "libpath": lambda e: [_ref(FOLDER, f) for f in folders([("libpath", e.path, e.text)])],
    "udev": _udev,
    "apt": lambda e: _apt(e.text),
    "script": _script_entry,
    "config": lambda e: _config(e.path, e.text, e.loader),
}


def references(mechanism: str, path: str, text: str, loader: tuple[str, ...]) -> list[Ref]:
    """What this entry makes root run, load or read, as candidate paths (`loader`: the folders
    ld.so.conf names on this host)."""
    text = text[:MAX_TEXT]
    if _binary(text):
        return []
    text = text.replace("\x00", "")
    found, program = _shebang(text) if text.startswith("#!") else ([], None)
    reader = _MECHANISMS.get(mechanism)
    found += reader(_Entry(path, text, loader, program)) if reader else []
    return list(dict.fromkeys([*found, *_named(text)]))


def trusted(folder: str) -> bool:
    return bool(TRUSTED_LIB.fullmatch(posixpath.normpath(folder)))

"""What a shell command line, or a whole script, makes root run (scanners/provenance_refs.py),
from the shell's own reading of it (scanners/shell_read.py) and what the script has set so far
(scanners/provenance_state.py).

The rule: what posture can name it names (a reference the host looks up); whatever it cannot be
sure of is said (an UNTRACED note), never guessed. Said, for example: a program, file or text an
expansion holds that something posture does not follow may have set (`read`, `eval`, a sourced
file, a substitution), a value with blanks in it (split into words), a pipe through a command
that changes what passes, a descriptor posture cannot follow, a PATH or folder it cannot know.
Every reading of one entry shares one budget (provenance_state.entry_budget): past it the
reading stops, says so, and keeps what it found.

Known limit: a program that runs a command it is given as an argument (awk's system(), sed's e,
tar -I, make, git aliases, find -exec {}) runs code posture does not read: posture names that
program, and judges it, but not the command inside its arguments.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, replace

from src.posture.scanners import interpreted, shell_read
from src.posture.scanners.provenance_paths import (
    FOLDER,
    PATH_DIRS,
    RUN,
    SOURCED,
    SPECIAL_BUILTINS,
    TRUSTED_LIB_DIRS,
    UNTRACED,
    Ref,
    _abs,
    _bare,
    _found,
    _ref,
    through_root,
)
from src.posture.scanners.provenance_state import (
    ASSIGNMENT,
    MAX_VALUES,
    NAME,
    Shell,
    Spent,
    charge,
    fallback_budget,
    last_redirects,
    opened_file,
    redirected,
)
from src.posture.scanners.triage import _inner, _program, program_at

_FD_PATH = re.compile(r"/dev/stdin|/dev/fd/(\d{1,4})|/proc/(?:self|thread-self)/fd/(\d{1,4})")
_PROC = re.compile(r"/proc/(?:self|thread-self|\d{1,10})/(root|cwd)(/.*)?")  # a process's root or folder
# words before a command word that leave it the shell's own command (a builtin runs, not a PATH file)
_OWN_RUNNERS = frozenset({"command", "builtin", "time"})
_GLOB = re.compile(r"[*?]|\[[^/]*\]")
_SHADOW = re.compile(r"\b(?:cat|tee)\s*\(\s*\)|\bfunction\s+(?:cat|tee)\b|\balias\s+(?:[^=\s]+=\S*\s+)*(?:cat|tee)=")
_PROMPTS = ("PS0", "PS1", "PS2", "PS4")  # bash expands them (interactive, or set -x): their substitutions run
_STARTUP = ("BASH_ENV", "ENV")  # files a shell this one starts reads in
_LOADER = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH")
_SUBSCRIPTED = ("printf", "read", "unset", "declare", "typeset", "local", "export", "let", "[[", "test", "[")
MAX_DEPTH = 4  # command strings inside command strings (`sh -c "sh -c ..."`) posture follows


def note(text: str) -> Ref:
    """Code root runs that posture cannot name: said (scanners/provenance.py), never looked up."""
    return Ref((), UNTRACED, text[:300])


@dataclass(frozen=True)
class _At:
    """Where a command is read: what comes down the pipe into it (None: what posture cannot know),
    the script's state so far, how deep in command strings, the dialect, its words posture cannot
    be sure of, and every value each of its words may have."""

    command: shell_read.Command
    piped: tuple[str, ...] | None
    state: Shell
    depth: int
    bash: bool
    unsure: frozenset[str] = frozenset()
    values: tuple[tuple[str, tuple[str, ...]], ...] = ()  # (the word as used, every value it may have)
    dirs: tuple[str, ...] | None = None  # this command's own PATH (`PATH=x cmd`, `env PATH=x cmd`)
    cwds: tuple[str, ...] | None = None  # this command's own folder (`env -C dir cmd`)

    def variants(self, word: str) -> tuple[str, ...]:
        return next((all_ for used, all_ in self.values if used == word), (word,))

    def where(self) -> tuple[list[str], bool]:
        return (list(self.cwds), True) if self.cwds is not None else self.state.where()

    def path(self) -> tuple[str, ...]:
        return self.dirs if self.dirs is not None else self.state.dirs


def _inputs(command: shell_read.Command) -> list[str]:
    """The files a command reads as its standard input (`< file`)."""
    return [r.target.text for r in command.redirects
            if r.op in ("<", "<>") and r.fd in ("", "0") and r.target is not None and r.target.literal]  # fmt: skip


def _reads(at: _At, fd: str) -> tuple[str, ...] | None:
    """The texts a command reads on descriptor `fd`, when posture can know them: its own
    redirections, then (standard input) what comes down the pipe, then what the script opened."""
    touched, texts = redirected(at.command, fd, at.state)
    if touched:
        return texts
    if fd == "0" and at.command.piped:
        return at.piped
    return at.state.fds.get(fd)


def _output(at: _At) -> tuple[str, ...] | None:
    """What a command writes down the pipe, when posture can know it: `cat` and `tee` pass on what
    they read; anything else writes what posture cannot know."""
    words = [w.text for w in at.command.words]
    passes = words[:1] == ["tee"] or (words[:1] == ["cat"] and all(w == "-" for w in words[1:]))
    return _reads(at, "0") if passes and not at.state.shadowed else None


def _fd_file(at: _At, fd: str) -> str | None:
    """The file descriptor `fd` is open on: the command's own redirection when it has one (a
    here-document there wins over an older `exec N<file`), else the file the script opened."""
    if fd in last_redirects(at.command):
        return opened_file(at.command, fd)
    return at.state.fd_files.get(fd)


def _fd_of(path: str) -> str | None:
    """The descriptor a path names (/dev/stdin, /dev/fd/N, /proc/self/fd/N, written any way)."""
    match = (
        _FD_PATH.fullmatch(through_root(posixpath.normpath("/" + path.lstrip("/")))) if path.startswith("/") else None
    )
    return None if match is None else (match[1] or match[2] or "0")


def _paths(word: str, at: _At, folder: tuple[list[str], bool] | None = None) -> tuple[list[str], list[Ref]]:
    """The files a word names: an absolute path; one through a process's own root or folder
    (/proc/self/root/x is /x); a name relative to the folders it may be in. And what is said: a
    folder posture does not know, another kernel view, a glob in a folder's name."""
    if word.startswith("/"):
        normal = posixpath.normpath("/" + word.lstrip("/"))
        roots = (rooted := through_root(normal)) != normal  # /proc/self/root/x is /x, however many times
        normal = rooted
        if (proc := _PROC.fullmatch(normal)) is not None:  # what is left is a folder: relative to it
            return _paths((proc[2] or "/").lstrip("/") or ".", at, folder)
        if normal.startswith("/proc/"):
            return [], [note(f"it runs {word[:100]!r}, a path through a kernel view posture does not follow")]
        found = [p for p in [_abs(normal if roots else word)] if p]
    else:
        cwds, sure = folder if folder is not None else at.where()
        found = [posixpath.normpath(f"{cwd}/{word}") for cwd in cwds]
        if not sure:
            return found, [note(f"it runs {word[:100]!r}, relative to a folder posture does not know")]
    said = (
        [note(f"it runs {word[:100]!r}, whose folder a glob names")]
        if any(_GLOB.search(posixpath.dirname(p)) for p in found)
        else []
    )
    return found, said


def _code_text(texts: tuple[str, ...] | None, program: str, where: str, at: _At) -> list[Ref]:
    """Code an interpreter (or `.`) reads from a descriptor: a shell's text is read as a script;
    one posture cannot know, or another interpreter's code, is said."""
    if texts is not None and (program in (".", "source") or interpreted.is_shell(program)):
        dialects = (at.bash,) if program in (".", "source") else shell_read.dialects(program)
        return [r for text in texts for r in _inner_shell(text, at, dialects)]
    what = "the file itself" if texts is not None else where
    return [note(f"{program.rsplit('/', 1)[-1]} reads its code from {what}, which posture cannot name")]


def _code_file(word: str, code: interpreted.Code, folder: tuple[list[str], bool], program: str, at: _At) -> list[Ref]:
    """One file of code an interpreter is given (each value its word may have): a path, a
    descriptor, or a name relative to a folder."""
    found = [note(f"it runs code from {word[:100]!r}, a name posture cannot be sure of")] if word in at.unsure else []
    for value in at.variants(word):
        if (fd := _fd_of(value)) is not None:
            file = _fd_file(at, fd)
            found += (
                [_ref(RUN, file)] if file and file.startswith("/") else _code_text(_reads(at, fd), program, value, at)
            )
        elif value and not (code.searched and value == code.script):
            paths, said = _paths(value, at, folder)
            found += [_ref(RUN, p) for p in paths] + said
    return found


def _folder(at: _At, chdir: str | None) -> tuple[list[str], bool]:
    """The folders an interpreter finds relative files in: the script's (`cd`), or the one it changes to."""
    if chdir and chdir.startswith("/"):
        return [chdir], True
    cwds, sure = at.where()
    return ([f"{cwd}/{chdir}" for cwd in cwds] if chdir else cwds), sure


def _interpreter(code: interpreted.Code, program: str, at: _At) -> list[Ref]:
    """The code an interpreter runs: its files (read with its own options, scanners/interpreted.py),
    a file it reads as input, a shell's command string, the code it reads from a here-document, a
    here-string, a descriptor or a pipe, and what posture can only say."""
    folder = _folder(at, code.chdir)
    found = [r for word in code.files for r in _code_file(word, code, folder, program, at)]
    inputs = [p for p in map(_abs, _inputs(at.command)) if p]
    found += [_ref(SOURCED, p) for p in inputs]
    if code.inline is not None and interpreted.is_shell(program):
        dialects = shell_read.dialects(program)
        found += [r for inline in at.variants(code.inline) for r in _inner_shell(inline, at, dialects, reread=False)]
    elif code.stdin:
        found += [] if inputs else _code_text(_reads(at, "0"), program, "its standard input", at)
    elif code.untraced:
        found.append(note(code.untraced))
    return found


def _reread(text: str, at: _At) -> tuple[list[str], bool]:
    """The texts a shell may read when it reads this one after its variables are expanded (eval,
    a command string, a here-document): its variables' values may hold shell syntax. And whether
    posture is sure (a positional parameter, a substitution's output, an unknown variable: not)."""
    if "$" not in text and "`" not in text:
        return [], True
    values, sure = at.state.expand(shell_read.Word(text, False, False))
    return [v for v in values if v != text], sure and bool(values)


def _inner_shell(text: str, at: _At, dialects: tuple[bool, ...] | None = None, reread: bool = True) -> list[Ref]:
    """A command string's commands, in the dialects of the shell given it (the script's own by
    default), with the script's variables, PATH and folder (a shell it starts inherits them); and,
    when the text is read after its variables are expanded (`reread`), what their values make it."""
    if at.depth >= MAX_DEPTH:
        return [note("its command strings nest more deeply than posture reads")]
    dialects = dialects or (at.bash,)
    found = shell(text, at.path(), at.depth + 1, dialects, env=at.state)
    if reread:
        variants, sure = _reread(text, at)
        found += [r for variant in variants for r in shell(variant, at.path(), at.depth + 1, dialects, env=at.state)]
        found += [] if sure else [note(f"it reads {text[:80]!r} as code after an expansion posture cannot be sure of")]
    return found


def _sourced(args: list[str], at: _At) -> list[Ref]:
    """The file `.` or `source` reads into the shell (each value its word may have): a path, a
    descriptor, a name relative to the script's folder, or a bare name, which they look for in
    PATH (bash also in its folder)."""
    word = next((a for a in args if a != "--"), None)
    if word is None:
        return []
    found = [note(f"it reads in {word[:100]!r}, a name posture cannot be sure of")] if word in at.unsure else []
    for value in at.variants(word):
        if (fd := _fd_of(value)) is not None:
            found += _code_text(_reads(at, fd), ".", value, at)
        elif "/" in value:
            paths, said = _paths(value, at)
            found += [_ref(SOURCED, p) for p in paths] + said
        elif not _bare(value):
            found.append(note(f"it reads in {value[:100]!r}, which posture cannot name"))
        else:
            found.append(_ref(SOURCED, word=value, dirs=at.path()))
            if at.bash:  # bash looks in its own folder too when PATH has no such file
                paths, said = _paths(value, at)
                found += [_ref(SOURCED, p) for p in paths] + said
    return found


def _bare_found(program: str, at: _At) -> list[Ref]:
    found = _found(program, at.path())
    unsure = at.state.path_unsure or "PATH" in at.state.unsure
    if found and "/" not in program and unsure and at.dirs is None:
        found.append(note(f"it runs {program[:100]!r} from a PATH posture cannot be sure of"))
    return found


def _runs(program: str, words: list[str], at: _At, root: str | None) -> list[Ref]:
    """What one program word makes the command run (`root`: the folder `chroot` runs it in)."""
    if root is not None:
        inside = f"{root.rstrip('/')}{program}" if program.startswith("/") else None
        return [_ref(RUN, inside)] if inside else [note(f"it runs {program[:100]!r} inside {root[:100]!r}")]
    name = program.rsplit("/", 1)[-1]
    if name in ("cd", "pushd"):
        targets = [v for w in words[1:2] for v in at.variants(w)] or [at.state.values.get("HOME", ("/root",))[0]]
        at.state.chdir(targets, not any(w in at.unsure for w in words[1:2]))
        return []
    if program in (".", "source"):
        return _sourced(words[1:], at)
    if name == "hash" and "-p" in words[1:-1]:  # `hash -p PATH NAME`: NAME runs PATH from now on
        paths, said = _paths(words[words.index("-p") + 1], at)
        return [_ref(RUN, p) for p in paths] + said
    if (fd := _fd_of(program)) is not None:
        file = _fd_file(at, fd)
        found = (
            [_ref(RUN, file)]
            if file and file.startswith("/")
            else [note(f"it runs {program!r}, which posture cannot name")]
        )
    elif "/" in program:
        paths, said = _paths(program, at)
        found = [_ref(RUN, p) for p in paths] + said
    else:
        found = _bare_found(program, at)
    code = interpreted.code(words, program)
    return found + (_interpreter(code, program, at) if code is not None else [])


def _kept(texts: list[str], at: _At) -> list[Ref]:
    """Command strings the shell keeps to run later: a trap's action, an alias's value."""
    name, rest = (texts[0], texts[1:]) if texts else ("", [])
    if name == "trap":
        rest = rest[1:] if rest[:1] == ["--"] else rest
        if len(rest) >= 2 and not rest[0].isdigit() and rest[0] not in ("-", "-p", "-l"):
            return _inner_shell(rest[0], at)
    elif name == "alias":
        return [
            r
            for w in rest
            if "=" in w and not w.startswith("-")
            for r in _inner_shell(w.split("=", 1)[1], at)  # a value in "..." was expanded where it was set
        ]
    return []


def _environment(texts: list[str], at: _At) -> list[Ref]:
    """Variables a command or script sets that make a shell or the loader run something:
    PROMPT_COMMAND (run), the prompts (their substitutions run), BASH_ENV and ENV (read in by a
    shell started), the loader's LD_PRELOAD, LD_AUDIT and LD_LIBRARY_PATH."""
    found: list[Ref] = []
    for text in texts:
        name, eq, value = text.partition("=")
        if not eq or not NAME.fullmatch(name):
            continue
        if name == "PROMPT_COMMAND":
            found += _inner_shell(value, at)
        elif name in _PROMPTS:
            found += _inner_shell(
                f": <<POSTURE_PROMPT\n{value}\nPOSTURE_PROMPT\n", at, reread=False
            )  # expanded, not run
        elif name in _STARTUP:
            found += _sourced([value], at)
        elif name in _LOADER:
            found += _loader(name, value, at)
    return found


def _loader(name: str, value: str, at: _At) -> list[Ref]:
    """The libraries LD_PRELOAD and LD_AUDIT load, and the folders LD_LIBRARY_PATH searches (its
    variables replaced by their values); a relative or unknown one is said."""
    values, sure = at.state.expand(shell_read.Word(value, not re.search(r"[$`]", value), False))
    found = [] if sure and values else [note(f"{name} holds {value[:100]!r}, which posture cannot be sure of")]
    for item in (i for v in values for i in re.split(r"[\s:]+", v) if i):
        if not item.startswith("/"):
            found.append(note(f"{name} names {item[:100]!r}, relative to a folder posture does not know"))
        elif name == "LD_LIBRARY_PATH":
            found += [_ref(FOLDER, p) for p in [_abs(item)] if p]
        else:
            found += _found(item, TRUSTED_LIB_DIRS)
    return found


def _launched(texts: list[str]) -> tuple[str | None, tuple[str, ...] | None, tuple[str, ...] | None]:
    """What a command's launchers change for it: the folder `chroot` runs it in, its own PATH
    (`PATH=x cmd`, `env PATH=x cmd`: the values as written) and its own folder (`env -C dir`)."""
    root, path, cwd, env = None, None, None, False
    for i, text in enumerate(texts):
        base = text.rsplit("/", 1)[-1]
        if base == "chroot":
            root = next((t for t in texts[i + 1 :] if not t.startswith("-")), None)
        env = env or base == "env"
        if env and text in ("-C", "--chdir") and i + 1 < len(texts):
            cwd = (texts[i + 1],)
        elif env and text.startswith(("--chdir=", "-C")) and len(text) > 2:
            cwd = (text.split("=", 1)[1] if text.startswith("--") else text[2:],)
        if text.startswith("PATH="):
            path = (*(path or ()), text[5:])
    return root, path, cwd


def _own_path(path: tuple[str, ...] | None, at: _At) -> tuple[tuple[str, ...] | None, list[Ref]]:
    """A command's own PATH (`PATH=x cmd`): its folders, and a note when posture cannot be sure of them."""
    if path is None:
        return None, []
    folders, known = [], True
    for value in path:
        expanded, sure = at.state.expand(shell_read.Word(value, not re.search(r"[$`]", value), False))
        known = known and sure and bool(expanded)
        for entry in (e for v in expanded for e in v.split(":")):
            folders += [entry] if entry.startswith("/") else []
            known = known and entry.startswith("/")
    return tuple(dict.fromkeys(folders)), [] if known else [note("it runs with a PATH posture cannot be sure of")]


def _own_words(texts: list[str]) -> list[str]:
    """The words from the shell's own command on: assignments, `command` and `builtin` (and their
    options) before it taken off (`X=1 trap S EXIT` keeps S as a trap does)."""
    i = 0
    while i < len(texts):
        if ASSIGNMENT.match(texts[i]):
            i += 1
        elif texts[i] in ("command", "builtin"):
            i += 1
            while i < len(texts) and texts[i].startswith("-"):
                i += 1
        else:
            break
    return texts[i:]


_READ_LAUNCHERS = frozenset({"start-stop-daemon", "su", "runuser", "systemd-run", "doas"})


def _simple(at: _At) -> list[Ref]:
    """What one simple command runs: its program (each value a `$NAME` program may have), the
    command strings it carries (`eval S`, `su -c S`, `find -exec ...`, `env -S S`) or keeps (`trap`,
    `alias`, PROMPT_COMMAND), and what posture cannot be sure of."""
    words = at.command.words
    texts = [w.text for w in words]
    if at.command.loop:
        at.state.loop(texts[0].partition("=")[0])
    found = _held(words, at)
    at.state.assign(words)
    at.state.open_fds(at.command)
    found += [r for inner in _inner(texts, substitutions=False, interpreters=False) for r in _inner_shell(inner, at)]
    found += _kept(_own_words(texts), at) + _environment(texts, at)
    placed = program_at(texts, keywords=False)
    program = [text for _k, text in placed]
    if not program and any(t.rsplit("/", 1)[-1] == "xargs" for t in texts):  # `xargs env`: the program is xargs's input
        found.append(note("it runs a program xargs reads from its input, which posture cannot name"))
    start = placed[0][0] if placed else len(texts)  # the launchers before it, as written
    if program:  # its words as written (a value attached to its option, `--exec=/x`, as that value)
        own = tuple(words[k] if words[k].text == text else replace(words[k], text=text) for k, text in placed)
        found += _command((*words[:start], *own), start, at)
    # the launchers whose words posture reads are looked up themselves too (a copy shadowing one),
    # whether or not they run anything here (start-stop-daemon --stop)
    found += [r for w in texts[:start] if w.rsplit("/", 1)[-1] in _READ_LAUNCHERS for r in _bare_found(w, at)]
    at.state.follow(program or texts)
    return found


def _held(words: tuple[shell_read.Word, ...], at: _At) -> list[Ref]:
    """Shell code bash may run from a variable's value or a name it evaluates (an array subscript
    `a[$(cmd)]` in arithmetic, `${x@P}`, `printf -v`, `[[ -v ]]`): said, as posture does not
    follow where such a value is used."""
    held = [w.text for w in words if ("$(" in w.text or "`" in w.text) and w.literal]
    if not held or not at.bash:
        return []
    first = words[0].text if words else ""
    if ASSIGNMENT.match(first) or first in _SUBSCRIPTED:
        return [note(f"it keeps shell code in {held[0][:80]!r}, which bash may run where it is used")]
    return []


def _command(words: tuple[shell_read.Word, ...], first: int, at: _At) -> list[Ref]:
    """A command's program (after its launchers, from word `first`) and what it is given."""
    texts = [w.text for w in words]
    argv, unsure, values = [], set(), []
    for word in words[first + 1 :]:
        found_values, sure = at.state.expand(word)
        argv.append(found_values[0] if found_values else word.text)
        unsure |= set() if sure else {argv[-1]}
        values.append((argv[-1], tuple(found_values) or (word.text,)))
    root, path, cwd = _launched(texts[:first])
    dirs, found = _own_path(path, at)
    at = replace(at, unsure=frozenset(unsure), values=tuple(values), dirs=dirs, cwds=cwd)
    names, sure = at.state.expand(words[first])
    if not sure:
        found.append(note(f"it runs {words[first].text[:100]!r}, a program posture cannot be sure of "
                          "(what an expansion holds or a command prints)"))  # fmt: skip
    own = all(t in _OWN_RUNNERS or t.startswith("-") or ASSIGNMENT.match(t) for t in texts[:first])
    for name in names[:MAX_VALUES]:
        if own and name in SPECIAL_BUILTINS:
            continue  # the shell's own command, run before any PATH search (a launcher would look it up)
        found += _runs(name, [name, *argv], at, root)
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


def _script(text: str, bash: bool, state: Shell, depth: int, into: list[Ref]) -> None:
    """One dialect's reading of a text, every finding added to `into` as it is made."""
    charge(len(text))
    state.shadowed = state.shadowed or bool(_SHADOW.search(text))
    script = shell_read.parse(text, bash)
    if script.cut:
        into.append(note("its commands nest more deeply than posture reads"))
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
    env: Shell | None = None,
) -> list[Ref]:
    """What a shell command line, or a whole script, runs, read as the shell reads it: every
    simple command's program, the files of code an interpreter (or `.`) is given, the code a shell
    reads from a command string, a here-document, a here-string, a descriptor or a pipe, every
    substitution's commands, and a note for whatever posture cannot be sure of. `dialects`:
    bash's (True) and/or dash's (False); by default both, as posture cannot know which shell runs
    it. `stdin`: what its commands read as standard input (cron's `%` lines). `env`: the script
    that starts this shell, whose variables, PATH and folder it inherits."""
    found: list[Ref] = []
    with fallback_budget(len(text)):
        try:
            for bash in dialects:
                state = env.copy() if env is not None else Shell(dirs)
                if env is not None and dirs != env.dirs:  # a command's own PATH (`PATH=x sh -c ...`)
                    state.base, state.paths = dirs, []
                if stdin is not None:
                    state.fds["0"] = (stdin,)
                _script(text, bash, state, depth, found)
        except Spent:
            if depth:
                raise  # the entry's own reading (depth 0) stops and says so, keeping what it found
            found.append(note("it holds more than posture reads: it was read in part"))
    return list(dict.fromkeys(found))

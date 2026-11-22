"""What code an interpreter serving a socket runs, read from its argument list the way the
interpreter itself reads it (src/posture/scanners/provenance.py).

Only the interpreters' own documented command lines are known here: which options take a value,
which take a file of code (`node -r`, `php -f`), and which run code that is no file (`python -c`,
`python -m`, `perl -e`). The first other word is the script. No name of any program, script or
package is known. The interpreter is the program the kernel runs (its exe), never the name the
process gives itself.

A process may rewrite its own command line: what is judged is what it says it runs. Code that
cannot be named this way (inline code, a module, standard input, a cut line) is said, not passed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_CODE_FILES = 8  # files of code one command line names (its script and options like `node -r`)
SHELLS = re.compile(r"(?:ba|da|z|k|c|tc|mk|a|rba|rk)?sh")  # rbash and rksh are bash and ksh; busybox ash


@dataclass(frozen=True)
class Grammar:
    values: str = ""  # short options whose value is no code (attached, or the next word)
    attached: str = ""  # short options whose value, if any, is the rest of the word (`perl -i.bak`)
    attached_modules: str = (
        ""  # of those, the ones whose `:Name` value is a module it finds by searching (`perl -d:Mod`)
    )
    digits: str = ""  # short options whose value, if any, is the digits that follow (`perl -l0`, then more options)
    files: str = ""  # short options whose value is a file of code it runs
    modules: str = ""  # short options whose value is a file of code when it is a path (`./x`), else a module name
    script: str = ""  # short options whose value is the script itself (`php -f file`)
    inline: str = ""  # short options after which it runs code that is no file
    inline_operand: bool = (
        False  # that code is its first operand, after all its options (`sh -ec CODE`), not the next word
    )
    stdin: str = ""  # short options that make it read its code from standard input (`sh -s`)
    search: str = ""  # short options that make it look for the script in its own PATH (`perl -S`)
    folders: str = ""  # short options whose value is a folder it finds modules in (`perl -I`): code from there
    chdir: str = ""  # short options whose value is the folder it changes to before it finds its script (`ruby -C`)
    serve: str = ""  # short options that make it a web server for the code of a folder (`php -S addr`)
    docroot: str = ""  # short options whose value is that folder (`php -t dir`)
    ini: str = ""  # short options whose value is a setting (`php -d key=value`)
    ini_files: str = ""  # short options whose value is a settings file (`php -c`)
    long_values: frozenset[str] = field(default_factory=frozenset)
    long_files: frozenset[str] = field(default_factory=frozenset)
    long_modules: frozenset[str] = field(default_factory=frozenset)
    long_inline: frozenset[str] = field(default_factory=frozenset)
    plus: bool = False  # options may also start with + (the shells' `+o name`)

    def takes_value(self, letter: str) -> bool:
        return letter in (self.values + self.files + self.modules + self.script + self.folders + self.chdir
                          + self.serve + self.docroot + self.ini + self.ini_files)  # fmt: skip


_NODE_VALUES = frozenset({
    "--allow-fs-read", "--allow-fs-write", "--build-snapshot-config", "--conditions", "--cpu-prof-dir",
    "--cpu-prof-interval", "--cpu-prof-name", "--diagnostic-dir", "--disable-proto", "--disable-warning",
    "--dns-result-order", "--env-file", "--env-file-if-exists", "--experimental-config-file",
    "--experimental-default-type", "--experimental-sea-config", "--experimental-test-isolation", "--heap-prof-dir",
    "--heap-prof-interval", "--heap-prof-name", "--heapsnapshot-near-heap-limit", "--heapsnapshot-signal",
    "--icu-data-dir", "--input-type", "--inspect-port", "--debug-port", "--inspect-publish-uid", "--localstorage-file",
    "--max-http-header-size", "--max-old-space-size-percentage", "--network-family-autoselection-attempt-timeout",
    "--openssl-config", "--redirect-warnings", "--report-dir", "--report-directory", "--report-filename",
    "--report-signal", "--run", "--secure-heap", "--secure-heap-min", "--snapshot-blob", "--stack-trace-limit",
    "--test-concurrency", "--test-coverage-branches", "--test-coverage-exclude", "--test-coverage-functions",
    "--test-coverage-include", "--test-coverage-lines", "--test-name-pattern", "--test-reporter",
    "--test-reporter-destination", "--test-shard", "--test-skip-pattern", "--test-timeout", "--title",
    "--tls-cipher-list", "--tls-keylog", "--trace-event-categories", "--trace-event-file-pattern",
    "--trace-require-module", "--unhandled-rejections", "--use-largepages", "--v8-pool-size", "--watch-kill-signal",
    "--watch-path",
})  # fmt: skip

GRAMMARS = (
    (re.compile(r"python[0-9.]*|pypy[0-9.]*"),
     Grammar(values="WX", inline="cm", long_values=frozenset({"--check-hash-based-pycs"}))),
    (re.compile(r"perl[0-9.]*"),
     Grammar(modules="Mm", folders="I", attached="iFxdDCV", attached_modules="d", digits="0l", inline="eE",
             search="S")),
    (re.compile(r"ruby[0-9.]*"),
     Grammar(values="E", chdir="C", folders="I", attached="ixWKF", digits="0T", modules="r", inline="e", search="S",
             long_values=frozenset({"--encoding", "--external-encoding", "--internal-encoding", "--dump", "--enable",
                                    "--disable"}))),
    (re.compile(r"node(?:js)?"),
     Grammar(values="C", modules="r", inline="ep", long_values=_NODE_VALUES,
             long_modules=frozenset({"--require", "--import", "--loader", "--experimental-loader"}),
             long_inline=frozenset({"--eval", "--print"}))),
    (re.compile(r"php[0-9.]*"),
     Grammar(serve="S", docroot="t", ini="d", ini_files="c", files="zF", script="f", inline="rBRE",
             long_values=frozenset({"--rf", "--rc", "--re", "--rz", "--ri"}))),
    (re.compile(r"lua[0-9.]*"), Grammar(values="l", inline="e")),
    (SHELLS,
     Grammar(values="oO", inline="c", inline_operand=True, stdin="s", long_files=frozenset({"--rcfile", "--init-file"}),
             long_values=frozenset({"--emulate"}), plus=True)),
)  # fmt: skip


# php settings that load code (php.ini directives): said when a command line sets them
_CODE_SETTINGS = ("auto_prepend_file", "auto_append_file", "extension", "zend_extension", "extension_dir")


def grammar(program: str) -> Grammar | None:
    """The command line grammar of the interpreter this program is (by its file name), or None."""
    name = program.rsplit("/", 1)[-1]
    return next((g for pattern, g in GRAMMARS if pattern.fullmatch(name)), None)


def is_shell(program: str) -> bool:
    """Whether the program is a shell (its code is shell code posture reads)."""
    return bool(SHELLS.fullmatch(program.rsplit("/", 1)[-1]))


@dataclass(frozen=True)
class Code:
    files: tuple[str, ...]  # the words naming the files of code it runs, as given (the script last)
    script: str | None  # the script among them, or None
    searched: bool = False  # the script is looked for in PATH (`perl -S`), not in the process's folder
    untraced: str | None = None  # why some code it runs is no file posture can name
    stdin: bool = False  # it reads its code from its standard input (no script, `-`, `sh -s`)
    inline: str | None = None  # the code its command line gives it (`sh -c CODE`, `python -c CODE`)
    chdir: str | None = None  # the folder it changes to before it finds its script (`ruby -C dir`), as given


@dataclass
class _Reading:
    """One argument list as the interpreter reads it, and what it was found to run so far."""

    g: Grammar
    argv: list[str]
    files: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    searched: bool = False
    stdin: bool = False
    served: bool = False
    chdir: str | None = None
    inline: str | None = None  # why it runs code that is no file, once an option says so
    code_word: int | None = None  # where that code is (an index in argv)
    script: bool = False  # an option named the script itself (`php -f`)


def _path(value: str) -> bool:
    """A module option's value that is a file, not a name the interpreter resolves itself."""
    return value.startswith(("/", "./", "../"))


def _value(letter: str, value: str, r: _Reading) -> None:
    """What one option's value makes it run: a file of code, or code posture can only say."""
    g = r.g
    if letter in g.files or (letter in g.modules and _path(value)):
        r.files.append(value)
    elif letter in g.modules:
        r.notes.append(f"it loads {value[:100]!r}, which it finds by searching (-{letter})")
    elif letter in g.folders:
        r.notes.append(f"it finds its modules in {value[:100]!r} too (-{letter})")
    elif letter in g.chdir:
        r.chdir = value
    elif letter in g.serve:
        r.served = True
        r.notes.append(f"it serves the code of a folder as a web server (-{letter})")
    elif letter in g.docroot:
        r.notes.append(f"it serves the code in {value[:100]!r} (-{letter})")
    elif letter in g.ini_files:
        r.notes.append(f"its settings, which can load code, come from {value[:100]!r} (-{letter})")
    elif letter in g.ini and value.split("=", 1)[0].strip().lower() in _CODE_SETTINGS:
        r.notes.append(f"its command line sets {value.split('=', 1)[0][:60]!r}, which loads code (-{letter})")


def _letter(letter: str, rest: str, r: _Reading, i: int) -> int | None:
    """One short option of a word of them: the next word's index when it ends the word, else None."""
    g = r.g
    if letter in g.inline:
        r.inline = f"runs code that is no file (-{letter})"
        r.code_word = None if g.inline_operand else i + 1
        return None if g.inline_operand else i + 2
    if letter in g.stdin:
        r.stdin = True
        return i + 1
    if letter in g.search:
        r.searched = True
        r.notes.append(f"it looks for its script in its own PATH (-{letter})")
    if letter in g.attached:
        if letter in g.attached_modules and ":" in rest:
            r.notes.append(f"it loads {rest[:100]!r}, a module it finds by searching (-{letter})")
        return i + 1
    if g.takes_value(letter):
        value, after = (rest, i + 1) if rest else (r.argv[i + 1] if i + 1 < len(r.argv) else "", i + 2)
        if letter in g.script:
            r.files.append(value)
            r.script = True
        else:
            _value(letter, value, r)
        return after
    return None


def _short(r: _Reading, i: int) -> int:
    """One word of short options (`-uW ignore`): the index of the next word to read."""
    letters, j = r.argv[i][1:], 0
    while j < len(letters):
        letter, rest = letters[j], letters[j + 1 :]
        if letter in r.g.digits:
            j += 1 + len(rest) - len(rest.lstrip("0123456789xX"))
            continue
        after = _letter(letter, rest, r, i)
        if after is not None:
            return after
        j += 1
    return i + 1


def _long(r: _Reading, i: int) -> int:
    """One long option (`--require x`, `--eval=code`): the index of the next word to read."""
    g, (name, eq, value) = r.g, r.argv[i].partition("=")
    if name in g.long_inline:
        r.inline, r.code_word = f"runs code that is no file ({name})", None if eq else i + 1
        return len(r.argv)
    if (name in g.long_values or name in g.long_files or name in g.long_modules) and not eq:
        value, i = (r.argv[i + 1] if i + 1 < len(r.argv) else ""), i + 1
    if value and (name in g.long_files or (name in g.long_modules and _path(value))):
        r.files.append(value)
    elif name in g.long_modules:
        r.notes.append(f"it loads {value[:100]!r}, which it finds by searching ({name})")
    return i + 1


def _options(r: _Reading) -> int:
    """Its options, read in order: the index of its first operand (its script, or its code)."""
    i, g = 1, r.g
    while i < len(r.argv) and not r.script and not r.stdin and (r.inline is None or g.inline_operand):
        word = r.argv[i]
        if word == "--":
            return i + 1
        if not (word.startswith(("-", "+") if g.plus else "-") and len(word) > 1):
            break
        if any(c.isspace() for c in word):
            r.notes.append(f"an option word holds a blank ({word[:60]!r}): posture cannot be sure what it does")
        i = _long(r, i) if word.startswith("--") and len(word) > 2 else _short(r, i)
    return i


def code(argv: list[str], program: str, cut: bool = False) -> Code | None:
    """The code this interpreter's argument list makes it run, or None when the program is none.
    A long option the grammar does not know is taken to take no value (the interpreters refuse
    options they do not know, so only one of their own can be met). Code an option loads by search,
    or its settings load, is said (`untraced`), as is an option word holding a blank (perl reads
    further switches after one)."""
    g = grammar(program)
    if g is None:
        return None
    r = _Reading(g, argv)
    i = _options(r)
    note = r.notes[0] if r.notes else None
    found = tuple(r.files)
    if r.script:
        return Code(found, found[-1], r.searched, note, chdir=r.chdir)
    if r.inline is not None:
        where = i if g.inline_operand else r.code_word
        inline = argv[where] if where is not None and where < len(argv) else None
        return Code(found, None, r.searched, r.inline, inline=inline, chdir=r.chdir)
    if r.stdin or (i < len(argv) and argv[i] == "-"):
        return Code(found, None, r.searched, "it reads its code from standard input", stdin=True, chdir=r.chdir)
    if i >= len(argv):
        if cut:
            return Code(found, None, r.searched, "its command line was cut before its script", chdir=r.chdir)
        if r.served:
            return Code(found, None, r.searched, note, chdir=r.chdir)
        return Code(found, None, r.searched, "its command line names no script", stdin=True, chdir=r.chdir)
    return Code((*found, argv[i]), argv[i], r.searched, note, chdir=r.chdir)

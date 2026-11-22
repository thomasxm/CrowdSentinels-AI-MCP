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


@dataclass(frozen=True)
class Grammar:
    values: str = ""  # short options whose value is no code (attached, or the next word)
    attached: str = ""  # short options whose value, if any, is the rest of the word (`perl -i.bak`)
    digits: str = ""  # short options whose value, if any, is the digits that follow (`perl -l0`, then more options)
    files: str = ""  # short options whose value is a file of code it runs
    modules: str = ""  # short options whose value is a file of code when it is a path (`./x`), else a module name
    script: str = ""  # short options whose value is the script itself (`php -f file`)
    inline: str = ""  # short options after which it runs code that is no file
    search: str = ""  # short options that make it look for the script in its own PATH (`perl -S`)
    folders: str = ""  # short options whose value is a folder it finds modules in (`perl -I`): code from there
    ini: str = ""  # short options whose value is a setting (`php -d key=value`)
    ini_files: str = ""  # short options whose value is a settings file (`php -c`)
    long_values: frozenset[str] = field(default_factory=frozenset)
    long_files: frozenset[str] = field(default_factory=frozenset)
    long_modules: frozenset[str] = field(default_factory=frozenset)
    long_inline: frozenset[str] = field(default_factory=frozenset)
    plus: bool = False  # options may also start with + (the shells' `+o name`)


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
     Grammar(modules="Mm", folders="I", attached="iFxdDCV", digits="0l", inline="eE", search="S")),
    (re.compile(r"ruby[0-9.]*"),
     Grammar(values="CE", folders="I", attached="ixWKF", digits="0T", modules="r", inline="e", search="S",
             long_values=frozenset({"--encoding", "--external-encoding", "--internal-encoding", "--dump", "--enable",
                                    "--disable"}))),
    (re.compile(r"node(?:js)?"),
     Grammar(values="C", modules="r", inline="ep", long_values=_NODE_VALUES,
             long_modules=frozenset({"--require", "--import", "--loader", "--experimental-loader"}),
             long_inline=frozenset({"--eval", "--print"}))),
    (re.compile(r"php[0-9.]*"),
     Grammar(values="St", ini="d", ini_files="c", files="zF", script="f", inline="rBRE",
             long_values=frozenset({"--rf", "--rc", "--re", "--rz", "--ri"}))),
    (re.compile(r"lua[0-9.]*"), Grammar(values="l", inline="e")),
    (re.compile(r"(?:ba|da|z|k|c|tc|mk)?sh"),
     Grammar(values="oO", inline="cs", long_files=frozenset({"--rcfile", "--init-file"}),
             long_values=frozenset({"--emulate"}), plus=True)),
)  # fmt: skip


# php settings that load code (php.ini directives): said when a command line sets them
_CODE_SETTINGS = ("auto_prepend_file", "auto_append_file", "extension", "zend_extension", "extension_dir")


def grammar(program: str) -> Grammar | None:
    """The command line grammar of the interpreter this program is (by its file name), or None."""
    name = program.rsplit("/", 1)[-1]
    return next((g for pattern, g in GRAMMARS if pattern.fullmatch(name)), None)


@dataclass(frozen=True)
class Code:
    files: tuple[str, ...]  # the words naming the files of code it runs, as given (the script last)
    script: str | None  # the script among them, or None
    searched: bool = False  # the script is looked for in PATH (`perl -S`), not in the process's folder
    untraced: str | None = None  # why some code it runs is no file posture can name


def _path(value: str) -> bool:
    """A module option's value that is a file, not a name the interpreter resolves itself."""
    return value.startswith(("/", "./", "../"))


def _value(letter: str, value: str, g: Grammar, found: list[str], notes: list[str]) -> None:
    """What one option's value makes it run: a file of code, or code posture can only say."""
    if letter in g.files or (letter in g.modules and _path(value)):
        found.append(value)
    elif letter in g.modules:
        notes.append(f"it loads {value[:100]!r}, which it finds by searching (-{letter})")
    elif letter in g.folders:
        notes.append(f"it finds its modules in {value[:100]!r} too (-{letter})")
    elif letter in g.ini_files:
        notes.append(f"its settings, which can load code, come from {value[:100]!r} (-{letter})")
    elif letter in g.ini and value.split("=", 1)[0].strip().lower() in _CODE_SETTINGS:
        notes.append(f"its command line sets {value.split('=', 1)[0][:60]!r}, which loads code (-{letter})")


def _short(  # noqa: PLR0913 - one parser's state
    word: str, g: Grammar, argv: list[str], i: int, found: list[str], notes: list[str]
) -> tuple[int, str | None, bool]:
    """One word of short options (`-uW ignore`): (the next word's index, what ends the options,
    whether it looks for its script in its own PATH)."""
    letters, j, searched = word[1:], 0, False
    while j < len(letters):
        letter, rest = letters[j], letters[j + 1 :]
        if letter in g.inline:
            return i + 1, f"runs code that is no file (-{letter})", searched
        if letter in g.search:
            searched = True
            notes.append(f"it looks for its script in its own PATH (-{letter})")
        if letter in g.attached:
            return i + 1, None, searched
        if letter in g.digits:
            j += 1 + len(rest) - len(rest.lstrip("0123456789xX"))
            continue
        if letter in g.values + g.files + g.modules + g.script + g.folders + g.ini + g.ini_files:
            value, i = (rest, i + 1) if rest else (argv[i + 1] if i + 1 < len(argv) else "", i + 2)
            if letter in g.script:
                found.append(value)
                return i, "script", searched
            _value(letter, value, g, found, notes)
            return i, None, searched
        j += 1
    return i + 1, None, searched


def code(argv: list[str], program: str, cut: bool = False) -> Code | None:
    """The code this interpreter's argument list makes it run, or None when the program is none.
    A long option the grammar does not know is taken to take no value (the interpreters refuse
    options they do not know, so only one of their own can be met). Code an option loads by search,
    or its settings load, is said (`untraced`), as is an option word holding a blank (perl reads
    further switches after one)."""
    g = grammar(program)
    if g is None:
        return None
    found: list[str] = []
    notes: list[str] = []
    searched, i = False, 1
    while i < len(argv):
        word = argv[i]
        if word == "--":
            i += 1
            break
        if word.startswith(("-", "+") if g.plus else "-") and len(word) > 1 and any(c.isspace() for c in word):
            notes.append(f"an option word holds a blank ({word[:60]!r}): posture cannot be sure what it does")
        if word.startswith("--") and len(word) > 2:
            name, eq, value = word.partition("=")
            if name in g.long_inline:
                return Code(tuple(found), None, searched, f"runs code that is no file ({name})")
            if (name in g.long_values or name in g.long_files or name in g.long_modules) and not eq:
                value, i = (argv[i + 1] if i + 1 < len(argv) else ""), i + 1
            if value and (name in g.long_files or (name in g.long_modules and _path(value))):
                found.append(value)
            elif name in g.long_modules:
                notes.append(f"it loads {value[:100]!r}, which it finds by searching ({name})")
            i += 1
            continue
        if (word.startswith("-") or (g.plus and word.startswith("+"))) and len(word) > 1:
            i, ended, more = _short(word, g, argv, i, found, notes)
            searched |= more
            if ended == "script":
                return Code(tuple(found), found[-1], searched, notes[0] if notes else None)
            if ended:
                return Code(tuple(found), None, searched, ended)
            continue
        break
    if i >= len(argv):
        why = "its command line was cut before its script" if cut else "its command line names no script"
        return Code(tuple(found), None, searched, why)
    if argv[i] == "-":
        return Code(tuple(found), None, searched, "it reads its code from standard input")
    return Code((*found, argv[i]), argv[i], searched, notes[0] if notes else None)

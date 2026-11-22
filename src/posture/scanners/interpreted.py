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
    search: str = ""  # short options that make it look for the script in PATH (`perl -S`)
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
    (re.compile(r"perl[0-9.]*"), Grammar(values="IMm", attached="iFxdDCV", digits="0l", inline="eE", search="S")),
    (re.compile(r"ruby[0-9.]*"),
     Grammar(values="CEI", attached="ixWKF", digits="0T", modules="r", inline="e", search="S",
             long_values=frozenset({"--encoding", "--external-encoding", "--internal-encoding", "--dump"}))),
    (re.compile(r"node(?:js)?"),
     Grammar(values="C", modules="r", inline="ep", long_values=_NODE_VALUES,
             long_modules=frozenset({"--require", "--import", "--loader", "--experimental-loader"}),
             long_inline=frozenset({"--eval", "--print"}))),
    (re.compile(r"php[0-9.]*"),
     Grammar(values="cdSt", files="zF", script="f", inline="rBRE",
             long_values=frozenset({"--rf", "--rc", "--re", "--rz", "--ri"}))),
    (re.compile(r"lua[0-9.]*"), Grammar(values="l", inline="e")),
    (re.compile(r"(?:ba|da|z|k|c|tc|mk)?sh"),
     Grammar(values="oO", inline="cs", long_files=frozenset({"--rcfile", "--init-file"}), plus=True)),
)  # fmt: skip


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


def _short(word: str, g: Grammar, argv: list[str], i: int, found: list[str]) -> tuple[int, str | None, bool]:
    """One word of short options (`-uW ignore`): (the next word's index, what ends the options, PATH search)."""
    letters, j, searched = word[1:], 0, False
    while j < len(letters):
        letter, rest = letters[j], letters[j + 1 :]
        if letter in g.inline:
            return i + 1, f"runs code that is no file (-{letter})", searched
        searched |= letter in g.search
        if letter in g.attached:
            return i + 1, None, searched
        if letter in g.digits:
            j += 1 + len(rest) - len(rest.lstrip("0123456789xX"))
            continue
        if letter in g.values + g.files + g.modules + g.script:
            value, i = (rest, i + 1) if rest else (argv[i + 1] if i + 1 < len(argv) else "", i + 2)
            if letter in g.script:
                found.append(value)
                return i, "script", searched
            if letter in g.files or (letter in g.modules and _path(value)):
                found.append(value)
            return i, None, searched
        j += 1
    return i + 1, None, searched


def code(argv: list[str], program: str, cut: bool = False) -> Code | None:
    """The code this interpreter's argument list makes it run, or None when the program is none.
    A long option the grammar does not know is taken to take no value (the interpreters refuse
    options they do not know, so only one of their own can be met)."""
    g = grammar(program)
    if g is None:
        return None
    found: list[str] = []
    searched, i = False, 1
    while i < len(argv):
        word = argv[i]
        if word == "--":
            i += 1
            break
        if word.startswith("--") and len(word) > 2:
            name, eq, value = word.partition("=")
            if name in g.long_inline:
                return Code(tuple(found), None, searched, f"runs code that is no file ({name})")
            if (name in g.long_values or name in g.long_files or name in g.long_modules) and not eq:
                value, i = (argv[i + 1] if i + 1 < len(argv) else ""), i + 1
            found += [value] if value and (name in g.long_files or (name in g.long_modules and _path(value))) else []
            i += 1
            continue
        if (word.startswith("-") or (g.plus and word.startswith("+"))) and len(word) > 1:
            i, ended, more = _short(word, g, argv, i, found)
            searched |= more
            if ended == "script":
                return Code(tuple(found), found[-1], searched)
            if ended:
                return Code(tuple(found), None, searched, ended)
            continue
        break
    if i >= len(argv):
        why = "its command line was cut before its script" if cut else "its command line names no script"
        return Code(tuple(found), None, searched, why)
    if argv[i] == "-":
        return Code(tuple(found), None, searched, "it reads its code from standard input")
    return Code((*found, argv[i]), argv[i], searched)

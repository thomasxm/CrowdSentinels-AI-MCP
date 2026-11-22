"""systemd's own text read the way systemd reads it (systemd 256: src/basic/extract-word.c,
src/basic/escape.c, src/shared/specifier.c), never as shell:
- a tmpfiles.d line (src/tmpfiles/tmpfiles.c parse_line): six fields with quotes removed and C
  escapes decoded, then the rest of the line as the argument, as written (quotes kept), its
  escapes decoded and its specifiers expanded unless the type has `~` (base64). A line systemd
  refuses (a bad escape, an unclosed quote, a specifier not in its table) writes nothing. Checked
  against systemd-tmpfiles itself (tests/posture/test_tmpfiles_read.py);
- a unit's Exec= value (src/core/load-fragment.c config_parse_exec): words with quotes removed,
  C escapes decoded and an escaped blank kept, `$$` for `$`, a lone `;` between commands.
"""

from __future__ import annotations

import re

_C_ESCAPES = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", '"': '"',
              "'": "'", "s": " "}  # fmt: skip
_C_NUMBERS = re.compile(r"x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|([0-7]{3})")
_TMPFILES_BLANKS = " \t\n\r"
_SPECIFIER_MAX = 4095  # PATH_MAX - 1: a longer expansion is refused (specifier_printf)


def _specifiers(text: str) -> tuple[str, bool] | None:
    """systemd's specifier_printf for tmpfiles.d: `%%` is `%`; a specifier (a letter or digit) is a
    value the host fills in, which may be empty (%W and %B are on hosts whose os-release lacks
    them): it is taken out, and the text is said to hold one (True). systemd 256 refuses one not in
    its table, other versions know more: posture takes every one (it never misses a write)."""
    out, at, hosted = [], 0, False
    while (percent := text.find("%", at)) >= 0 and percent + 1 < len(text):
        out.append(text[at:percent])
        nxt = text[percent + 1]
        if nxt.isascii() and nxt.isalnum():
            hosted = True
        else:
            out.append("%" if nxt == "%" else "%" + nxt)
        at = percent + 2
    found = "".join([*out, text[at:]])
    return (found, hosted) if len(found) <= _SPECIFIER_MAX else None


def _cunescape_one(text: str, at: int) -> tuple[str, int] | None:
    """systemd's cunescape_one (src/basic/escape.c) of the escape after a backslash at `at - 1`:
    (the character, where the text goes on), or None for an escape it refuses (NUL among them)."""
    if text[at : at + 1] in _C_ESCAPES and at < len(text):
        return _C_ESCAPES[text[at]], at + 1
    match = _C_NUMBERS.match(text, at)
    if match is None:
        return None
    value = int(match[1] or match[2] or match[3], 16) if match[4] is None else int(match[4], 8)
    if value == 0 or value > (0xFF if match[1] or match[4] else 0x10FFFF) or 0xD800 <= value <= 0xDFFF:
        return None
    return chr(value), match.end()


def _cunescape(text: str) -> str | None:
    """systemd's cunescape: every escape decoded, or None when one is refused."""
    out, at = [], 0
    while (slash := text.find("\\", at)) >= 0:
        out.append(text[at:slash])
        got = _cunescape_one(text, slash + 1)
        if got is None:
            return None
        out.append(got[0])
        at = got[1]
    return "".join([*out, text[at:]])


def _tmpfiles_word(line: str, at: int, separators: bool = False) -> tuple[str | None, int] | None:
    """systemd's extract_first_word with EXTRACT_UNQUOTE | EXTRACT_CUNESCAPE (src/basic/extract-word.c):
    (the word or None at the end, where the line goes on after the blanks that follow), or None for a
    line it refuses (an unclosed quote, a refused escape, a backslash at the end). `separators`:
    EXTRACT_UNESCAPE_SEPARATORS too (a backslash before a blank or a backslash is that character)."""
    while at < len(line) and line[at] in _TMPFILES_BLANKS:
        at += 1
    if at >= len(line):
        return None, at
    word, quote = [], ""
    while at < len(line) and (quote or line[at] not in _TMPFILES_BLANKS):
        c = line[at]
        if c == "\\":
            got = _cunescape_one(line, at + 1)
            if got is None and separators and line[at + 1 : at + 2] and line[at + 1] in _TMPFILES_BLANKS:
                got = line[at + 1], at + 2
            if got is None:
                return None
            word.append(got[0])
            at = got[1]
            continue
        if c == quote or (not quote and c in "'\""):
            quote = "" if quote else c
        else:
            word.append(c)
        at += 1
    if quote:
        return None
    while at < len(line) and line[at] in _TMPFILES_BLANKS:
        at += 1
    return "".join(word), at


def read(line: str) -> tuple[str, str, str, bool] | None:
    """(type, path, argument) of a tmpfiles.d line as systemd-tmpfiles reads it (tmpfiles.c,
    parse_line): six fields with quotes removed and C escapes decoded, then the rest of the line,
    which is the argument as written (quotes kept); unless the type has `~` (base64) its escapes are
    decoded and its specifiers expanded (`%%` is `%`). None for a line it refuses or one with no argument."""
    fields, at = [], 0
    for _ in range(6):
        got = _tmpfiles_word(line, at)
        if got is None:
            return None
        word, at = got
        if word is None:
            break
        fields.append(word)
    argument = line[at:] if len(fields) == 6 else ""
    if len(fields) < 2 or argument in ("", "-"):
        return None
    path = _specifiers(fields[1])
    value: tuple[str, bool] | None = (argument, False)  # base64 (`~`): as written
    if "~" not in fields[0]:
        unescaped = _cunescape(argument)
        value = _specifiers(unescaped) if unescaped is not None else None
    if path is None or value is None:
        return None
    return fields[0], path[0], value[0], path[1] or value[1]


def exec_commands(value: str) -> list[tuple[list[str], bool]] | None:
    """The commands of an Exec= value, each as its words and whether systemd fills in what it runs
    (its program, or a path it is given: `$NAME`, `${NAME}` from the environment, `%i` and the
    unit's other specifiers), or None for one systemd refuses. `$$` is a `$`, `%%` a `%`."""
    commands: list[list[str]] = [[]]
    filled: list[bool] = [False]
    at = 0
    while True:
        got = _tmpfiles_word(value, at, separators=True)
        if got is None:
            return None
        word, at = got
        if word is None:
            break
        if word == ";" and value[at - 2 : at - 1] != "\\":
            commands.append([])
            filled.append(False)
            continue
        plain = word.replace("$$", "").replace("%%", "")
        program_or_path = not commands[-1] or plain.startswith("/")  # what runs, not a mere argument ($MAINPID)
        filled[-1] = filled[-1] or (program_or_path and bool(re.search(r"\$[{A-Za-z_]|%[A-Za-z0-9]", plain)))
        commands[-1].append(word.replace("$$", "$").replace("%%", "%"))
    return [(c, f) for c, f in zip(commands, filled) if c]

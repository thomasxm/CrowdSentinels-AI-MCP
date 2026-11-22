"""sshd's configuration as sshd reads it (servconf.c, misc.c, OpenBSD glob), for the triage
layer's sshd and keys families (src/posture/scanners/triage.py). The files come from a host that may
be compromised, so posture reads a plain subset exactly and reports a gap outside it (the host is
then partial: nothing retires), and every input is bounded in work: one host can neither stall nor
crash a scan. A host that can plant sshd_config can make the collector say anything; what is read
exactly is what real configurations hold."""

from __future__ import annotations

import posixpath
import re
from typing import Any


def _text(value: Any, limit: int = 200) -> str:
    return "".join(c for c in str(value or "") if c.isprintable())[:limit]


MAX_SSHD_WORK = 20_000  # directives, include patterns and included files, each counted every time it is read
MAX_INCLUDE_PATTERNS = 256  # distinct include patterns (a real configuration has one or two)
MAX_INCLUDE_DEPTH = 16  # as sshd's own limit (servconf.c SERVCONF_MAX_DEPTH)
SSHD_MAIN = ("/etc/ssh/sshd_config", "/usr/etc/ssh/sshd_config")  # SUSE: the vendor file when /etc has none
# the collector lists these folders themselves, one level deep
SSHD_DROP_INS = ("/etc/ssh/sshd_config.d", "/usr/etc/ssh/sshd_config.d")
_WHITESPACE = " \t\r\n"


def _strdelim(text: str) -> tuple[str, str] | None:
    """OpenSSH's strdelim (misc.c, split_equals): (the first word, the rest). A word may be in
    double quotes; one `=` may stand for the space. None for a quote that is not closed."""
    cut = next((i for i, c in enumerate(text) if c in _WHITESPACE + '"='), None)
    if cut is None:
        return text, ""
    if text[cut] == '"':
        text = text[:cut] + text[cut + 1 :]
        close = text.find('"', cut)
        return None if close < 0 else (text[:close], text[close + 1 :].lstrip(_WHITESPACE))
    word, rest = text[:cut], text[cut + 1 :].lstrip(_WHITESPACE)
    if text[cut] != "=" and rest.startswith("="):
        rest = rest[1:].lstrip(_WHITESPACE)
    return word, rest


def _argv_split(text: str) -> list[str] | None:
    """OpenSSH's argv_split (misc.c) with comments: words, single or double quotes removed, a
    backslash before a quote, a backslash or (unquoted) a space taken literally, any other kept; a
    word starting with `#` ends the line. None for a quote that is not closed (sshd refuses it)."""
    args, i, n = [], 0, len(text)
    while i < n:
        if text[i] in " \t":
            i += 1
            continue
        if text[i] == "#":
            break
        quote, word = "", []
        while i < n:
            c, nxt = text[i], text[i + 1] if i + 1 < n else ""
            if c == "\\" and (nxt in ("'", '"', "\\") or (not quote and nxt == " ")) and nxt:
                word.append(nxt)
                i += 1
            elif not quote and c in " \t":
                break
            elif not quote and c in "\"'":
                quote = c
            elif quote and c == quote:
                quote = ""
            else:
                word.append(c)
            i += 1
        if quote:
            return None
        args.append("".join(word))
    return args


def _directive(line: str) -> tuple[str, list[str] | None] | None:
    """(keyword, its arguments) of an sshd_config line as servconf.c splits it; arguments None for
    quotes sshd refuses; None for a blank or comment line, and for a keyword whose quote is not
    closed (sshd skips that line)."""
    first = _strdelim(line)
    if first is not None and first[0] == "":  # leading whitespace
        first = _strdelim(first[1])
    if first is None:
        return None
    keyword, rest = first
    if not keyword or keyword.startswith("#"):
        return None
    return keyword.lower(), _argv_split(rest)


# What posture reads exactly is a plain subset of sshd's syntax; anything else is a gap (the host
# is partial: nothing retires), never a guess. A host that can plant sshd_config can make the
# collector say anything, so exactness matters for real configurations, and boundedness for all.
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")  # NUL, form feed, ...: sshd cuts or glues lines
_PLAIN_PATTERN = re.compile(r"[A-Za-z0-9._/@+,:=~%*?!\[\]-]{1,1024}")  # no quote, escape or space
_UNPLAIN = object()  # a line posture does not interpret (a control character, very long)
MAX_SSHD_LINE = 8_192  # characters: longer is no plain configuration
MAX_GLOB_STEPS = 200_000  # matching every include pattern against every drop-in name, together
MAX_DROP_INS = 1_000  # files in a drop-in folder (a real host has a handful)
# Match criteria posture reads as conditional; others (invalid-user, which sshd's first pass treats
# as true, a newer one) are a gap
MATCH_CRITERIA = frozenset({"user", "group", "host", "address", "localaddress", "localport", "rdomain"})
KEYS_SETTINGS = frozenset({"authorizedkeysfile", "authorizedkeyscommand"})


CHARACTERS_PER_UNIT = 64  # a line costs one unit, and one more per this many characters
ETC_MAIN = "/etc/ssh/sshd_config"


def _glob_tokens(part: str) -> list[tuple[str, Any]] | None:
    """One path part of a plain Include pattern as OpenBSD glob reads it: ("*", None), ("?", None),
    a set ("set", (negated, [(low, high)])) or ("byte", value). A `]` first in a set is a member,
    `a-z` a range unless `]` follows the `-`, `!` negates (`^` is a plain byte), a `[` with no
    closing `]` is a plain byte. None for a character class ([:alpha:]), not modelled here."""
    raw, i = part.encode(), 0
    tokens: list[tuple[str, Any]] = []
    if b"[:" in raw:
        return None
    while i < len(raw):
        c = raw[i]
        if c == ord("*"):
            if not tokens or tokens[-1] != ("*", None):  # a run of stars is one star
                tokens.append(("*", None))
        elif c == ord("?"):
            tokens.append(("?", None))
        elif c == ord("[") and (close := raw.find(b"]", i + 2 + (raw[i + 1 : i + 2] == b"!"))) > 0:
            negate = raw[i + 1 : i + 2] == b"!"
            body, spans, j = raw[i + 1 + negate : close], [], 0
            while j < len(body):
                if j + 2 < len(body) and body[j + 1] == ord("-"):
                    spans.append((body[j], body[j + 2]))
                    j += 3
                else:
                    spans.append((body[j], body[j]))
                    j += 1
            tokens.append(("set", (negate, spans)))
            i = close
        else:
            tokens.append(("byte", c))
        i += 1
    return tokens


def _glob_match(tokens: list[tuple[str, Any]], name: bytes, steps: int) -> tuple[bool | None, int]:
    """glob.c's match(): one backtrack point (the last star). (matched, steps left); matched is
    None when the steps run out."""
    t = n = 0
    star_t, star_n = -1, 0
    while n < len(name):
        steps -= 1
        if steps < 0:
            return None, steps
        if t < len(tokens) and tokens[t][0] == "*":
            star_t, star_n, t = t, n, t + 1
        elif t < len(tokens) and _one(tokens[t], name[n]):
            t, n = t + 1, n + 1
        elif star_t < 0:
            return False, steps
        else:
            star_n += 1
            t, n = star_t + 1, star_n
    return all(kind == "*" for kind, _ in tokens[t:]), steps


def _one(token: tuple[str, Any], byte: int) -> bool:
    kind, value = token
    if kind == "?":
        return True
    if kind == "byte":
        return value == byte
    negate, spans = value
    return any(low <= byte <= high for low, high in spans) != negate


def _match_scope(args: list[str], never_all: bool) -> str | None:
    """The scope after a Match line: "all" for a plain `Match all` (unless the file was included
    from a conditional Match: sshd's SSHCFG_NEVERMATCH), "some" for criteria posture reads as
    conditional, None for anything else (`Match all ""`, invalid-user, an unknown criterion)."""
    words = [a.lower() for a in args]
    if words == ["all"]:
        return "some" if never_all else "all"
    if not words or len(words) % 2 or any(word not in MATCH_CRITERIA for word in words[0::2]):
        return None
    return "some"


class SshdConfig:
    """sshd's configuration as servconf.c reads it, within bounds: lines (and their characters),
    include patterns and included files cost MAX_SSHD_WORK, every name a pattern is matched against
    costs MAX_GLOB_STEPS, and each line is parsed once however often its file is included. Built
    once per host; `main` is the file read (None when none could be), `gaps` why it is partial."""

    def __init__(self, listed: list[tuple[str, str, str, list[str] | None]], etc_absent: bool = True) -> None:
        self.by_path = {path: lines for path, _u, _m, lines in listed}
        self.drop_ins = {folder: sorted(posixpath.basename(p) for p in self.by_path if posixpath.dirname(p) == folder)
                         for folder in SSHD_DROP_INS}  # fmt: skip
        self.values: dict[str, str] = {}
        self.every: dict[str, str] = {}  # Match all: over the global value, for every connection
        self.matched: dict[str, list[str]] = {}
        self.keys: list[tuple[str, list[str]]] = []  # AuthorizedKeys* in the files sshd reads
        self.gaps: list[str] = []
        self._gap_set: set[str] = set()
        self.work, self.steps = MAX_SSHD_WORK, MAX_GLOB_STEPS
        self.parsed: dict[str, list[Any]] = {}
        self.targets_of: dict[str, tuple[list[str], str | None]] = {}
        self.main = self._main(etc_absent)
        if self.main is not None:
            self.read(self.main, 0, "", False)

    def _main(self, etc_absent: bool) -> str | None:
        """/etc/ssh/sshd_config, or SUSE's vendor file when the collector found no /etc one. A
        main file that is there but not a regular file (a link to /dev/null, a folder: sshd then
        runs on its defaults) is a gap, as is one posture could not read."""
        if any(path.startswith(ETC_MAIN + "/") for path in self.by_path):
            self.gap(f"{ETC_MAIN} is a folder: sshd reads nothing there and runs on its defaults")
            return None
        if ETC_MAIN not in self.by_path and not etc_absent:
            self.gap(f"{ETC_MAIN} is not a regular file posture could read (a link to /dev/null?)")
            return None
        main = next((path for path in SSHD_MAIN if path in self.by_path), None)
        if main is not None and self.by_path[main] is None:
            self.gap(f"{_text(main, 80)} is not readable")
            return None
        return main

    def gap(self, message: str) -> None:
        if message not in self._gap_set:
            self._gap_set.add(message)
            self.gaps.append(message)

    def spend(self, units: int = 1) -> bool:
        self.work -= units
        if self.work < 0:
            self.gap(f"sshd's configuration and includes hold more than {MAX_SSHD_WORK} units of lines, patterns "
                     "and files: the rest was not read")  # fmt: skip
        return self.work >= 0

    def line(self, path: str, index: int) -> Any:
        """The parsed line, charged by its length the first time it is parsed."""
        cache, lines = self.parsed.setdefault(path, []), self.by_path[path] or []
        while len(cache) <= index:
            text = lines[len(cache)]
            if not self.spend(len(text) // CHARACTERS_PER_UNIT):
                return _UNPLAIN
            cache.append(_UNPLAIN if len(text) > MAX_SSHD_LINE or _CONTROL.search(text) else _directive(text))
        return cache[index]

    def read(self, path: str, depth: int, scope: str, never_all: bool) -> None:
        """scope: "" the global part, "all" a plain Match all, "some" conditional settings."""
        for index in range(len(self.by_path[path] or [])):
            if not self.spend():
                return
            parsed = self.line(path, index)
            if parsed is _UNPLAIN:
                if self.work >= 0:
                    self.gap(f"{_text(path, 80)} holds a line posture does not interpret (a control character, "
                             "or very long)")  # fmt: skip
                return
            following = self.directive(path, parsed, depth, scope, never_all) if parsed else scope
            if following is None:
                return
            scope = following

    def directive(self, path: str, parsed: Any, depth: int, scope: str, never_all: bool) -> str | None:
        key, args = parsed
        if args is None:
            self.gap(f"{_text(path, 80)} has a line with quotes sshd refuses")
        elif key == "match":
            after = _match_scope(args, never_all)
            if after is None:
                self.gap(f"{_text(path, 80)} has a Match posture does not read exactly")
            return after
        elif key == "include":
            self.include(args, depth, scope, never_all)
        elif args:
            if key in KEYS_SETTINGS:
                self.keys.append((key, args))
            value = args[0].lower()
            if scope == "some":
                self.matched.setdefault(key, []).append(value)
            else:
                (self.every if scope == "all" else self.values).setdefault(key, value)
        return scope

    def include(self, patterns: list[str], depth: int, scope: str, never_all: bool) -> None:
        if depth >= MAX_INCLUDE_DEPTH:
            self.gap(f"sshd includes nest deeper than {MAX_INCLUDE_DEPTH}: the deeper files were not read")
            return
        for pattern in patterns:
            if not self.spend():
                return
            for target in self.targets(pattern):
                if not self.spend():
                    return
                if self.by_path[target] is None:
                    self.gap(f"{_text(target, 80)} is not readable")
                else:  # a file included from a conditional Match stays conditional, whole
                    self.read(target, depth + 1, scope, never_all or scope == "some")

    def targets(self, pattern: str) -> list[str]:
        if pattern not in self.targets_of:
            if len(self.targets_of) >= MAX_INCLUDE_PATTERNS:
                self.gap(f"sshd includes more than {MAX_INCLUDE_PATTERNS} patterns: the rest was not read")
                return []
            self.targets_of[pattern] = self.resolve(pattern)
        hits, why = self.targets_of[pattern]
        if why:
            self.gap(why)
        return hits

    def resolve(self, pattern: str) -> tuple[list[str], str | None]:
        """(the collected files an Include names, why posture cannot know them all or None). The
        collector lists the main files, the drop-in folders (one level) and a few named files:
        another folder, a wildcard in a folder, a `.`/`..` part (sshd resolves it on disk), a
        pattern outside the plain subset, a character class or a drop-in name that is not ASCII
        (sshd sorts and matches bytes) names files posture did not see as sshd does."""
        full = pattern if pattern.startswith("/") else "/etc/ssh/" + pattern
        unread = f"sshd includes {_text(full, 80)}, which posture did not read"
        parts = full.split("/")[1:]
        if not _PLAIN_PATTERN.fullmatch(full) or any(part in ("", ".", "..") for part in parts):
            return [], unread + " (a path posture does not resolve)"
        folder, name = "/" + "/".join(parts[:-1]), parts[-1]
        if folder not in self.drop_ins:
            if re.search(r"[*?\[\]]", full):
                return [], unread
            return ([full], None) if full in self.by_path else ([], unread)
        tokens, names = _glob_tokens(name), self.drop_ins[folder]
        if tokens is None:
            return [], unread + " (a character class)"
        if len(names) > MAX_DROP_INS:
            return [], f"{folder} holds more than {MAX_DROP_INS} files: posture did not read them"
        if not all(entry.isascii() for entry in names):
            return [], f"{folder} holds a file name that is not ASCII: posture did not read the folder"
        fixed, found = sum(kind != "*" for kind, _ in tokens), []
        for entry in names:
            self.steps -= 1  # every name costs a step, the quick no too
            if self.steps < 0:
                return [], unread + " (matching it against the drop-ins took too long)"
            if (entry.startswith(".") and not name.startswith(".")) or fixed > len(entry):
                continue  # glob: a leading dot only by a dot; more fixed bytes than the name has
            hit, self.steps = _glob_match(tokens, entry.encode(), self.steps)
            if hit is None:
                return [], unread + " (matching it against the drop-ins took too long)"
            if hit:
                found.append(f"{folder}/{entry}")
        return found, None


def read_sshd(listed: list[tuple[str, str, str, list[str] | None]], etc_absent: bool = True) -> SshdConfig:
    """sshd's configuration from the collector's files. `etc_absent`: the collector reported
    /etc/ssh/sshd_config missing (only then is SUSE's /usr/etc file the one sshd reads)."""
    return SshdConfig(listed, etc_absent)


def sshd_settings(
    listed: list[tuple[str, str, str, list[str] | None]],
) -> tuple[dict[str, str], dict[str, list[str]], list[str]]:
    """(values for every connection, {keyword: values set in conditional Match blocks}, gaps), as
    sshd reads its files (servconf.c): the main file (/etc/ssh/sshd_config, or SUSE's vendor file),
    Include in place (relative to /etc/ssh, OpenBSD glob), first value wins, a Match ends the global
    part of the file it is in, and `Match all` applies to every connection, over the global value."""
    config = SshdConfig(listed)
    return {**config.values, **config.every}, config.matched, config.gaps

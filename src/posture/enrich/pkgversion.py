"""FreeBSD package version comparison: a port of pkg_version_cmp() from FreeBSD pkg's
libpkg/pkg_version.c (BSD licence, notice below; split_version, get_component, pkg_version_cmp), so that
posture orders versions exactly as `pkg audit` does when it matches VuXML ranges.

Syntax: [name-]version[_revision][,epoch]. The epoch decides first, then the version (components
separated by dots or other separators; each a number, a letter or stage and a patch level), then
the revision. Rules (from pkg's own description):
- characters outside [A-Za-z0-9+*] separate components and consecutive ones collapse;
  a letter after a number starts a component of its own (10a1b2 = 10a1.b2)
- missing components are 0 (10 = 10.0); a component that starts with a letter has number -1
  (a < 0, 10.a < 10)
- letters sort none < a < ... < z; "pl" sorts before every letter, "snap", "alpha", "beta",
  "pre" and "rc" sort as s, a, b, p and r, other words by their first letter, case ignored
- `*` is the smallest component; past a `+`, the other side's components compare against 0
Numbers saturate at LLONG_MAX as pkg's strtoll does.
"""

# Ported from FreeBSD pkg, libpkg/pkg_version.c (split_version and get_component by Oliver
# Eikemeier, based on work of Jeremy D. Lea). Its notice, retained as its licence requires:
#
# Copyright (c) 2011 Philippe Pepiot <phil@philpep.org>
# Copyright (c) 2014 Vsevolod Stakhov <vsevolod@FreeBSD.org>
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer
#    in this position and unchanged.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
# IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
# OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
# IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
# INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
# NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
# DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
# THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
# THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

from __future__ import annotations

_LLONG_MAX = (1 << 63) - 1
_ABASE = 2  # the last special early-sorted prefix ("pl") + 1
_STAGES = (("pl", 0), ("snap", ord("s") - ord("a") + _ABASE), ("alpha", _ABASE), ("beta", 1 + _ABASE),
           ("pre", ord("p") - ord("a") + _ABASE), ("rc", ord("r") - ord("a") + _ABASE))  # fmt: skip
_DIGITS = frozenset("0123456789")
_ALPHA = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")  # C-locale isalpha


def _digits_at(text: str, pos: int) -> int:
    end = pos
    while end < len(text) and text[end] in _DIGITS:
        end += 1
    return end


def _number(text: str, pos: int) -> tuple[int, int]:
    """(strtoll's value of the digits at `pos`, saturated; the position after them)."""
    end = _digits_at(text, pos)
    return min(int(text[pos:end]), _LLONG_MAX), end


def _unsigned(text: str, pos: int) -> int:
    """strtoul(text + pos): the leading digits, 0 when there are none."""
    end = _digits_at(text, pos)
    return min(int(text[pos:end]), _LLONG_MAX) if end > pos else 0


def _split(text: str) -> tuple[int, int, int, int]:
    """(start of the version, its end before _revision/,epoch, epoch, revision): split_version()."""
    dash = text.rfind("-")
    start = dash + 1 if dash >= 0 else 0
    underscore = text.rfind("_", start)
    revision = _unsigned(text, underscore + 1) if underscore >= 0 else 0
    comma = text.rfind(",", underscore + 1 if underscore >= 0 else start)
    epoch = _unsigned(text, comma + 1) if comma >= 0 else 0
    end = underscore if underscore >= 0 else comma if comma >= 0 else len(text)
    return start, end, epoch, revision


def _char(text: str, pos: int) -> str:
    """The character at `pos`, or "" past the end (C's NUL: in no character class)."""
    return text[pos] if pos < len(text) else ""


def _stage(text: str, pos: int) -> tuple[str, int] | None:
    for name, value in _STAGES:
        if text[pos : pos + len(name)].lower() == name and _char(text, pos + len(name)) not in _ALPHA:
            return name, value
    return None


def _letter(text: str, pos: int, has_stage: bool) -> tuple[int, bool, int]:
    """(letter value, whether a patch level follows, new position) at a letter: get_component()."""
    if _char(text, pos + 1) in _ALPHA and (stage := _stage(text, pos)):
        if has_stage:
            return stage[1], True, pos + len(stage[0])
        return 0, False, pos  # a stage right after a number starts the next component
    value = ord(text[pos].lower()) - ord("a") + _ABASE
    pos += 1
    while _char(text, pos) in _ALPHA:
        pos += 1
    return value, True, pos


def _component(text: str, pos: int) -> tuple[tuple[int, int, int], int]:
    """((number, letter, patch level), position of the next component): get_component()."""
    has_stage = False
    if _char(text, pos) in _DIGITS:
        number, pos = _number(text, pos)
    elif _char(text, pos) == "*":
        number = -2
        pos += 1
        while pos < len(text) and text[pos] != "+":
            pos += 1
    else:
        number, has_stage = -1, True
    letter, patch_level, level = 0, False, 0
    if _char(text, pos) in _ALPHA:
        letter, patch_level, pos = _letter(text, pos, has_stage)
    if patch_level:
        if _char(text, pos) in _DIGITS:
            level, pos = _number(text, pos)
        else:
            level = -1
    while pos < len(text) and text[pos] not in _DIGITS and text[pos] not in _ALPHA and text[pos] not in "+*":
        pos += 1
    return (number, letter, level), pos


def _sign(left: object, right: object) -> int:
    return -1 if left < right else 1  # type: ignore[operator]


def compare(left: str, right: str) -> int:
    """-1, 0 or 1 as `left` is older than, the same as or newer than `right` (pkg_version_cmp)."""
    start1, end1, epoch1, revision1 = _split(left)
    start2, end2, epoch2, revision2 = _split(right)
    if epoch1 != epoch2:
        return _sign(epoch1, epoch2)
    result = 0
    if end1 - start1 != end2 - start2 or left[start1:end1].lower() != right[start2:end2].lower():
        pos1, pos2 = start1, start2
        while result == 0 and (pos1 < end1 or pos2 < end2):
            part1 = part2 = (0, 0, 0)
            blocked1 = not (pos1 < end1 and left[pos1] != "+")
            blocked2 = not (pos2 < end2 and right[pos2] != "+")
            if not blocked1:
                part1, pos1 = _component(left, pos1)
            if not blocked2:
                part2, pos2 = _component(right, pos2)
            if blocked1 and blocked2:
                pos1 += 1 if pos1 < end1 else 0
                pos2 += 1 if pos2 < end2 else 0
            elif part1 != part2:
                result = _sign(part1, part2)
    if result == 0 and revision1 != revision2:
        result = _sign(revision1, revision2)
    return result

#!/usr/bin/env python3
r"""Repair broken auto-generated EQL detection rules in rules/*.eql.

Two defect classes from the Sigma->EQL converter (see live ES failures):

  1. Invalid backslash escapes — Windows/path patterns emitted as "*:\\Perflogs\*"
     where the lone "\*" is not a valid EQL string escape, so the lexer 400s with
     parsing_exception. Fix: double every lone backslash inside string literals.

  2. pySigma repr leak — a regex modifier was stringified as the Python object
     repr  SigmaRegularExpression(regexp=SigmaString([... <SpecialChars.WILDCARD_MULTI: 1> ...]))
     instead of an actual regex, then wrapped in a `like~` list. Fix: parse the
     repr, rebuild the regex (fragments joined; WILDCARD_MULTI->'.*', WILDCARD_SINGLE->'.'),
     and emit a valid EQL  <field> regex~ ("...")  query.

Usage:
    python scripts/repair_eql_rules.py            # dry-run: report counts only
    python scripts/repair_eql_rules.py --apply    # rewrite the .eql files in place
"""

from __future__ import annotations

import ast
import pathlib
import re
import sys

RULES_DIR = pathlib.Path(__file__).resolve().parent.parent / "rules"

# Valid characters that may follow a backslash in an EQL double-quoted string.
_VALID_ESCAPE = set('"\\/tnrbfu')


# --------------------------------------------------------------------------------------------
# Class 1 — invalid backslash escapes
# --------------------------------------------------------------------------------------------
def has_invalid_escape(query: str) -> bool:
    i, n, in_str = 0, len(query), False
    while i < n:
        c = query[i]
        if not in_str:
            in_str = c == '"'
            i += 1
            continue
        if c == '"':
            in_str = False
            i += 1
            continue
        if c == "\\":
            nxt = query[i + 1] if i + 1 < n else ""
            if nxt in _VALID_ESCAPE:
                i += 2
                continue
            return True
        i += 1
    return False


def repair_escapes(query: str) -> str:
    """Double every lone backslash inside double-quoted string literals."""
    out, i, n, in_str = [], 0, len(query), False
    while i < n:
        c = query[i]
        if not in_str:
            out.append(c)
            in_str = c == '"'
            i += 1
            continue
        if c == '"':
            out.append(c)
            in_str = False
            i += 1
            continue
        if c == "\\":
            nxt = query[i + 1] if i + 1 < n else ""
            if nxt in _VALID_ESCAPE:
                out.append(c)
                out.append(nxt)
                i += 2
                continue
            out.append("\\\\")
            i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


# --------------------------------------------------------------------------------------------
# Class 2 — pySigma repr leak
# --------------------------------------------------------------------------------------------
_REPR_PRESENT = re.compile(r"SigmaRegularExpression\(|SigmaString\(|SpecialChars\.")
# start of a `<field> like~ (` group, e.g.  powershell.file.script_block_text like~ (
_LIKE_OPEN = re.compile(r"([A-Za-z_][\w.]*)\s+like~\s*\(")


def _find_like_groups(query: str):
    """Yield (start, end, field, args) for each `<field> like~ ( ... )` group, counting only
    parens OUTSIDE double-quoted strings — the repr fragments contain stray '(' and '['."""
    groups = []
    for m in _LIKE_OPEN.finditer(query):
        i = m.end() - 1  # index of the opening '('
        depth, j, in_str = 0, i, False
        while j < len(query):
            c = query[j]
            if in_str:
                if c == "\\":
                    j += 2
                    continue
                if c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if depth == 0:
            groups.append((m.start(), j + 1, m.group(1), query[i + 1 : j]))
    return groups


_COLON_OPEN = re.compile(r'([A-Za-z_][\w.]*)\s*:\s*"')


def _find_colon_repr_groups(query: str):
    """Yield (start, end, field, value) for each `<field>:"...SigmaRegularExpression..."` match
    where the repr leaked into a single equality value (vs a like~ list)."""
    groups = []
    for m in _COLON_OPEN.finditer(query):
        i = m.end() - 1  # opening quote
        j = i + 1
        while j < len(query):
            c = query[j]
            if c == "\\":
                j += 2
                continue
            if c == '"':
                break
            j += 1
        value = query[i + 1 : j]
        if "SigmaRegularExpression(" in value:
            groups.append((m.start(), j + 1, m.group(1), value))
    return groups


def _extract_sigmastrings(args: str):
    """Return each SigmaString([...]) element-list body, scanning brackets quote-aware so a
    ']' inside a single-quoted regex fragment doesn't prematurely close the list."""
    bodies, idx, key = [], 0, "SigmaString(["
    while True:
        k = args.find(key, idx)
        if k < 0:
            break
        i = k + len(key)
        depth, j, in_sq = 1, i, False
        while j < len(args) and depth > 0:
            c = args[j]
            if in_sq:
                if c == "\\":
                    j += 2
                    continue
                if c == "'":
                    in_sq = False
            elif c == "'":
                in_sq = True
            elif c == "[":
                depth += 1
            elif c == "]":
                depth -= 1
            j += 1
        bodies.append(args[i : j - 1])
        idx = j
    return bodies


def _split_top_level(body: str):
    """Split a SigmaString element list on top-level commas (quote/bracket aware)."""
    parts, buf, depth, in_sq = [], "", 0, False
    i = 0
    while i < len(body):
        c = body[i]
        if in_sq:
            if c == "\\":
                buf += body[i : i + 2]
                i += 2
                continue
            if c == "'":
                in_sq = False
            buf += c
        elif c == "'":
            in_sq = True
            buf += c
        elif c in "([{":
            depth += 1
            buf += c
        elif c in ")]}":
            depth -= 1
            buf += c
        elif c == "," and depth == 0:
            parts.append(buf.strip())
            buf = ""
        else:
            buf += c
        i += 1
    if buf.strip():
        parts.append(buf.strip())
    return parts


def _eql_escape(s: str) -> str:
    """Escape a reconstructed regex for embedding in an EQL double-quoted string."""
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _reconstruct_regex(sigmastring_body: str) -> str | None:
    """Turn a SigmaString([...]) element list into a regex string. Fragments are Python string
    literals; WILDCARD_MULTI -> '.*', WILDCARD_SINGLE -> '.'."""
    regex = []
    for p in _split_top_level(sigmastring_body):
        if "WILDCARD_MULTI" in p:
            regex.append(".*")
        elif "WILDCARD_SINGLE" in p:
            regex.append(".")
        elif p[:1] in ("'", '"'):
            try:
                regex.append(ast.literal_eval(p))
            except Exception:
                return None
        else:
            return None
    return "".join(regex)


def repair_repr_leak(query: str) -> str | None:
    """Rebuild every `<field> like~ (<repr>, ...)` group into `<field> regex~ ("re", ...)`.
    Processes groups right-to-left so earlier spans keep their indices."""
    changed = False
    out = query
    # Build all replacement spans first (both forms), then apply right-to-left so indices hold.
    spans = []  # (start, end, replacement)

    for start, end, field, args in _find_like_groups(query):
        bodies = _extract_sigmastrings(args)
        if not bodies:
            continue
        regexes = [_reconstruct_regex(b) for b in bodies]
        if any(r is None for r in regexes):
            continue
        joined = ", ".join(f'"{_eql_escape(r)}"' for r in regexes)
        spans.append((start, end, f"{field} regex~ ({joined})"))

    for start, end, field, value in _find_colon_repr_groups(query):
        bodies = _extract_sigmastrings(value)
        if len(bodies) != 1:
            continue
        rgx = _reconstruct_regex(bodies[0])
        if rgx is None:
            continue
        spans.append((start, end, f'{field} regex~ "{_eql_escape(rgx)}"'))

    for start, end, replacement in sorted(spans, key=lambda s: -s[0]):
        out = out[:start] + replacement + out[end:]
        changed = True
    return out if changed else None


# --------------------------------------------------------------------------------------------
def main() -> int:
    apply = "--apply" in sys.argv
    eqls = sorted(RULES_DIR.glob("*.eql"))
    repaired_escape, repaired_repr, still_broken, unchanged = [], [], [], 0

    for f in eqls:
        original = f.read_text(errors="ignore")
        q = original.strip()
        changed = False

        if _REPR_PRESENT.search(q):
            fixed = repair_repr_leak(q)
            if fixed and not _REPR_PRESENT.search(fixed):
                q = fixed
                changed = True
                repaired_repr.append(f.name)
            else:
                still_broken.append(f.name)

        if has_invalid_escape(q):
            q2 = repair_escapes(q)
            if not has_invalid_escape(q2):
                q = q2
                changed = True
                if f.name not in repaired_repr:
                    repaired_escape.append(f.name)
            else:
                still_broken.append(f.name)

        if changed:
            if apply:
                f.write_text(q + "\n")
        else:
            unchanged += 1

    print(f"scanned .eql rules        : {len(eqls)}")
    print(f"  repaired (escape bug)   : {len(repaired_escape)}")
    print(f"  repaired (repr leak)    : {len(repaired_repr)}")
    print(f"  still broken            : {len(set(still_broken))}")
    print(f"  already clean/unchanged : {unchanged}")
    print(f"\nmode: {'APPLIED (files rewritten)' if apply else 'DRY-RUN (no files written) — pass --apply to write'}")
    if still_broken:
        print("\nfirst still-broken:", sorted(set(still_broken))[:5])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

r"""Unit tests for the EQL rule repair tool (scripts/repair_eql_rules.py).

Covers the defect classes found in the shipped rule pack (pre-existing, committed 2026-03-14):
  - invalid backslash escapes  "*:\Perflogs\*"  -> "*:\Perflogs\\*"
  - pySigma repr leak (like~ list form and field:"..." equality form) -> regex~
"""

from scripts.repair_eql_rules import (
    has_invalid_escape,
    repair_escapes,
    repair_repr_leak,
)


# --- Class 1: invalid backslash escapes -----------------------------------------------------
def test_detects_invalid_lone_backslash():
    assert has_invalid_escape(r'process.executable like~ ("*:\Perflogs\*")') is True


def test_valid_doubled_backslash_is_clean():
    assert has_invalid_escape(r'file.path like~ ("*\\dbgcore.dll")') is False


def test_repair_doubles_only_the_bad_backslash():
    src = r'process.executable like~ ("*:\Perflogs\*", "*\\Temp\*")'
    out = repair_escapes(src)
    assert has_invalid_escape(out) is False
    assert r"\Perflogs\\*" in out  # the lone \* became \\*
    assert r"*\\Temp\\*" in out    # valid \\Temp kept, trailing \* fixed


def test_repair_escapes_is_idempotent():
    src = r'a like~ ("*\\ok\\*")'
    assert repair_escapes(src) == src


# --- Class 2: pySigma repr leak -------------------------------------------------------------
def test_repr_leak_like_list_becomes_regex():
    src = (
        "any where powershell.file.script_block_text like~ ("
        "\"SigmaRegularExpression(regexp=SigmaString(['\\\\$PSHome\\\\[\\\\s', "
        "<SpecialChars.WILDCARD_MULTI: 1>, '\\\\]']), flags=set())\")"
    )
    out = repair_repr_leak(src)
    assert out is not None
    assert "SigmaRegularExpression" not in out
    assert "regex~" in out
    # fragments joined, WILDCARD_MULTI -> .*, backslashes EQL-escaped (doubled)
    assert r"\\$PSHome\\[\\s.*\\]" in out


def test_repr_leak_colon_equality_becomes_regex():
    src = (
        'any where winlog.event_data.ImagePath:"SigmaRegularExpression('
        "regexp=SigmaString(['^[a-z]:windows']), flags=set())\""
    )
    out = repair_repr_leak(src)
    assert out is not None
    assert "SigmaRegularExpression" not in out
    assert 'winlog.event_data.ImagePath regex~ "^[a-z]:windows"' in out


def test_clean_rule_is_not_touched():
    assert repair_repr_leak('any where process.name == "cmd.exe"') is None

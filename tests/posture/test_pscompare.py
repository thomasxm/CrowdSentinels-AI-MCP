"""PowerShell's comparison semantics as HardeningKitty uses them (src/posture/scanners/pscompare.py).

Expected values follow PowerShell 5.1: `[string]` of an array joins with a space, `-eq` ignores
case, `.Contains()` does not, `[int]""` is 0, `[int]"0xFFFFFFFF"` is -1, `[int]"2.5"` is 2
(rounded half to even), and a number's `.Length` is 1.
"""

from __future__ import annotations

import pytest

from src.posture.scanners import pscompare as ps


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (5, 5), (-1, -1), ("", 0), ("  12 ", 12), ("+7", 7), ("-7", -7), ("0x1A", 26), ("0xFFFFFFFF", -1),
        ("0x7FFFFFFF", 2147483647), ("2.5", 2), ("3.5", 4), ("1e3", 1000), ("-0x10", -16),
    ],
)  # fmt: skip
def test_int_casts_like_powershell(value, expected):
    assert ps.to_int(value) == expected


@pytest.mark.parametrize(
    "value", ["Never", "1,5x", "2147483648", "0x1FFFFFFFF", ["1"], b"\x01", 1 << 40, "1e99", "\u0663", "9" * 65]
)
def test_casts_powershell_refuses_raise(value):
    with pytest.raises(ps.CastError):
        ps.to_int(value)


def test_string_forms_of_arrays_and_numbers():
    assert ps.as_string(["a", "b"]) == "a b" and ps.as_string(b"\x01\x02") == "1 2" and ps.as_string(7) == "7"
    assert ps.to_string(["a"]) == "System.String[]" and ps.to_string(b"") == "System.Byte[]"
    assert ps.length(0) == 1 and ps.length("") == 0 and ps.length(["a", "b"]) == 2


@pytest.mark.parametrize(
    ("operator", "result", "recommended", "passed"),
    [
        ("=", 1, "1", True), ("=", "Block", "block", True), ("=", 0, "1", False), ("=", "", "", True),
        ("!=", 0, "1", True), ("!=", "ABC", "abc", False),
        (">=", 15, "15", True), (">=", 14, "15", False), (">=", "Never", "15", False), (">=", "", "0", True),
        ("<=", 3, "3", True), ("<=", 4, "3", False),
        ("<=!0", 0, "900", False), ("<=!0", 900, "900", True), ("<=!0", 901, "900", False),
        ("contains", "ntlm,negotiate", "ntlm", True), ("contains", "NTLM", "ntlm", False),
        ("contains", ["ntlm"], "ntlm", False),  # an array's ToString() is its type name
        ("notcontains", "abc", "x", True), ("notcontains", "abc", "b", False),
        ("=|0", "", "1", True), ("=|0", 1, "1", True), ("=|0", 0, "1", False), ("=|0", [], "x", True),
        ("bogus", 1, "1", False),
    ],
)  # fmt: skip
def test_operators_pass_exactly_when_powershell_says_passed(operator, result, recommended, passed):
    assert ps.passes(operator, result, recommended) is passed


def test_a_long_hostile_number_is_refused_quickly():
    import time

    began = time.monotonic()
    for _ in range(40):
        assert not ps.passes("<=", "9" * 4095 + "x", "900")
    assert time.monotonic() - began < 0.5, "refused before the regular expression runs"

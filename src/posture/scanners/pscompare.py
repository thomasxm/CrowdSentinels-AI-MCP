"""HardeningKitty's comparison of a host's value with a recommendation, as PowerShell evaluates it
(HardeningKitty.psm1 0.9.4, "Compare the result with the recommendation"), on the controller.

A result is what `Get-ItemPropertyValue` returns in HardeningKitty's flow: an int (REG_DWORD is
Int32, REG_QWORD Int64), a str (REG_SZ, REG_EXPAND_SZ expanded), a list of str (REG_MULTI_SZ) or
bytes (REG_BINARY), or the finding list's DefaultValue (a str) when the value is not set.

The operators, as PowerShell runs them:
- `=` / `!=`: `[string]$Result -eq / -ne $Recommended`, case-insensitive.
- `<=`, `>=`, `<=!0`: `[int]` casts of both sides; a cast that throws fails the check.
  PowerShell's string-to-int: surrounding whitespace ignored, "" is 0, `0x` hex (8 digits or
  fewer read as a 32-bit two's complement), decimals and exponents rounded half to even, and
  anything outside Int32 refused.
- `contains` / `notcontains`: `$Result.ToString().Contains($Recommended)`, case-sensitive.
- `=|0`: equal, or `$Result.Length -eq 0` (a number's Length is 1 in PowerShell).
Arrays: `[string]` joins the items with a space ($OFS); `.ToString()` gives the type's name.
"""

from __future__ import annotations

import re
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation

Result = int | str | list[str] | bytes
INT32 = (-(1 << 31), (1 << 31) - 1)
OPERATORS = ("=", "!=", "<=", ">=", "<=!0", "contains", "notcontains", "=|0")
_HEX = re.compile(r"([+-]?)0x([0-9a-f]{1,16})", re.IGNORECASE)
_DECIMAL = re.compile(r"[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d{1,3})?", re.IGNORECASE | re.ASCII)
MAX_NUMBER_CHARS = 64  # far longer than any Int32; a longer host string is refused before parsing


class CastError(ValueError):
    """PowerShell would throw converting this to [int]."""


def as_string(value: Result) -> str:
    """`[string]$value`."""
    if isinstance(value, list):
        return " ".join(value)
    if isinstance(value, bytes):
        return " ".join(str(b) for b in value)
    return str(value)


def to_string(value: Result) -> str:
    """`$value.ToString()`."""
    if isinstance(value, list):
        return "System.String[]"
    if isinstance(value, bytes):
        return "System.Byte[]"
    return str(value)


def length(value: Result) -> int:
    """`$value.Length`."""
    return 1 if isinstance(value, int) else len(value)


def _in_int32(number: int) -> int:
    if not INT32[0] <= number <= INT32[1]:
        raise CastError(f"{number} is outside Int32")
    return number


def _hex(sign: str, digits: str) -> int:
    number = int(digits, 16)
    if len(digits) <= 8 and number > INT32[1]:
        number -= 1 << 32  # PowerShell reads 0xFFFFFFFF as -1
    elif len(digits) > 8 and number >= 1 << 63:
        number -= 1 << 64
    return -number if sign == "-" else number


def to_int(value: Result) -> int:
    """`[int]$value`; raises CastError where PowerShell throws."""
    if isinstance(value, (bool, list, bytes)):
        raise CastError("an array is not a number")
    if isinstance(value, int):
        return _in_int32(value)
    text = value.strip()
    if not text:
        return 0
    if len(text) > MAX_NUMBER_CHARS:
        raise CastError("too long to be a number")
    match = _HEX.fullmatch(text)
    if match:
        return _in_int32(_hex(match.group(1), match.group(2)))
    if not _DECIMAL.fullmatch(text):
        raise CastError("not a number")
    try:
        number = Decimal(text).quantize(Decimal(1), rounding=ROUND_HALF_EVEN)
    except InvalidOperation as exc:
        raise CastError("not a number") from exc
    return _in_int32(int(number))


def _numeric(result: Result, recommended: str, test: str) -> bool:
    try:
        left, right = to_int(result), to_int(recommended)
    except CastError:
        return False
    if test == "<=":
        return left <= right
    if test == ">=":
        return left >= right
    return left <= right and left != 0  # <=!0


def passes(operator: str, result: Result, recommended: str) -> bool:
    """Whether HardeningKitty would report the check Passed; an unknown operator never passes."""
    if operator in ("=", "!="):
        equal = as_string(result).lower() == recommended.lower()
        return equal if operator == "=" else not equal
    if operator in ("<=", ">=", "<=!0"):
        return _numeric(result, recommended, operator)
    if operator in ("contains", "notcontains"):
        found = recommended in to_string(result)
        return found if operator == "contains" else not found
    if operator == "=|0":
        return as_string(result).lower() == recommended.lower() or length(result) == 0
    return False

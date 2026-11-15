"""`systemd-analyze security` output (plan §6.3) as findings, read as untrusted host data.

systemd scores each service unit's sandboxing 0.0 (fully confined) to 10.0 (none) and names the
band: PERFECT, SAFE, OK, MEDIUM, EXPOSED, UNSAFE, DANGEROUS. Only running services are attack
surface, so a finding is a running unit at or above `UNSAFE` (9.0): low, `DANGEROUS` (10.0) medium.
The score is systemd's judgement of the unit's settings, not of the program, hence confidence
medium. Everything the host reports is validated: unit names, numbers and bands outside the
known forms are dropped.
"""

from __future__ import annotations

import json
import re
from typing import Any

LAYER = "hardening"
BANDS = ("PERFECT", "SAFE", "OK", "MEDIUM", "EXPOSED", "UNSAFE", "DANGEROUS")
THRESHOLD = 9.0
MAX_UNITS = 5000
_UNIT = re.compile(r"[A-Za-z0-9:_.@\\-]{1,200}\.service")  # `\` too: systemd escapes `-` as `\x2d`
_VERSION = re.compile(r"systemd (\d{2,4})\b")


class SystemdError(ValueError):
    """The host's systemd output cannot be used."""


def version(text: str) -> str | None:
    match = _VERSION.search(text)
    return match.group(1) if match else None


def units(text: str) -> tuple[list[dict[str, Any]], int]:
    """([{unit, exposure, band}], entries dropped or cut) from `--json=short`; raises when it is not
    that output at all. A dropped entry means the host was not fully judged."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise SystemdError("systemd-analyze printed no JSON") from exc
    if not isinstance(data, list):
        raise SystemdError("systemd-analyze JSON is not a list of units")
    found = [entry for item in data[:MAX_UNITS] if isinstance(item, dict)
             and (entry := _unit(item.get("unit"), item.get("exposure"), item.get("predicate")))]  # fmt: skip
    return found, len(data) - len(found)


TABLE_HEADER = ["UNIT", "EXPOSURE", "PREDICATE", "HAPPY"]


def _unit(unit: Any, exposure: Any, band: Any) -> dict[str, Any] | None:
    try:
        score = float(exposure)
    except (TypeError, ValueError):
        return None
    if isinstance(unit, str) and _UNIT.fullmatch(unit) and band in BANDS and 0.0 <= score <= 10.0:
        return {"unit": unit, "exposure": round(score, 1), "band": band}
    return None


def units_table(text: str) -> tuple[list[dict[str, Any]], int]:
    """The same as units() from the plain table systemd < 250 prints (it has no --json): a
    `UNIT EXPOSURE PREDICATE HAPPY` header, then one unit per line; raises when it is not that."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines or lines[0].split() != TABLE_HEADER:
        raise SystemdError("systemd-analyze printed neither JSON nor its unit table")
    found, rows = [], lines[1 : MAX_UNITS + 1]
    for line in rows:
        parts = line.split()
        entry = _unit(*parts[:3]) if len(parts) >= 3 else None
        found += [entry] if entry else []
    return found, len(lines) - 1 - len(found)


def running(text: str) -> tuple[set[str], int]:
    """(running service names, lines not usable) from `systemctl list-units --plain --no-legend`."""
    names = [line.split(None, 1)[0] for line in text.splitlines() if line.strip()]
    usable = {name for name in names if _UNIT.fullmatch(name)}
    return usable, sum(1 for name in names if not _UNIT.fullmatch(name))


def findings(host_id: str, analysed: list[dict[str, Any]], active: set[str]) -> list[dict[str, Any]]:
    found = []
    for unit in analysed:
        if unit["unit"] not in active or unit["exposure"] < THRESHOLD:
            continue
        severity = "medium" if unit["band"] == "DANGEROUS" else "low"
        found.append({
            "host_id": host_id, "layer": LAYER, "confidence": "medium",
            "rule": {"id": f"systemd.exposure.{unit['unit']}", "name": f"{unit['unit']} runs with little sandboxing",
                     "ruleset": "systemd-analyze", "severity": severity},
            "title": f"{unit['unit']}: systemd exposure {unit['exposure']} ({unit['band']}); "
                     f"see `systemd-analyze security {unit['unit']}`"[:300],
        })  # fmt: skip
    return found

"""Lynis `report.dat` as findings, read as untrusted host data.

Lines are `key=value`; findings come from `warning[]=TEST-ID|message|details|solution|` (medium)
and `suggestion[]=...` (low). What a test found is kept with them: its `details[]=TEST-ID|component|
desc:...;field:...;prefval:...;value:...;` lines (the setting, the value seen, the value Lynis
prefers). A test can report several suggestions, so the rule id is the test id
plus a short digest of the message (`lynis.AUTH-9230:1a2b3c4d`): stable across runs, distinct
within one. The report is complete only when Lynis wrote `report_datetime_end`. Malformed lines,
unknown test ids and oversized values are dropped.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

LAYER = "hardening"
MAX_REPORT_BYTES = 4 << 20
MAX_ITEMS = 2000
_TEST = re.compile(r"[A-Z]{2,6}-\d{4}")
_VERSION = re.compile(r"\d{1,2}\.\d{1,3}\.\d{1,3}")
SEVERITY = {"warning[]": "medium", "suggestion[]": "low"}


class LynisError(ValueError):
    """The report cannot be used."""


def _clean(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return "" if text == "-" else text[:limit]


def _detail(value: str) -> tuple[str, str] | None:
    """(test id, what it found in a few words) from a `details[]` value."""
    parts = value.split("|", 2)
    if len(parts) < 3 or not _TEST.fullmatch(parts[0]):
        return None
    fields = dict(f.partition(":")[::2] for f in parts[2].split(";") if ":" in f)
    what = _clean(fields.get("field") or fields.get("desc") or parts[1], 60)
    seen, wanted = _clean(fields.get("value", ""), 40), _clean(fields.get("prefval", ""), 40)
    text = f"{what}: {seen}" + (f" (expected {wanted})" if wanted and wanted != seen else "") if seen else what
    return (parts[0], text) if text else None


def parse(data: bytes) -> dict[str, Any]:
    """{finished, version, hardening_index, executed: the tests run (None: not said), items: [{kind,
    test, message, details, solution, found}]}."""
    if len(data) > MAX_REPORT_BYTES:
        raise LynisError("the Lynis report is larger than posture reads")
    report: dict[str, Any] = {
        "finished": False,
        "version": None,
        "hardening_index": None,
        "items": [],
        "executed": None,
    }
    found: dict[str, list[str]] = {}
    for line in data.decode("utf-8", errors="replace").splitlines():
        key, _, value = line.partition("=")
        if key == "details[]" and (detail := _detail(value)) and len(found.get(detail[0], [])) < 5:
            found.setdefault(detail[0], []).append(detail[1])
        elif key in SEVERITY and len(report["items"]) < MAX_ITEMS:
            parts = value.split("|")
            if len(parts) >= 2 and _TEST.fullmatch(parts[0]) and _clean(parts[1], 300):
                report["items"].append({
                    "kind": key[:-2], "test": parts[0], "message": _clean(parts[1], 300),
                    "details": _clean(parts[2], 200) if len(parts) > 2 else "",
                    "solution": _clean(parts[3], 200) if len(parts) > 3 else "",
                })  # fmt: skip
        elif key == "tests_executed":  # every test this run ran (an unprivileged run skips root's)
            report["executed"] = frozenset(t for t in value.split("|")[: MAX_ITEMS * 4] if _TEST.fullmatch(t))
        elif key == "report_datetime_end" and value.strip():
            report["finished"] = True
        elif key == "lynis_version" and _VERSION.fullmatch(value.strip()):
            report["version"] = value.strip()
        elif key == "hardening_index" and value.strip().isdigit() and int(value) <= 100:
            report["hardening_index"] = int(value)
    for item in report["items"]:
        item["found"] = found.get(item["test"], [])
    return report


ROOT_RULESET = "lynis-root"  # a finding a root run raised: only a root run may close it


def findings(host_id: str, items: list[dict[str, Any]], root: bool = False) -> list[dict[str, Any]]:
    """The findings of one report; `root`: from a run as root (ruleset `lynis-root`), whose findings a
    run without root never closes (a test it runs may still see nothing without root)."""
    found, seen = [], set()
    for item in items:
        digest = hashlib.sha256(f"{item['test']}\0{item['message']}".encode()).hexdigest()[:8]
        rule_id = f"lynis.{item['test']}:{digest}"
        if rule_id in seen:
            continue
        seen.add(rule_id)
        observed = "; ".join(dict.fromkeys([*([item["details"]] if item["details"] else []), *item.get("found", [])]))
        details = f" ({observed})" if observed else ""
        found.append({
            "host_id": host_id, "layer": LAYER, "confidence": "medium",
            "rule": {"id": rule_id, "name": item["message"][:200], "ruleset": ROOT_RULESET if root else "lynis",
                     "severity": SEVERITY[f"{item['kind']}[]"],
                     "reference": f"https://cisofy.com/lynis/controls/{item['test']}/"},
            **({"advice": item["solution"]} if item["solution"] and item["solution"] != "-" else {}),
            "title": f"Lynis {item['test']}: {item['message']}{details}"[:300],
        })  # fmt: skip
    return found

"""Lynis `report.dat` as findings, read as untrusted host data.

Lines are `key=value`; findings come from `warning[]=TEST-ID|message|details|solution|` (medium)
and `suggestion[]=...` (low). A test can report several suggestions, so the rule id is the test id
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


def parse(data: bytes) -> dict[str, Any]:
    """{finished, version, hardening_index, items: [{kind, test, message, details, solution}]}."""
    if len(data) > MAX_REPORT_BYTES:
        raise LynisError("the Lynis report is larger than posture reads")
    report: dict[str, Any] = {"finished": False, "version": None, "hardening_index": None, "items": []}
    for line in data.decode("utf-8", errors="replace").splitlines():
        key, _, value = line.partition("=")
        if key in SEVERITY and len(report["items"]) < MAX_ITEMS:
            parts = value.split("|")
            if len(parts) >= 2 and _TEST.fullmatch(parts[0]) and _clean(parts[1], 300):
                report["items"].append({
                    "kind": key[:-2], "test": parts[0], "message": _clean(parts[1], 300),
                    "details": _clean(parts[2], 200) if len(parts) > 2 else "",
                    "solution": _clean(parts[3], 200) if len(parts) > 3 else "",
                })  # fmt: skip
        elif key == "report_datetime_end" and value.strip():
            report["finished"] = True
        elif key == "lynis_version" and _VERSION.fullmatch(value.strip()):
            report["version"] = value.strip()
        elif key == "hardening_index" and value.strip().isdigit() and int(value) <= 100:
            report["hardening_index"] = int(value)
    return report


def findings(host_id: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    found, seen = [], set()
    for item in items:
        digest = hashlib.sha256(f"{item['test']}\0{item['message']}".encode()).hexdigest()[:8]
        rule_id = f"lynis.{item['test']}:{digest}"
        if rule_id in seen:
            continue
        seen.add(rule_id)
        details = f" ({item['details']})" if item["details"] else ""
        found.append({
            "host_id": host_id, "layer": LAYER, "confidence": "medium",
            "rule": {"id": rule_id, "name": item["message"][:200], "ruleset": "lynis",
                     "severity": SEVERITY[f"{item['kind']}[]"],
                     "reference": f"https://cisofy.com/lynis/controls/{item['test']}/"},
            **({"advice": item["solution"]} if item["solution"] and item["solution"] != "-" else {}),
            "title": f"Lynis {item['test']}: {item['message']}{details}"[:300],
        })  # fmt: skip
    return found

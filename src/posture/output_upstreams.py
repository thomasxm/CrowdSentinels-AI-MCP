"""Rendering of upstream replies (src/posture/upstreams.py). Everything shown is upstream data:
control characters are removed before printing, and a reply posture cannot read is printed as
cleaned text."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

SEVERITY = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW", 0: "UNKNOWN"}
CATEGORY = {0: "vulnerability", 1: "misconfiguration", 2: "license", 3: "secret"}
MAX_ROWS = 200
CELL = 60


def _clean(value: Any, width: int | None = CELL) -> str:
    text = "".join(c if c.isprintable() else " " for c in str("" if value is None else value))
    return text if width is None or len(text) <= width else text[: width - 1] + "…"


def _trivy(text: str) -> dict[str, Any] | None:
    try:
        reply = json.loads(text)
    except ValueError:
        return None
    if not isinstance(reply, dict) or not isinstance(reply.get("findings"), list):
        return None
    return reply


def _label(names: dict[int, str], value: Any) -> str:
    return names.get(value, _clean(value)) if isinstance(value, int) and not isinstance(value, bool) else _clean(value)


def _row(finding: dict[str, Any]) -> tuple[str, ...]:
    what = " ".join(_clean(finding.get(k), 40) for k in ("an", "av") if finding.get(k))
    where = _clean(finding.get("f") or finding.get("ap"), 50) + (f":{finding['ln']}" if finding.get("ln") else "")
    return (_label(SEVERITY, finding.get("s")), _label(CATEGORY, finding.get("c")), _clean(finding.get("id")), what,
            _clean(finding.get("fv"), 40), where)  # fmt: skip


def render_call(data: dict[str, Any], fmt: str, table: Any) -> str:
    note = " (truncated)" if data["truncated"] else ""
    head = f"{data['upstream']}.{data['tool']}{note}, upstream data (untrusted)"
    reply = _trivy(data["untrusted"]) if data["tool"] == "scan_filesystem" and not data["truncated"] else None
    if reply is None:
        return f"{head}:\n{_lines(data['untrusted'])}"
    findings = [f for f in reply["findings"] if isinstance(f, dict)]
    findings.sort(key=lambda f: -(f.get("s") if isinstance(f.get("s"), int) else -1))
    complete = (
        "" if reply.get("complete") else " (more findings than one reply holds: narrow the scanners or severities)"
    )
    if fmt == "summary":
        by = Counter((_label(SEVERITY, f.get("s")), _label(CATEGORY, f.get("c"))) for f in findings)
        lines = [f"{head}: {len(findings)} findings{complete}"]
        lines += [f"  {severity} {category}: {count}" for (severity, category), count in sorted(by.items())]
        return "\n".join(lines)
    rows = [_row(f) for f in findings[:MAX_ROWS]]
    more = f"\n... {len(findings) - MAX_ROWS} more (-o json)" if len(findings) > MAX_ROWS else ""
    body = (
        table(("SEVERITY", "CATEGORY", "ID", "PACKAGE / RULE", "FIXED IN", "WHERE"), rows) if rows else "No findings."
    )
    return f"{head}: {len(findings)} findings{complete}\n{body}{more}"


def _lines(text: str) -> str:
    return "\n".join(_clean(line, None) for line in text.splitlines())

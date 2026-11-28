"""Findings as one SARIF 2.1.0 log (the format GitHub and GitLab code-scanning ingest).

Each finding becomes a `result` with a `ruleId`, a `level` (error/warning/note) and GitHub's
`security-severity` score, its risk (KEV/EPSS/SSVC/due) and the recommended fix in `properties`
and in the rule's `help` text. Rules are de-duplicated into the run's `tool.driver.rules`. A finding
with no file is given a synthetic location under `hosts/<host>/<layer>` so consumers that require one
still accept it. Values from hosts and scanners are data only — SARIF is JSON, so json.dumps escapes
them; nothing is executed.
"""

from __future__ import annotations

import json
from typing import Any

# severity -> (SARIF level, GitHub "security-severity" 0-10)
_LEVEL = {
    "critical": ("error", "9.5"),
    "high": ("error", "8.0"),
    "medium": ("warning", "5.5"),
    "low": ("note", "3.0"),
    "info": ("note", "1.0"),
    "unknown": ("none", "0.0"),
}
_TOOL_URI = "https://github.com/thomasxm/CrowdSentinels-AI-MCP-private-dev"


def _issue(document: dict[str, Any]) -> tuple[str, str]:
    vulnerability, rule = document.get("vulnerability") or {}, document.get("rule") or {}
    severity = str(vulnerability.get("severity") or rule.get("severity") or "unknown").lower()
    issue = str(vulnerability.get("id") or rule.get("id") or document["posture"].get("check_id") or "posture.finding")
    return issue, severity


def _fix_text(document: dict[str, Any]) -> str:
    fix = document["posture"].get("fix") or {}
    version = fix.get("version")
    if version:
        package = (document.get("package") or {}).get("name") or "the package"
        return f"Upgrade {package} to {version}."
    if fix.get("available"):
        return "A fix is available; apply it (see `crowdsentinel posture remediate guidance`)."
    return "See `crowdsentinel posture remediate guidance` for the exact fix."


class SarifReport:
    """Accumulates findings into one SARIF run; `document()` returns the finished log."""

    def __init__(self, meta: dict[str, Any]) -> None:
        self.meta = meta
        self.rules: dict[str, dict[str, Any]] = {}
        self.results: list[dict[str, Any]] = []

    def add(self, document: dict[str, Any]) -> None:
        posture = document["posture"]
        risk = posture.get("risk") or {}
        issue, severity = _issue(document)
        level, score = _LEVEL.get(severity, _LEVEL["unknown"])
        title = (posture.get("untrusted") or {}).get("title") or (document.get("rule") or {}).get("name") or issue
        host = (document.get("host") or {}).get("name") or "host"
        fix_text = _fix_text(document)

        if issue not in self.rules:
            self.rules[issue] = {
                "id": issue,
                "name": issue,
                "shortDescription": {"text": title[:300]},
                "help": {"text": fix_text},
                "properties": {"security-severity": score, "tags": ["security", posture["layer"]]},
            }

        package = document.get("package") or {}
        pkg = " ".join(x for x in (package.get("name"), package.get("version")) if x)
        message = title + (f" (package {pkg})" if pkg else "") + f" — {fix_text}"
        self.results.append({
            "ruleId": issue,
            "level": level,
            "message": {"text": message},
            "locations": [{"physicalLocation": {"artifactLocation": {
                "uri": f"hosts/{host}/{posture['layer']}", "uriBaseId": "SRCROOT"}}}],
            "partialFingerprints": {"postureFingerprint": posture["fingerprint"]},
            "properties": {
                "severity": severity, "state": posture["state"], "layer": posture["layer"], "host": host,
                "security-severity": score,
                "kev": bool((risk.get("kev") or {}).get("listed")),
                "epss": (risk.get("epss") or {}).get("score"),
                "ssvc": (risk.get("ssvc") or {}).get("decision"),
                "due": (risk.get("sla") or {}).get("due"),
            },
        })  # fmt: skip

    def document(self) -> dict[str, Any]:
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "CrowdSentinel posture",
                    "informationUri": _TOOL_URI,
                    "version": str(self.meta.get("version") or "0"),
                    "rules": list(self.rules.values()),
                }},
                "results": self.results,
            }],
        }  # fmt: skip

    def text(self) -> str:
        return json.dumps(self.document(), indent=2, sort_keys=True) + "\n"

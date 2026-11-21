"""Findings as OCSF events (schema 1.9.0, checked against schema.ocsf.io): a finding about a
vulnerability is a Vulnerability Finding (2002), any other (a failed check: configuration,
integrity, network, AD) a Compliance Finding (2003). One event per finding, in the Findings
category (2). What OCSF has no field for (the posture state, SSVC, the due date, the sources)
is kept under `unmapped.posture`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

OCSF_VERSION = "1.9.0"
FINDINGS_CATEGORY = 2
VULNERABILITY_FINDING, COMPLIANCE_FINDING = 2002, 2003
SEVERITY_ID = {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
SEVERITY_CAPTION = {0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}
STATUS_NEW, STATUS_SUPPRESSED, STATUS_RESOLVED = 1, 3, 4
EXCEPTED = ("accepted", "not_affected", "false_positive")  # an approved exception is in force
CREATE, UPDATE, CLOSE = 1, 2, 3
COMPLIANCE_PASS, COMPLIANCE_FAIL = 1, 3
DEVICE_UNKNOWN = 0


def _ms(text: str | None) -> int | None:
    if not text:
        return None
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000)


def _severity(document: dict[str, Any]) -> int:
    issue = document.get("vulnerability") or document.get("rule") or {}
    return SEVERITY_ID.get(str(issue.get("severity", "unknown")), 0)


def _status(state: str) -> int:
    if state == "fixed":
        return STATUS_RESOLVED
    return STATUS_SUPPRESSED if state in EXCEPTED else STATUS_NEW


def _activity(posture: dict[str, Any]) -> int:
    if posture["state"] == "fixed":
        return CLOSE
    return CREATE if posture["state"] == "new" else UPDATE


def _vulnerability(document: dict[str, Any], risk: dict[str, Any]) -> dict[str, Any]:
    found, posture = document["vulnerability"], document["posture"]
    issue_id = str(found["id"])
    detail: dict[str, Any] = {
        "title": (posture.get("untrusted") or {}).get("title") or issue_id,
        "severity": SEVERITY_CAPTION[SEVERITY_ID.get(found.get("severity", "unknown"), 0)],
        "first_seen_time": _ms(posture["first_seen"]),
        "last_seen_time": _ms(posture["last_seen"]),
    }
    if issue_id.startswith("CVE-"):
        cve: dict[str, Any] = {"uid": issue_id}
        score = found.get("score") or {}
        if score.get("base") is not None:
            cve["cvss"] = [{"version": str(score.get("version") or "unknown"), "base_score": score["base"]}]
        epss = risk.get("epss") or {}
        if epss.get("score") is not None:  # OCSF: the score is a decimal string, the percentile a float
            cve["epss"] = {"score": str(epss["score"]), **({"percentile": float(epss["percentile"])}
                                                           if epss.get("percentile") is not None else {})}  # fmt: skip
        detail["cve"] = cve
    else:
        detail["advisory"] = {"uid": issue_id}
    if found.get("reference"):
        detail["references"] = [found["reference"]]
    description = (posture.get("untrusted") or {}).get("description")
    if description:
        detail["desc"] = description
    package = document.get("package")
    fix = posture.get("fix") or {}
    if package:
        affected = {"name": package["name"], "version": package.get("version") or "unknown"}
        affected |= {k: package[k] for k in ("path", "type") if package.get(k)}
        if fix.get("version"):
            affected["fixed_in_version"] = fix["version"]
        detail["affected_packages"] = [affected]
    if fix:
        detail["is_fix_available"] = bool(fix.get("available"))
    if (risk.get("kev") or {}).get("listed"):
        detail["is_exploit_available"] = True  # CISA lists it as exploited in the wild
    return detail


def _compliance(document: dict[str, Any]) -> dict[str, Any]:
    rule, posture = document.get("rule") or {}, document["posture"]
    failing = posture["state"] != "fixed"
    found: dict[str, Any] = {
        "control": rule.get("id") or posture.get("check_id") or "unknown",
        "status_id": COMPLIANCE_FAIL if failing else COMPLIANCE_PASS,
        "status": "Fail" if failing else "Pass",
    }
    if rule.get("ruleset"):
        found["standards"] = [rule["ruleset"]]
    if posture.get("control_refs"):
        found["requirements"] = list(posture["control_refs"])
    return found


def _title(document: dict[str, Any]) -> str:
    rule = document.get("rule") or {}
    untrusted = document["posture"].get("untrusted") or {}
    vulnerability = document.get("vulnerability") or {}
    return str(untrusted.get("title") or rule.get("name") or vulnerability.get("id") or rule.get("id") or "finding")


def event(document: dict[str, Any], tenant: str, version: str) -> dict[str, Any]:
    """One finding's ECS document (with posture.risk) as an OCSF event."""
    posture, host = document["posture"], document.get("host") or {}
    risk = posture.get("risk") or {}
    is_vulnerability = bool(document.get("vulnerability"))
    class_uid = VULNERABILITY_FINDING if is_vulnerability else COMPLIANCE_FINDING
    activity, severity = _activity(posture), _severity(document)
    found: dict[str, Any] = {
        "category_uid": FINDINGS_CATEGORY,
        "class_uid": class_uid,
        "activity_id": activity,
        "type_uid": class_uid * 100 + activity,
        "severity_id": severity,
        "severity": SEVERITY_CAPTION[severity],
        "status_id": _status(posture["state"]),
        "status": posture["state"],
        "time": _ms(document.get("@timestamp")) or _ms(posture["last_seen"]),
        "metadata": {"version": OCSF_VERSION, "uid": posture["fingerprint"], "tenant_uid": tenant,
                     "product": {"name": "CrowdSentinel posture", "vendor_name": "CrowdSentinel", "version": version}},
        "finding_info": {"uid": posture["fingerprint"], "title": _title(document), "types": [posture["layer"]],
                         "first_seen_time": _ms(posture["first_seen"]), "last_seen_time": _ms(posture["last_seen"])},
        "device": {"type_id": DEVICE_UNKNOWN, "uid": host.get("id"), "hostname": host.get("name")},
        "unmapped": {"posture": {k: posture[k] for k in ("layer", "state", "fixed_at", "reopen_count", "conflict",
                                                          "sources", "risk") if posture.get(k) is not None}},
    }  # fmt: skip
    if is_vulnerability:
        found["vulnerabilities"] = [_vulnerability(document, risk)]
    else:
        found["compliance"] = _compliance(document)
    return _compact(found)


def _compact(value: Any) -> Any:
    """Without null values: OCSF leaves an unknown attribute out."""
    if isinstance(value, dict):
        return {k: _compact(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_compact(v) for v in value]
    return value

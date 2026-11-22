"""Findings as DefectDojo's Generic Findings Import (JSON): `posture export -f defectdojo`, then
import the file as scan type "Generic Findings Import".

Only fields DefectDojo's generic parser has long accepted are used. It refuses a file with any
field it does not know, and the newest ones (known_exploited, kev_date, fix_version) would make
older DefectDojo versions refuse the whole import. KEV, SSVC and the due date go in as tags and in
the description instead. `unique_id_from_tool` is posture's fingerprint, so a re-import updates
findings instead of duplicating them, and a fixed finding arrives mitigated.
"""

from __future__ import annotations

from typing import Any

SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
MAX_TEXT = 4000


def _description(document: dict[str, Any], issue: str, risk: dict[str, Any]) -> str:
    posture, host = document["posture"], document.get("host") or {}
    package = document.get("package") or {}
    lines = [f"**Issue:** {issue}", f"**Host:** {host.get('name')} ({host.get('id')})",
             f"**Layer:** {posture['layer']}, state {posture['state']}"]  # fmt: skip
    if package:
        lines.append(f"**Package:** {package.get('name')} {package.get('version') or ''}".rstrip())
    if (risk.get("kev") or {}).get("listed"):
        lines.append(f"**CISA KEV:** listed (added {risk['kev'].get('date_added')})")
    decision = (risk.get("ssvc") or {}).get("decision")
    if decision:
        lines.append(f"**SSVC:** {decision}")
    due = (risk.get("sla") or {}).get("due")
    if due:
        lines.append(f"**Due ({(risk.get('sla') or {}).get('policy') or 'SLA'}):** {due}")
    text = (posture.get("untrusted") or {}).get("description")
    if text:
        lines += ["", text]  # scanner database text: DefectDojo renders it as escaped Markdown
    return "\n".join(lines)[:MAX_TEXT]


def _tags(posture: dict[str, Any], risk: dict[str, Any], severity: str) -> list[str]:
    tags = ["crowdsentinel-posture", posture["layer"]]
    if severity == "unknown":
        tags.append("severity-unknown")
    if (risk.get("kev") or {}).get("listed"):
        tags.append("kev")
    if posture.get("exception_id"):  # accepted, not_affected or false_positive until it ends
        tags += [f"posture-{posture['state'].replace('_', '-')}", f"exception-{posture['exception_id']}"]
    if (risk.get("ssvc") or {}).get("decision"):
        tags.append("ssvc-" + str(risk["ssvc"]["decision"]).replace("*", "-star"))  # track* -> ssvc-track-star
    return tags


def _component(package: dict[str, Any], fix: dict[str, Any]) -> dict[str, Any]:
    """The affected package and the version that fixes it, as DefectDojo names them."""
    found: dict[str, Any] = {}
    if package:
        found["component_name"] = str(package.get("name"))[:500]
        if package.get("version"):
            found["component_version"] = str(package["version"])[:100]
        if package.get("path"):
            found["file_path"] = str(package["path"])[:4000]
    if fix.get("version"):
        found["mitigation"] = f"Update {package.get('name') or 'the package'} to {fix['version']} or later."
    return found


def _scores(vulnerability: dict[str, Any], risk: dict[str, Any]) -> dict[str, Any]:
    """CVSS v3 base score and EPSS, when the finding has them."""
    found: dict[str, Any] = {}
    score = vulnerability.get("score") or {}
    if score.get("base") is not None and str(score.get("version", "")).startswith("3"):
        found["cvssv3_score"] = float(score["base"])
    epss = risk.get("epss") or {}
    if epss.get("score") is not None:
        found["epss_score"] = float(epss["score"])
        if epss.get("percentile") is not None:
            found["epss_percentile"] = float(epss["percentile"])
    return found


def finding(document: dict[str, Any]) -> dict[str, Any]:
    """One posture finding (ECS with posture.risk) as a DefectDojo generic finding."""
    posture, vulnerability, rule = document["posture"], document.get("vulnerability") or {}, document.get("rule") or {}
    risk, fix, package = posture.get("risk") or {}, posture.get("fix") or {}, document.get("package") or {}
    issue = str(vulnerability.get("id") or rule.get("id") or posture.get("check_id") or "finding")
    severity = str(vulnerability.get("severity") or rule.get("severity") or "unknown")
    title = str((posture.get("untrusted") or {}).get("title") or rule.get("name") or issue)
    host = (document.get("host") or {}).get("name") or (document.get("host") or {}).get("id")
    found: dict[str, Any] = {
        "title": f"{issue} on {host}: {title}"[:500] if title != issue else f"{issue} on {host}"[:500],
        "severity": SEVERITY.get(severity, "Info"),
        "description": _description(document, issue, risk),
        "date": str(posture["first_seen"])[:10],
        "active": posture["state"] in ("new", "open", "reopened"),  # not fixed, not excepted
        "verified": False,
        "unique_id_from_tool": posture["fingerprint"],
        "vuln_id_from_tool": issue[:500],
        "tags": _tags(posture, risk, severity),
    }
    if issue.startswith("CVE-"):
        found["cve"] = issue
    found.update(_component(package, fix))
    reference = vulnerability.get("reference") or rule.get("reference")
    if reference:
        found["references"] = str(reference)[:MAX_TEXT]
    found.update(_scores(vulnerability, risk))
    if posture["state"] == "fixed":
        found["is_mitigated"] = True
        if posture.get("fixed_at"):
            found["mitigated"] = str(posture["fixed_at"])
    return found

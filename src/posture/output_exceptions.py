"""Table and summary output for exceptions and VEX (src/posture/exceptions.py)."""

from __future__ import annotations

from typing import Any

from src.posture.output import _table


def _rule(rule: dict[str, Any]) -> str:
    if rule.get("fingerprint"):
        return f"finding {rule['fingerprint'][:16]}"
    where = rule.get("host") or "every host"
    package = rule.get("package_name")
    if package:
        package = f"{rule['package_type'] + ':' if rule.get('package_type') else ''}{package}"
        package += f"@{rule['package_version']}" if rule.get("package_version") else ""
    return f"{rule['issue_id']} in {package or 'every package'} on {where}"


def _scope(scope: dict[str, Any]) -> str:
    parts = [f"{scope['fingerprints']} named finding(s)"] if scope["fingerprints"] else []
    if scope["issue_count"]:
        hosts = scope["hosts"] if isinstance(scope["hosts"], str) else ", ".join(scope["hosts"])
        packages = scope["packages"] if isinstance(scope["packages"], str) else ", ".join(scope["packages"][:10])
        parts.append(f"{scope['issue_count']} issue(s) ({', '.join(scope['issues'][:5])}{' ...' if scope['issue_count'] > 5 else ''}) "
                     f"on {hosts}, in {packages}")  # fmt: skip
    return "; ".join(parts)


def _request(data: dict[str, Any]) -> str:
    matches = data.get("matches_now") or {}
    lines = [f"Exception {data['exception_id']} ({data['kind']}, until {data['until']}): {data['state']}",
             f"  owner: {data['owner']}; requested by {data['requested_by']}",
             f"  justification: {data['justification']}",
             *([f"  compensating: {data['compensating']}"] if data.get("compensating") else []),
             f"  covers: {_scope(data['scope'])}",
             f"  {data['rule_count']} rule(s): " + "; ".join(_rule(r) for r in data["rules"][:5])
             + (" ..." if data["rule_count"] > 5 else ""),
             f"  matches {matches.get('findings', 0)} finding(s) now",
             f"  sha256 {data['sha256']}"]  # fmt: skip
    if data.get("vex"):
        vex = data["vex"]
        lines.append(f"  from {vex['format']} {vex['id'] or ''} by {vex['author'] or 'unknown'}; "
                     f"{vex['other']} statement(s) of other status ignored")  # fmt: skip
    if data.get("state") == "requested":
        lines.append(
            f"  approve: crowdsentinel posture exception approve {data['exception_id']} --sha256 {data['sha256']}"
        )
    return "\n".join(lines)


def _decision(data: dict[str, Any]) -> str:
    applied = data.get("applied") or {}
    if "by" in data and "reason" in data:
        head = f"Exception {data['exception_id']} revoked by {data['by']}: {data['reason']}"
    else:
        head = (
            f"Exception {data['exception_id']} approved by {data.get('signer') or data['approver']} ({data['method']})"
        )
    return f"{head}\n  now: {applied.get('excepted', 0)} finding(s) excepted, {applied.get('reopened', 0)} reopened"


def _listing(data: dict[str, Any]) -> str:
    rows = [(r["exception_id"], r["state"], r.get("kind", "-"), (r.get("until") or "-")[:10], r.get("owner", "-"),
             str(r.get("findings", "-")), r.get("approver") or "-") for r in data["exceptions"]]  # fmt: skip
    if not rows:
        return "No exceptions."
    return _table(("EXCEPTION", "STATE", "KIND", "UNTIL", "OWNER", "FINDINGS", "APPROVER"), rows)


def _show(data: dict[str, Any]) -> str:
    text = _request(data)
    if data.get("problem"):
        text += f"\n  problem: {data['problem']}"
    return text


RENDERERS = {
    "exception_request": {"table": _request, "summary": _request},
    "exception_decision": {"table": _decision, "summary": _decision},
    "exceptions": {"table": _listing, "summary": _listing},
    "exception_show": {"table": _show, "summary": _show},
}

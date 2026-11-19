"""Argument policies of the upstream presets whose tools are lookups (src/posture/upstreams.py):
for each offered tool, the arguments it takes and the kind each must be. Everything else is
refused before it reaches the upstream: an unknown tool or argument, a missing required one, a
value of the wrong kind."""

from __future__ import annotations

import re
from typing import Any

from src.posture.errors import PostureError


class UpstreamError(PostureError):
    """An upstream call was refused by policy or failed."""


# ComplianceAsCode content-mcp (preset `cac`): argument -> (kind, required)
CAC_TOOLS: dict[str, dict[str, tuple[str, bool]]] = {
    "list_products": {},
    "list_profiles": {"product": ("product", False)},
    "get_profile_details": {"profile_id": ("id", True), "product": ("product", True)},
    "search_rules": {"query": ("text", False), "product": ("product", False), "severity": ("severity", False),
                     "limit": ("limit", False)},
    "get_rule_details": {"rule_id": ("id", True), "product": ("product", False)},
    "get_rule_product_availability": {"rule_id": ("id", True)},
    "list_controls": {"product": ("product", False)},
    "get_control_details": {"control_id": ("id", True), "product": ("product", False)},
    "search_control_requirements": {"query": ("text", True), "control_id": ("id", False), "product": ("product", False)},
}  # fmt: skip
CAC_FIXED = {"get_rule_details": {"include_rendered": False, "rendered_detail": "metadata"}}  # no build artefacts
CAC_SEVERITIES = ("low", "medium", "high", "unknown")

# Fleet's fleet-mcp (preset `fleet`): the read-only host, inventory, policy and vulnerability tools.
# Never offered: prepare_live_query, run_live_query (osquery on devices: IR's domain), get_queries,
# get_vetted_queries, get_osquery_schema, refresh_osquery_schema (it fetches from GitHub),
# get_host_users (local accounts). fleet-mcp takes every argument as a string.
_FILTERS = {"fleet": ("name", False), "label": ("name", False), "platform": ("platform", False),
            "status": ("status", False), "query": ("text", False), "per_page": ("page", False)}  # fmt: skip
FLEET_TOOLS: dict[str, dict[str, tuple[str, bool]]] = {
    "get_total_system_count": {},
    "get_aggregate_platforms": {},
    "get_fleets": {},
    "get_labels": {},
    "get_policies": {},
    "get_endpoints": {**_FILTERS, "policy_id": ("number", False), "policy_response": ("pass_fail", False)},
    "get_host": {"host_id": ("number", False), "identifier": ("text", False)},
    "get_host_policies": {"host_id": ("number", False), "identifier": ("text", False), "response": ("pass_fail", False)},
    "get_software": {"host_id": ("number", False), "host_identifier": ("text", False), "fleet": ("name", False),
                     "platform": ("platform", False), "vulnerable": ("boolean", False), "query": ("text", False),
                     "source": ("token", False), "extension_for": ("token", False), "per_page": ("page", False)},
    "get_policy_compliance": {"policy_id": ("number", True), "fleet": ("name", False)},
    "get_policy_hosts": {**_FILTERS, "policy_id": ("number", True), "response": ("pass_fail", False)},
    "get_vulnerability_impact": {"cve_id": ("cve", True)},
    "get_vulnerability_hosts": {**_FILTERS, "cve_id": ("cve", True)},
}  # fmt: skip

_PATTERNS = {
    "product": (
        re.compile(r"^[a-z0-9][a-z0-9_]{0,31}$"),
        "a content identifier (lower-case letters, digits, underscores)",
    ),
    "id": (re.compile(r"^[a-z0-9][a-z0-9_]{0,127}$"), "a content identifier (lower-case letters, digits, underscores)"),
    "token": (re.compile(r"^[a-z0-9][a-z0-9_]{0,63}$"), "lower-case letters, digits and underscores"),
    "number": (re.compile(r"^[1-9][0-9]{0,11}$"), "a positive whole number"),
    "cve": (re.compile(r"^CVE-\d{4}-\d{4,7}$"), "a CVE id (CVE-2024-3094)"),
}
_CHOICES = {
    "severity": CAC_SEVERITIES,
    "pass_fail": ("passing", "failing"),
    "boolean": ("true", "false"),
    "status": ("online", "offline", "new", "missing", "mia"),
    "platform": ("macos", "windows", "linux", "chromeos"),
}  # fmt: skip  (the platforms fleet-mcp takes)
_TEXT = {"text": 200, "name": 100}


def check_cac(tool: str, given: dict[str, Any]) -> dict[str, Any]:
    """The arguments posture sends to a content-mcp lookup."""
    return {**_checked("cac", CAC_TOOLS, tool, given), **CAC_FIXED.get(tool, {})}


def check_fleet(tool: str, given: dict[str, Any]) -> dict[str, Any]:
    """The arguments posture sends to a fleet-mcp tool (all strings, as fleet-mcp takes them)."""
    return {key: str(value) for key, value in _checked("fleet", FLEET_TOOLS, tool, given).items()}


def _checked(
    preset: str, table: dict[str, dict[str, tuple[str, bool]]], tool: str, given: dict[str, Any]
) -> dict[str, Any]:
    spec = table.get(tool)
    if spec is None:
        raise UpstreamError(f"{tool} is not a {preset} tool posture offers ({', '.join(table)})")
    if extra := sorted(k for k, v in given.items() if k not in spec and v not in (None, "")):
        raise UpstreamError(f"{tool} takes no {', '.join(extra)}")
    checked: dict[str, Any] = {}
    for key, (kind, required) in spec.items():
        value = given.get(key)
        if value in (None, ""):
            if required:
                raise UpstreamError(f"{tool} needs {key}")
            continue
        checked[key] = _value(key, kind, value)
    return checked


def _value(key: str, kind: str, value: Any) -> Any:
    if kind in ("limit", "page"):
        top = 100 if kind == "limit" else 200  # fleet-mcp clamps pages to 200
        number = value if isinstance(value, int) else int(value) if str(value).isdigit() else None
        if isinstance(value, bool) or number is None or not 1 <= number <= top:
            raise UpstreamError(f"{key}: a whole number from 1 to {top}")
        return number
    text = str(value).strip()
    if kind in _CHOICES:
        if text.lower() not in _CHOICES[kind]:
            raise UpstreamError(f"{key}: one of {', '.join(_CHOICES[kind])}")
        return text.lower()
    if kind in _TEXT:
        if not 1 <= len(text) <= _TEXT[kind] or not text.isprintable():
            raise UpstreamError(f"{key}: 1 to {_TEXT[kind]} printable characters")
        return text
    pattern, meaning = _PATTERNS[kind]
    if not pattern.fullmatch(text):
        raise UpstreamError(f"{key}: {meaning}")
    return text

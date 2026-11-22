"""MCP tools of the `fleet` upstream (Fleet's fleet-mcp): hosts, software inventory, policy
compliance and CVE exposure from the organisation's Fleet, read with an API-only observer token.
Each is `<upstream>_<tool>` with posture's argument policy in front (src/posture/upstream_policy.py
`check_fleet`); replies are upstream data under `untrusted`. Live queries are never offered.

No `from __future__ import annotations` (FastMCP builds schemas from the hints).
"""

from collections.abc import Callable
from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from src.posture import upstreams
from src.posture.service import ServiceContext
from src.posture.tools.readonly import _guarded

# reads the organisation's Fleet (another service); changes nothing there
FLEET_READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
TAGS = {"posture", "upstream"}
Text = str | None


def _tools(call: Callable[[str, dict[str, Any]], Any]) -> dict[str, Callable[..., Any]]:  # noqa: C901 - one small function per tool
    async def get_total_system_count() -> dict[str, Any]:
        """How many hosts are enrolled in Fleet."""
        return await call("get_total_system_count", {})

    async def get_aggregate_platforms() -> dict[str, Any]:
        """Enrolled hosts by platform (darwin, windows, ubuntu, rhel, ...)."""
        return await call("get_aggregate_platforms", {})

    async def get_fleets() -> dict[str, Any]:
        """Fleet's teams (fleets) with their ids."""
        return await call("get_fleets", {})

    async def get_labels() -> dict[str, Any]:
        """Fleet's host labels."""
        return await call("get_labels", {})

    async def get_policies() -> dict[str, Any]:
        """Fleet's policies (yes/no compliance checks) with pass/fail host counts."""
        return await call("get_policies", {})

    async def get_endpoints(fleet: Text = None, label: Text = None, platform: Text = None, status: Text = None,  # noqa: PLR0913 - an MCP tool (fleet-mcp's): its parameters are the tool's input schema
                            query: Text = None, policy_id: Text = None, policy_response: Text = None,
                            per_page: Text = None) -> dict[str, Any]:  # fmt: skip
        """Hosts, filtered by fleet, label, platform, status (online, offline, new, missing, mia),
        a search (hostname, serial, IP, user) or a policy's pass/fail."""
        return await call("get_endpoints", {"fleet": fleet, "label": label, "platform": platform, "status": status,
                                            "query": query, "policy_id": policy_id, "policy_response": policy_response,
                                            "per_page": per_page})  # fmt: skip

    async def get_host(host_id: Text = None, identifier: Text = None) -> dict[str, Any]:
        """One host's details, by id or by hostname, UUID or serial."""
        return await call("get_host", {"host_id": host_id, "identifier": identifier})

    async def get_host_policies(host_id: Text = None, identifier: Text = None, response: Text = None) -> dict[str, Any]:
        """Every policy's result on one host (pass, fail, not run)."""
        return await call("get_host_policies", {"host_id": host_id, "identifier": identifier, "response": response})

    async def get_software(host_id: Text = None, host_identifier: Text = None, fleet: Text = None,  # noqa: PLR0913 - an MCP tool (fleet-mcp's): its parameters are the tool's input schema
                           platform: Text = None, vulnerable: Text = None, query: Text = None, source: Text = None,
                           extension_for: Text = None, per_page: Text = None) -> dict[str, Any]:  # fmt: skip
        """Software from Fleet's stored inventory: one host's packages with their CVEs, or titles
        across hosts (optionally only vulnerable ones, `vulnerable`: true)."""
        return await call("get_software", {"host_id": host_id, "host_identifier": host_identifier, "fleet": fleet,
                                           "platform": platform, "vulnerable": vulnerable, "query": query,
                                           "source": source, "extension_for": extension_for, "per_page": per_page})  # fmt: skip

    async def get_policy_compliance(policy_id: str, fleet: Text = None) -> dict[str, Any]:
        """One policy's pass/fail counts, across Fleet or for one fleet."""
        return await call("get_policy_compliance", {"policy_id": policy_id, "fleet": fleet})

    async def get_policy_hosts(policy_id: str, response: Text = None, fleet: Text = None, label: Text = None,  # noqa: PLR0913 - an MCP tool (fleet-mcp's): its parameters are the tool's input schema
                               platform: Text = None, status: Text = None, query: Text = None,
                               per_page: Text = None) -> dict[str, Any]:  # fmt: skip
        """The hosts passing or failing one policy."""
        return await call("get_policy_hosts", {"policy_id": policy_id, "response": response, "fleet": fleet,
                                               "label": label, "platform": platform, "status": status, "query": query,
                                               "per_page": per_page})  # fmt: skip

    async def get_vulnerability_impact(cve_id: str) -> dict[str, Any]:
        """How many hosts one CVE affects."""
        return await call("get_vulnerability_impact", {"cve_id": cve_id})

    async def get_vulnerability_hosts(cve_id: str, fleet: Text = None, label: Text = None, platform: Text = None,
                                      status: Text = None, query: Text = None, per_page: Text = None) -> dict[str, Any]:  # fmt: skip
        """The hosts one CVE affects."""
        return await call("get_vulnerability_hosts", {"cve_id": cve_id, "fleet": fleet, "label": label,
                                                      "platform": platform, "status": status, "query": query,
                                                      "per_page": per_page})  # fmt: skip

    functions = (get_total_system_count, get_aggregate_platforms, get_fleets, get_labels, get_policies, get_endpoints,
                 get_host, get_host_policies, get_software, get_policy_compliance, get_policy_hosts,
                 get_vulnerability_impact, get_vulnerability_hosts)  # fmt: skip
    return {f.__name__: f for f in functions}


def register_fleet(mcp: FastMCP, ctx: ServiceContext, name: str, allow: tuple[str, ...]) -> None:
    from src.posture.tools.upstreams import _guarded_async

    async def call(tool: str, given: dict[str, Any]) -> dict[str, Any]:
        checked = _guarded(lambda: upstreams.check_fleet(tool, given))
        return await _guarded_async(ctx, name, tool, checked)

    for tool, function in _tools(call).items():
        if tool in allow:
            mcp.tool(name=f"{name}_{tool}", annotations=FLEET_READ, tags=TAGS)(function)

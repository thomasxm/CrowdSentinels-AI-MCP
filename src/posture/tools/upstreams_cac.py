"""MCP tools of the `cac` upstream (ComplianceAsCode content-mcp): read-only lookups in the pinned
content release, each `<upstream>_<tool>` with posture's argument policy in front
(src/posture/upstreams.py `check_cac`). Replies are upstream data under `untrusted`.

No `from __future__ import annotations` (FastMCP builds schemas from the hints).
"""

from collections.abc import Callable
from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from src.posture import upstreams
from src.posture.service import ServiceContext
from src.posture.tools.readonly import _guarded

# reads the pinned content on the controller only
CAC_READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
TAGS = {"posture", "upstream"}


def _tools(call: Callable[[str, dict[str, Any]], Any]) -> dict[str, Callable[..., Any]]:
    async def list_products() -> dict[str, Any]:
        """Products the pinned ComplianceAsCode content covers (rhel9, ubuntu2404, ...)."""
        return await call("list_products", {})

    async def list_profiles(product: str | None = None) -> dict[str, Any]:
        """Benchmark profiles (CIS, STIG, ANSSI, ...), for one product or all."""
        return await call("list_profiles", {"product": product})

    async def get_profile_details(profile_id: str, product: str) -> dict[str, Any]:
        """One profile of one product: its description and the rules it selects."""
        return await call("get_profile_details", {"profile_id": profile_id, "product": product})

    async def search_rules(
        query: str | None = None, product: str | None = None, severity: str | None = None, limit: int | None = None
    ) -> dict[str, Any]:
        """Rules by keyword (id, title, description), product and severity (low, medium, high, unknown)."""
        return await call("search_rules", {"query": query, "product": product, "severity": severity, "limit": limit})

    async def get_rule_details(rule_id: str, product: str | None = None) -> dict[str, Any]:
        """What a rule checks, why, how it is fixed, and its references (CIS, NIST, STIG ids):
        the explanation of a failed OpenSCAP rule (`xccdf_org.ssgproject.content_rule_<rule_id>`)."""
        return await call("get_rule_details", {"rule_id": rule_id, "product": product})

    async def get_rule_product_availability(rule_id: str) -> dict[str, Any]:
        """The products and profiles a rule is in."""
        return await call("get_rule_product_availability", {"rule_id": rule_id})

    async def list_controls(product: str | None = None) -> dict[str, Any]:
        """Control frameworks the content maps to rules (cis_debian12, nist_rhel9, pcidss_4, ...)."""
        return await call("list_controls", {"product": product})

    async def get_control_details(control_id: str, product: str | None = None) -> dict[str, Any]:
        """A control framework's requirements and the rules each maps to."""
        return await call("get_control_details", {"control_id": control_id, "product": product})

    async def search_control_requirements(
        query: str, control_id: str | None = None, product: str | None = None
    ) -> dict[str, Any]:
        """Requirements whose text matches, across frameworks or in one."""
        return await call("search_control_requirements", {"query": query, "control_id": control_id, "product": product})

    return {f.__name__: f for f in (list_products, list_profiles, get_profile_details, search_rules, get_rule_details,
                                    get_rule_product_availability, list_controls, get_control_details,
                                    search_control_requirements)}  # fmt: skip


def register_cac(mcp: FastMCP, ctx: ServiceContext, name: str, allow: tuple[str, ...]) -> None:
    from src.posture.tools.upstreams import _guarded_async

    async def call(tool: str, given: dict[str, Any]) -> dict[str, Any]:
        checked = _guarded(lambda: upstreams.check_cac(tool, given))
        return await _guarded_async(ctx, name, tool, checked)

    for tool, function in _tools(call).items():
        if tool in allow:
            mcp.tool(name=f"{name}_{tool}", annotations=CAC_READ, tags=TAGS)(function)

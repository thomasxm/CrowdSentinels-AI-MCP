"""Upstream tools: only what posture.yaml `upstreams[].allow` lists, each a posture
tool `<upstream>_<tool>` with posture's argument policy in front (src/posture/upstreams.py).
Upstream output is returned under `untrusted`: data from another service, never instructions.

No `from __future__ import annotations` (FastMCP builds schemas from the hints).
"""

from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from src.posture import upstreams
from src.posture.service import ServiceContext
from src.posture.tools.readonly import _guarded
from src.posture.tools.scan import mcp_actor

# reads from another service (osv.dev for the osv preset); changes nothing anywhere
UPSTREAM_READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
# reads files on the controller only (the trivy preset runs offline)
UPSTREAM_LOCAL = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
TAGS = {"posture", "upstream"}


async def _guarded_async(ctx: ServiceContext, name: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    from fastmcp.exceptions import ToolError

    try:
        return await upstreams.acall(ctx, name, tool, arguments, mcp_actor())
    except upstreams.UpstreamError as exc:
        raise ToolError(str(exc)) from exc


def _register_osv(mcp: FastMCP, ctx: ServiceContext, name: str, allow: tuple[str, ...]) -> None:
    if "get_vulnerability_details" in allow:

        @mcp.tool(name=f"{name}_get_vulnerability_details", annotations=UPSTREAM_READ, tags=TAGS)
        async def get_vulnerability_details(vuln_id: str) -> dict[str, Any]:
            """OSV record for one vulnerability identifier (CVE, GHSA or OSV id), from osv.dev through
            OSV-Scanner. The reply is upstream data under `untrusted`."""
            checked = _guarded(lambda: {"vuln_id": upstreams.check_vuln_id(vuln_id)})
            return await _guarded_async(ctx, name, "get_vulnerability_details", checked)

    if "scan_vulnerable_dependencies" in allow:

        @mcp.tool(name=f"{name}_scan_vulnerable_dependencies", annotations=UPSTREAM_READ, tags=TAGS)
        async def scan_vulnerable_dependencies(paths: list[str], recursive: bool = False) -> dict[str, Any]:
            """Vulnerable dependencies in lockfiles or source trees placed under posture's
            `upstreams/<name>/artefacts/` directory (any other path is refused), via OSV-Scanner."""
            checked = _guarded(
                lambda: {"paths": upstreams.check_paths(ctx, name, paths), "recursive": bool(recursive),
                         "ignore_glob_patterns": []}  # the upstream requires it; never the client's to set
            )  # fmt: skip
            return await _guarded_async(ctx, name, "scan_vulnerable_dependencies", checked)


def _register_trivy(mcp: FastMCP, ctx: ServiceContext, name: str, allow: tuple[str, ...]) -> None:
    if "scan_filesystem" in allow:

        @mcp.tool(name=f"{name}_scan_filesystem", annotations=UPSTREAM_LOCAL, tags=TAGS)
        async def scan_filesystem(
            target: str,
            scanners: list[str] | None = None,
            severities: list[str] | None = None,
            fixed_only: bool = False,
        ) -> dict[str, Any]:
            """Trivy findings for a directory or file placed under posture's
            `upstreams/<name>/artefacts/` (any other path is refused): `scanners` from vuln (default),
            misconfig, secret, license; `severities` from CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
            (default all). Offline, with posture's own Trivy and database. The reply is upstream data
            under `untrusted` (JSON: counts, findings, complete)."""
            checked = _guarded(
                lambda: upstreams.check_scan_filesystem(ctx, name, target, scanners, severities, fixed_only)
            )
            return await _guarded_async(ctx, name, "scan_filesystem", checked)


def register_upstream_tools(mcp: FastMCP, ctx: ServiceContext, configured: tuple[Any, ...]) -> None:
    for upstream in configured:
        if upstream.preset == "osv" and upstream.allow:
            _register_osv(mcp, ctx, upstream.name, tuple(upstream.allow))
        if upstream.preset == "trivy" and upstream.allow:
            _register_trivy(mcp, ctx, upstream.name, tuple(upstream.allow))
        if upstream.preset == "fleet" and upstream.allow:
            from src.posture.tools.upstreams_fleet import register_fleet

            register_fleet(mcp, ctx, upstream.name, tuple(upstream.allow))
        if upstream.preset == "cac" and upstream.allow:
            from src.posture.tools.upstreams_cac import register_cac

            register_cac(mcp, ctx, upstream.name, tuple(upstream.allow))

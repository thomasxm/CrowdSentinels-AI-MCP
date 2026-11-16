"""BloodHound CE tools: the organisation's own instance, through least-privilege tokens
(src/posture/bloodhound.py). No `from __future__ import annotations` (FastMCP builds schemas from
the hints)."""

from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from src.posture import bloodhound
from src.posture.service import ServiceContext
from src.posture.tools.readonly import _guarded

# reads from the organisation's BloodHound server; changes nothing anywhere
BLOODHOUND_READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
TAGS = {"posture", "bloodhound"}


def register_bloodhound_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    @mcp.tool(name="posture_bloodhound_check", annotations=BLOODHOUND_READ, tags=TAGS)
    def posture_bloodhound_check() -> dict[str, Any]:
        """Whether posture can use the organisation's BloodHound CE: the server's version, and for
        each configured token its user and roles. Ready when the read token's user is Read-Only
        (and the upload token's, if set, Upload-Only); a token with more rights is refused."""
        return _guarded(lambda: bloodhound.check(ctx))

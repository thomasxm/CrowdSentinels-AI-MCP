"""Posture MCP server over a real MCP session (FastMCP in-memory transport)."""

from __future__ import annotations

import json
import sys

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from src.posture.server import SERVER_NAME, build_server
from src.version import __version__

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11 (ansible-core controller floor)"
)

EXPECTED_TOOLS = {"posture_doctor", "posture_scope_summary", "posture_inventory_resolve", "posture_findings_query"}


def _payload(content) -> dict:
    return json.loads(content[0].text)


@pytest.mark.asyncio
async def test_tool_surface_is_read_only(configured_home):
    async with Client(build_server()) as client:
        tools = await client.list_tools()
    assert {tool.name for tool in tools} == EXPECTED_TOOLS
    assert all(tool.annotations is not None and tool.annotations.readOnlyHint for tool in tools)
    assert not any(tool.name.startswith("remediate_") for tool in tools)


@pytest.mark.asyncio
async def test_inventory_resolve_refuses_out_of_scope_hosts(configured_home):
    async with Client(build_server()) as client:
        content = await client.call_tool("posture_inventory_resolve", {"selector": "group:linux"})
    data = _payload(content)
    assert [h["name"] for h in data["in_scope"]] == ["web01.corp.example"]
    refused = {r["name"]: r["reasons"] for r in data["refused"]}
    assert refused["db01.corp.example"] == ["excluded_cidr:192.0.2.128/25:192.0.2.200"]
    assert "never-exposed-fixture-value" not in content[0].text


@pytest.mark.asyncio
async def test_invalid_selector_is_a_tool_error(configured_home):
    async with Client(build_server()) as client:
        with pytest.raises(ToolError, match="selector"):
            await client.call_tool("posture_inventory_resolve", {"selector": "group:../../etc"})


@pytest.mark.asyncio
async def test_doctor_and_scope_summary(configured_home):
    async with Client(build_server()) as client:
        doctor = _payload(await client.call_tool("posture_doctor", {}))
        scope = _payload(await client.call_tool("posture_scope_summary", {}))
    assert doctor["ready"] is True
    assert scope["status"] == "active"
    assert scope["include"]["cidrs"] == ["192.0.2.0/24"]
    assert scope["network_scanning_allowed"] is False


@pytest.mark.asyncio
async def test_missing_scope_is_reported_not_hidden(posture_home):
    async with Client(build_server()) as client:
        scope = _payload(await client.call_tool("posture_scope_summary", {}))
    assert scope["status"] == "missing"


def test_server_identity():
    server = build_server()
    assert server.name == SERVER_NAME == "crowdsentinel-posture-mcp-server"
    assert server._mcp_server.version == __version__

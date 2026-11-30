"""API contract: the instructions a real server subprocess sends on connect, over MCP/HTTP.

A unit test can only check the string; this checks the wire: the initialize result carries the
instructions, and every tool they name is one this server serves, apart from the tools the
instructions themselves say need optional configuration (Velociraptor, Elasticsearch ES|QL).
"""

import re

import pytest
from fastmcp import Client

from src.server_instructions import SERVER_INSTRUCTIONS

# tools the instructions name as needing configuration this suite's server may not have
OPTIONAL = {"correlate_siem_with_endpoint", "list_esql_hunts", "execute_esql_hunt"}


@pytest.mark.asyncio
async def test_the_instructions_arrive_on_connect_and_name_only_served_tools(mcp_server_proc):
    async with Client(mcp_server_proc.url) as client:
        instructions = client.initialize_result.instructions
        served = {tool.name for tool in await client.list_tools()}
    assert instructions == SERVER_INSTRUCTIONS
    named = set(re.findall(r"\b[a-z]+(?:_[a-z0-9]+)+\b", SERVER_INSTRUCTIONS))
    required = {name for name in named if name not in OPTIONAL and not name.startswith("velociraptor_")}
    assert required, "the instructions name no tools"
    assert sorted(required - served) == [], f"named but not served: {sorted(required - served)}"

"""E2E: a complete analyst session from the user's perspective.

Strategy mapping: "an E2E test takes a user's perspective from a user
clicking a button ... through to the user logging off." The user of an MCP
server is an MCP client (Claude Desktop, Claude Code, any agent), so the
journey uses the real fastmcp Client over streamable-http — every step
crosses the actual TCP socket into the actual server subprocess backed by a
real Elasticsearch:

    connect -> discover tools -> triage seeded attack -> pivot on the
    attacker -> survive a mistake -> log off

The dataset is the fixed scenario in tests/suite/seed.py, so every
assertion is deterministic.
"""

import pytest
from fastmcp import Client
from tests.suite.seed import ATTACKER_IP, VICTIM_HOST


@pytest.mark.asyncio
async def test_full_analyst_journey(mcp_server_proc, seeded_index):
    async with Client(mcp_server_proc.url) as client:
        # -- The analyst connects (session establishment is the "login") ----
        await client.ping()

        # -- Discovers what the server offers ------------------------------
        tools = await client.list_tools()
        tool_names = {t.name for t in tools}
        assert "search_documents" in tool_names
        assert "get_cluster_health" in tool_names
        assert len(tool_names) >= 50

        # -- Checks the SIEM is healthy before trusting results ------------
        health = await client.call_tool("get_cluster_health", {})
        assert any(s in str(health) for s in ("green", "yellow")), f"Cluster unhealthy: {str(health)[:200]}"

        # -- Hunts the brute force in the seeded data -----------------------
        hunt = await client.call_tool(
            "search_documents",
            {
                "index": seeded_index,
                "body": {"query": {"term": {"event.code": "4625"}}, "size": 10},
            },
        )
        hunt_text = str(hunt)
        assert ATTACKER_IP in hunt_text, "Hunt failed to surface the attacker IP"
        assert VICTIM_HOST in hunt_text, "Hunt failed to surface the victim host"

        # -- Pivots on the attacker IP across the index ---------------------
        pivot = await client.call_tool(
            "search_documents",
            {
                "index": seeded_index,
                "body": {"query": {"term": {"source.ip": ATTACKER_IP}}, "size": 10},
            },
        )
        assert "4625" in str(pivot), "Pivot lost the failed-logon events"

        # -- Fat-fingers a query; the mistake comes back as structured error
        # content (the server deliberately answers rather than raising, so an
        # AI analyst can read the failure and correct itself)...
        mistake = await client.call_tool("search_documents", {"index": seeded_index, "body": {"query": {"borken": {}}}})
        assert "error" in str(mistake).lower(), f"Bad query must surface an error, got: {str(mistake)[:200]}"

        # -- ...and keeps working after the mistake --------------------------
        recheck = await client.call_tool("get_cluster_health", {})
        assert any(s in str(recheck) for s in ("green", "yellow"))

    # -- Logged off: client context closed; server must still be healthy ----
    assert mcp_server_proc.is_alive(), "Server died when the client disconnected"


@pytest.mark.asyncio
async def test_journey_is_fully_traced(mcp_server_proc, seeded_index):
    """'POST request being sent and traces stored correctly' — the whole
    journey must be reconstructable from the server log alone."""
    before = mcp_server_proc.read_log()

    async with Client(mcp_server_proc.url) as client:
        await client.call_tool("get_cluster_health", {})
        await client.call_tool(
            "search_documents",
            {"index": seeded_index, "body": {"query": {"match_all": {}}, "size": 1}},
        )

    trace = mcp_server_proc.read_log()[len(before) :]
    assert "get_cluster_health" in trace, "Health check missing from trace"
    assert "search_documents" in trace, "Search missing from trace"


@pytest.mark.asyncio
async def test_two_analysts_do_not_interfere(mcp_server_proc, seeded_index):
    """Concurrent sessions are the norm (one human, many agents)."""
    async with Client(mcp_server_proc.url) as one, Client(mcp_server_proc.url) as two:
        first = await one.call_tool(
            "search_documents",
            {"index": seeded_index, "body": {"query": {"term": {"event.code": "4625"}}, "size": 10}},
        )
        second = await two.call_tool(
            "search_documents",
            {"index": seeded_index, "body": {"query": {"term": {"event.code": "4688"}}, "size": 10}},
        )
        assert ATTACKER_IP in str(first)
        assert "whoami" in str(second).lower()

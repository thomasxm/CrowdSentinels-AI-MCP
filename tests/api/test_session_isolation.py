"""One client's session must never take down the server for every other client.

Every streamable-http session runs in one task group shared by the whole server. In mcp
1.9.2 an error escaping any one session cancelled that group, and from then on the server
answered every request with HTTP 500 until it was restarted, while the process stayed up.
These run against `disposable_mcp_server`: on a broken SDK they wedge the server they hit.
"""

import asyncio

import httpx
import pytest
from fastmcp import Client
from tests.suite.mcp_http import MCPHttpSession, parse_mcp_body

CONNECT_AND_LEAVE = 3  # the crash is a race; on mcp 1.9.2 the first round already hits it


def _a_new_client_is_served(url: str, what: str) -> None:
    fresh = MCPHttpSession(url=url)
    try:
        fresh.initialize()
        tools = fresh.list_tools()["result"]["tools"]
    except httpx.HTTPStatusError as exc:
        pytest.fail(f"{what} broke the server for the next client: {exc}")
    assert fresh.session_id and tools


def test_a_client_that_connects_and_leaves_never_breaks_the_server(disposable_mcp_server):
    """The Python MCP client's shutdown closed its session mid-read; the error escaped."""

    async def connect_and_leave() -> str:
        async with Client(disposable_mcp_server.url) as client:
            return client.initialize_result.serverInfo.name

    for _ in range(CONNECT_AND_LEAVE):
        assert asyncio.run(connect_and_leave()) == "crowdsentinel-mcp-server"
        _a_new_client_is_served(disposable_mcp_server.url, "a client that connected and left")
    assert disposable_mcp_server.is_alive()


def test_an_unknown_jsonrpc_method_gets_an_error_and_never_breaks_the_server(disposable_mcp_server):
    """mcp 1.9.2 answered 200 with an empty stream and let the session's error escape."""
    session = MCPHttpSession(url=disposable_mcp_server.url)
    session.initialize()

    reply = parse_mcp_body(session.post("definitely/not-a-method"))

    assert "error" in reply and "result" not in reply, reply
    _a_new_client_is_served(disposable_mcp_server.url, "an unknown JSON-RPC method")

"""API-tier fixtures: raw MCP-over-HTTP sessions against the real server."""

import pytest
from tests.suite.mcp_http import MCPHttpSession


@pytest.fixture
def mcp_session(mcp_server_proc):
    """A fresh initialized MCP session (no Origin header, like real MCP clients)."""
    session = MCPHttpSession(url=mcp_server_proc.url)
    session.initialize()
    return session


@pytest.fixture
def raw_session(mcp_server_proc):
    """An uninitialized session for handshake/error-path tests."""
    return MCPHttpSession(url=mcp_server_proc.url)

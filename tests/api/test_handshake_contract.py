"""MCP handshake contract: status codes, response schema, identity.

Strategy mapping: "status codes, request and response schemas ... should be
verified across valid and invalid inputs" — for the initialize endpoint.
Schema validation uses the official mcp.types pydantic models, so a server
drifting from the MCP spec fails here before any client hits it.
"""

import mcp.types
from tests.suite.mcp_http import MCPHttpSession

from src.version import __version__


class TestInitializeContract:
    def test_initialize_returns_200_and_session_id(self, raw_session):
        result = raw_session.initialize()
        assert raw_session.initialize_response.status_code == 200
        assert raw_session.session_id, "streamable-http initialize must issue an mcp-session-id header"
        assert result["protocolVersion"]

    def test_initialize_result_matches_mcp_schema(self, raw_session):
        """The response must validate against the official InitializeResult model."""
        result = raw_session.initialize()
        validated = mcp.types.InitializeResult.model_validate(result)
        assert validated.capabilities is not None

    def test_server_reports_own_identity_and_version(self, raw_session):
        """serverInfo must be OUR name and OUR package version, not the SDK's."""
        result = raw_session.initialize()
        server_info = result["serverInfo"]
        assert server_info["name"] == "crowdsentinel-mcp-server"
        assert server_info["version"] == __version__

    def test_capabilities_advertise_tools(self, raw_session):
        result = raw_session.initialize()
        assert "tools" in result["capabilities"], "Server must advertise tool support"


class TestHandshakeErrorPaths:
    def test_call_without_session_id_is_rejected(self, mcp_server_proc):
        """tools/list without a session must be a 4xx client error, not a 500."""
        session = MCPHttpSession(url=mcp_server_proc.url)  # never initialized
        resp = session.post("tools/list")
        assert 400 <= resp.status_code < 500, f"Expected client error, got {resp.status_code}"

    def test_malformed_json_body_is_client_error(self, raw_session):
        resp = raw_session.post_raw(b'{"jsonrpc": "2.0", "method": ')
        assert 400 <= resp.status_code < 500, f"Expected client error, got {resp.status_code}"

    def test_wrong_accept_header_is_rejected_cleanly(self, raw_session):
        """Missing the required SSE accept -> 4xx (spec: 406), never a crash."""
        resp = raw_session.post_raw(
            b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
            headers={"Accept": "text/html"},
        )
        assert 400 <= resp.status_code < 500

    # NOTE: the unknown-JSON-RPC-method case lives in test_known_bugs.py —
    # in mcp 1.9.2 it wedges the whole server (strict-xfail DoS tracker there),
    # so it must never run against the shared server used here.

    def test_server_survives_error_paths(self, mcp_server_proc, raw_session):
        """After all the abuse above, the server must still answer initialize."""
        assert mcp_server_proc.is_alive()
        fresh = MCPHttpSession(url=mcp_server_proc.url)
        fresh.initialize()
        assert fresh.session_id

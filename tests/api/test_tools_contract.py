"""Tool-endpoint contract: every exposed tool is schema-valid; calls behave.

Strategy mapping: "Every new API endpoint should have an API test." For an
MCP server the endpoints ARE the tools, and new tools land in tools/list
automatically — so the schema-validity tests here cover every present and
FUTURE tool with no per-tool boilerplate, while representative valid/invalid
call tests pin the behavioural contract.
"""

import mcp.types
import pytest
from tests.suite.seed import ATTACKER_IP

MIN_EXPECTED_TOOLS = 50  # the server ships 79+; a collapse below 50 means registration broke


@pytest.fixture(scope="module")
def tool_list(mcp_server_proc):
    from tests.suite.mcp_http import MCPHttpSession

    session = MCPHttpSession(url=mcp_server_proc.url)
    session.initialize()
    message = session.list_tools()
    assert "result" in message, f"tools/list failed: {message}"
    return message["result"]["tools"]


class TestToolsListContract:
    def test_tool_registry_has_not_collapsed(self, tool_list):
        assert len(tool_list) >= MIN_EXPECTED_TOOLS, f"Only {len(tool_list)} tools registered"

    def test_tool_names_are_unique(self, tool_list):
        names = [t["name"] for t in tool_list]
        assert len(names) == len(set(names)), "Duplicate tool names registered"

    def test_every_tool_validates_against_mcp_schema(self, tool_list):
        """Each tool definition must be a spec-valid mcp.types.Tool."""
        for tool in tool_list:
            validated = mcp.types.Tool.model_validate(tool)
            assert validated.inputSchema.get("type") == "object", (
                f"{tool['name']}: inputSchema must be an object schema"
            )

    def test_every_tool_has_a_description(self, tool_list):
        undocumented = [t["name"] for t in tool_list if not (t.get("description") or "").strip()]
        assert not undocumented, f"Tools without descriptions: {undocumented}"


class TestToolCallContract:
    def test_valid_call_returns_result(self, mcp_session):
        message = mcp_session.call_tool("get_cluster_health")
        assert "result" in message, f"Expected result, got: {message}"
        result = mcp.types.CallToolResult.model_validate(message["result"])
        assert not result.isError, f"get_cluster_health errored: {result}"

    def test_valid_search_returns_seeded_data(self, mcp_session, seeded_index):
        """Deterministic end-to-end request/response through the API layer."""
        message = mcp_session.call_tool(
            "search_documents",
            {
                "index": seeded_index,
                "body": {"query": {"term": {"event.code": "4625"}}, "size": 10},
            },
        )
        assert "result" in message
        text = str(message["result"])
        assert ATTACKER_IP in text, f"Seeded attacker IP missing from response: {text[:400]}"

    def test_unknown_tool_is_clean_error(self, mcp_session):
        message = mcp_session.call_tool("definitely_not_a_real_tool")
        if "error" in message:
            assert message["error"]["message"], "Error must carry a message"
        else:
            result = mcp.types.CallToolResult.model_validate(message["result"])
            assert result.isError, "Calling an unknown tool must be an error"

    def test_invalid_arguments_are_clean_error_not_crash(self, mcp_session, mcp_server_proc):
        """Garbage arguments -> validation error; the server must stay alive."""
        message = mcp_session.call_tool(
            "search_documents",
            {"index": 12345, "body": "not-a-dict"},
        )
        is_error = "error" in message or message.get("result", {}).get("isError")
        assert is_error, f"Invalid arguments must produce an error, got: {message}"
        assert mcp_server_proc.is_alive()

    def test_session_still_usable_after_errors(self, mcp_session):
        """Error handling must not poison the session (resilience contract)."""
        mcp_session.call_tool("definitely_not_a_real_tool")
        message = mcp_session.call_tool("get_cluster_health")
        assert "result" in message and not message["result"].get("isError")

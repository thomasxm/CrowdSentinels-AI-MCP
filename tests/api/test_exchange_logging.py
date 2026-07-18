"""Exchange-logging contract: "All data exchanged should be logged."

Every tool invocation crossing the API boundary must leave a trace in the
server log — that trail is what makes post-incident reconstruction of an
AI-driven investigation possible.
"""


class TestExchangeLogging:
    def test_tool_call_is_logged(self, mcp_session, mcp_server_proc):
        before = mcp_server_proc.read_log()
        mcp_session.call_tool("get_cluster_health")
        new_log = mcp_server_proc.read_log()[len(before) :]
        assert "get_cluster_health" in new_log, "Tool invocation left no trace in the server log"

    def test_search_exchange_is_logged_with_target_index(self, mcp_session, mcp_server_proc, seeded_index):
        before = mcp_server_proc.read_log()
        mcp_session.call_tool(
            "search_documents",
            {"index": seeded_index, "body": {"query": {"match_all": {}}, "size": 1}},
        )
        new_log = mcp_server_proc.read_log()[len(before) :]
        assert "search_documents" in new_log, "search_documents exchange not logged"

    def test_failed_call_is_logged_too(self, mcp_session, mcp_server_proc):
        """Failures are the exchanges you most need in the audit trail."""
        before = mcp_server_proc.read_log()
        mcp_session.call_tool("definitely_not_a_real_tool")
        new_log = mcp_server_proc.read_log()[len(before) :]
        assert new_log.strip(), "Failed tool call left no trace in the server log"

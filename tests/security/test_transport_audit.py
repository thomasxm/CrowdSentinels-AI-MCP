"""Unit tests for the transport-level exchange audit middleware."""

import logging

from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from src.transport_audit import MAX_PARSE_BYTES, RequestAuditMiddleware, summarise_exchange


def _build_client():
    async def endpoint(request):
        # Consume the body to prove replay works end-to-end.
        body = await request.body()
        return PlainTextResponse(f"len={len(body)}")

    app = Starlette(routes=[Route("/mcp/", endpoint, methods=["GET", "POST", "DELETE"])])
    return TestClient(RequestAuditMiddleware(app))


class TestSummariseExchange:
    def test_plain_method(self):
        assert summarise_exchange(b'{"jsonrpc":"2.0","method":"initialize","id":1}') == "method=initialize"

    def test_tool_call_names_the_tool(self):
        body = b'{"jsonrpc":"2.0","method":"tools/call","params":{"name":"search_documents"},"id":2}'
        assert summarise_exchange(body) == "method=tools/call tool=search_documents"

    def test_tool_call_without_name_is_safe(self):
        body = b'{"method":"tools/call","params":"garbage"}'
        assert summarise_exchange(body) == "method=tools/call tool=<unnamed>"

    def test_malformed_json_is_safe(self):
        assert "unparseable" in summarise_exchange(b"{nope")

    def test_non_object_body_is_safe(self):
        assert "non-object" in summarise_exchange(b"[1,2,3]")

    def test_oversized_body_is_not_parsed(self):
        assert "exceeds audit parse limit" in summarise_exchange(b"x" * (MAX_PARSE_BYTES + 1))


class TestRequestAuditMiddleware:
    def test_post_body_is_replayed_intact(self):
        """Auditing must never consume the request body from the app."""
        client = _build_client()
        payload = b'{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"},"id":1}'
        response = client.post("/mcp/", content=payload)
        assert response.status_code == 200
        assert response.text == f"len={len(payload)}"

    def test_post_exchange_is_logged_with_tool_name(self, caplog):
        client = _build_client()
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.post("/mcp/", content=b'{"method":"tools/call","params":{"name":"hunt_tool"}}')
        assert any("tool=hunt_tool" in record.getMessage() for record in caplog.records)

    def test_unknown_tool_call_still_leaves_a_trace(self, caplog):
        """The audit trail exists even for calls the tool layer never routes."""
        client = _build_client()
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.post("/mcp/", content=b'{"method":"tools/call","params":{"name":"definitely_not_a_real_tool"}}')
        assert any("definitely_not_a_real_tool" in record.getMessage() for record in caplog.records)

    def test_get_and_delete_are_logged_as_session_events(self, caplog):
        client = _build_client()
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.get("/mcp/")
            client.delete("/mcp/")
        rendered = [record.getMessage() for record in caplog.records]
        assert any("http=GET" in line for line in rendered)
        assert any("http=DELETE" in line for line in rendered)

    def test_payload_content_is_never_logged(self, caplog):
        """Only metadata may reach the log — queries can embed secrets."""
        client = _build_client()
        secret = "hunter2-super-secret-value"
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.post(
                "/mcp/",
                content=f'{{"method":"tools/call","params":{{"name":"t","arguments":{{"password":"{secret}"}}}}}}'.encode(),
            )
        rendered = " ".join(record.getMessage() for record in caplog.records)
        assert secret not in rendered

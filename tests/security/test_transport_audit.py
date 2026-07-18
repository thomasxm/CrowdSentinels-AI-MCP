"""Unit tests for the transport-level exchange audit middleware."""

import logging

from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from src.transport_audit import MAX_AUDIT_BYTES, RequestAuditMiddleware, sanitise_field, summarise_exchange


def _build_client(read_body: bool = True):
    async def endpoint(request):
        if read_body:
            body = await request.body()
            return PlainTextResponse(f"len={len(body)}")
        # Respond without ever consuming the request stream.
        return PlainTextResponse("ignored")

    app = Starlette(routes=[Route("/mcp/", endpoint, methods=["GET", "POST", "DELETE"])])
    return TestClient(RequestAuditMiddleware(app))


def _rendered(caplog):
    return [record.getMessage() for record in caplog.records]


class TestHostilePathSanitisation:
    """Uvicorn percent-decodes the request target into scope['path'], so
    %0A / %1B in a URL reach the middleware as real control characters."""

    def test_percent_encoded_newline_in_path_cannot_forge_get_log(self, caplog):
        client = _build_client()
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.get("/mcp/%0AFORGED-AUDIT-ENTRY")
        lines = _rendered(caplog)
        assert lines, "Request must still be logged"
        for line in lines:
            assert "\n" not in line
            assert "\x1b" not in line

    def test_percent_encoded_escapes_in_path_cannot_forge_post_log(self, caplog):
        client = _build_client()
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.post("/mcp/%0Afake%1B[31mred", content=b'{"method":"ping"}')
        lines = _rendered(caplog)
        assert any("http=POST" in line for line in lines), "POST must still be logged"
        for line in lines:
            assert "\n" not in line
            assert "\x1b" not in line


class TestSanitiseField:
    def test_plain_value_passes_through(self):
        assert sanitise_field("search_documents") == "search_documents"

    def test_control_characters_are_neutralised(self):
        assert "\n" not in sanitise_field("evil\nFAKE-LOG-LINE\r\x1b[31m")

    def test_overlong_value_is_truncated(self):
        assert sanitise_field("a" * 500).endswith("...")
        assert len(sanitise_field("a" * 500)) <= 123

    def test_non_string_is_rejected(self):
        assert sanitise_field({"nested": "object"}) == "<invalid>"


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

    def test_hostile_method_cannot_forge_log_lines(self):
        body = b'{"method":"tools/call\\nFORGED audit entry","params":{}}'
        summary = summarise_exchange(body)
        assert "\n" not in summary
        assert "FORGED" in summary  # visible, but neutralised onto one line


class TestRequestAuditMiddleware:
    def test_post_body_is_replayed_intact(self):
        """Auditing must never consume the request body from the app."""
        client = _build_client()
        payload = b'{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"},"id":1}'
        response = client.post("/mcp/", content=payload)
        assert response.status_code == 200
        assert response.text == f"len={len(payload)}"

    def test_post_exchange_is_logged_with_tool_name_and_status(self, caplog):
        client = _build_client()
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.post("/mcp/", content=b'{"method":"tools/call","params":{"name":"hunt_tool"}}')
        lines = _rendered(caplog)
        assert any("tool=hunt_tool" in line and "status=200" in line for line in lines)

    def test_unknown_tool_call_still_leaves_a_trace(self, caplog):
        """The audit trail exists even for calls the tool layer never routes."""
        client = _build_client()
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.post("/mcp/", content=b'{"method":"tools/call","params":{"name":"definitely_not_a_real_tool"}}')
        assert any("definitely_not_a_real_tool" in line for line in _rendered(caplog))

    def test_oversized_body_streams_through_but_is_not_retained(self, caplog):
        """Bodies beyond the audit cap must pass through intact and be logged
        by size only — the middleware may never hold an unbounded copy."""
        client = _build_client()
        oversized = b"x" * (MAX_AUDIT_BYTES + 4096)
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            response = client.post("/mcp/", content=oversized)
        assert response.text == f"len={len(oversized)}"  # app saw every byte
        assert any("exceeds audit limit" in line and f"bytes={len(oversized)}" in line for line in _rendered(caplog))

    def test_exchange_logged_even_when_app_never_reads_body(self, caplog):
        """An early response without body consumption must still leave a trace."""
        client = _build_client(read_body=False)
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            response = client.post("/mcp/", content=b'{"method":"initialize"}')
        assert response.status_code == 200
        assert any("http=POST" in line and "status=200" in line for line in _rendered(caplog))

    def test_exchange_is_logged_exactly_once(self, caplog):
        """End-of-body and response-start must not double-log."""
        client = _build_client()
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.post("/mcp/", content=b'{"method":"ping"}')
        post_lines = [line for line in _rendered(caplog) if "http=POST" in line]
        assert len(post_lines) == 1

    def test_hostile_tool_name_cannot_inject_log_lines(self, caplog):
        client = _build_client()
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.post("/mcp/", content=b'{"method":"tools/call","params":{"name":"x\\nFORGED-ENTRY"}}')
        for line in _rendered(caplog):
            assert "\n" not in line

    def test_get_and_delete_are_logged_as_session_events(self, caplog):
        client = _build_client()
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.get("/mcp/")
            client.delete("/mcp/")
        lines = _rendered(caplog)
        assert any("http=GET" in line for line in lines)
        assert any("http=DELETE" in line for line in lines)

    def test_payload_content_is_never_logged(self, caplog):
        """Only metadata may reach the log — queries can embed secrets."""
        client = _build_client()
        secret = "hunter2-super-secret-value"
        with caplog.at_level(logging.INFO, logger="crowdsentinel.server"):
            client.post(
                "/mcp/",
                content=f'{{"method":"tools/call","params":{{"name":"t","arguments":{{"password":"{secret}"}}}}}}'.encode(),
            )
        rendered = " ".join(_rendered(caplog))
        assert secret not in rendered

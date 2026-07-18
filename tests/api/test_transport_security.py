"""Transport-security contract over a real socket.

Strategy mapping: "API testing can cover authentication verification at the
application level ... an additional layer of security testing." The unit
tests in tests/security/ prove the middleware logic; these prove the
DEPLOYED wiring — a regression that unplugs the middleware from the HTTP
transport passes unit tests but fails here.
"""

import httpx
from tests.suite.mcp_http import BASE_HEADERS, MCPHttpSession

EVIL_ORIGIN = "https://evil.example.com"

INIT_PARAMS = {
    "protocolVersion": "2025-03-26",
    "capabilities": {},
    "clientInfo": {"name": "cs-security-tier", "version": "1.0"},
}


def _initialize_with_origin(url: str, origin: str | None) -> httpx.Response:
    headers = dict(BASE_HEADERS)
    if origin is not None:
        headers["Origin"] = origin
    return httpx.post(
        url,
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": INIT_PARAMS},
        headers=headers,
        timeout=15,
    )


class TestOriginBoundary:
    def test_no_origin_passes(self, mcp_server_proc):
        """Real MCP clients send no Origin; they must never be blocked."""
        assert _initialize_with_origin(mcp_server_proc.url, None).status_code == 200

    def test_loopback_origin_passes(self, mcp_server_proc):
        assert _initialize_with_origin(mcp_server_proc.url, "http://127.0.0.1:8000").status_code == 200

    def test_hostile_origin_rejected_with_403(self, mcp_server_proc):
        """DNS-rebinding page -> 403 with a JSON-RPC error envelope."""
        resp = _initialize_with_origin(mcp_server_proc.url, EVIL_ORIGIN)
        assert resp.status_code == 403
        body = resp.json()
        assert body["error"]["code"] == -32600
        assert "Origin" in body["error"]["message"]

    def test_duplicate_origin_headers_rejected(self, mcp_server_proc):
        """Header smuggling (allowed + evil Origin) must be rejected outright."""
        resp = httpx.post(
            mcp_server_proc.url,
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": INIT_PARAMS},
            headers=httpx.Headers(
                [
                    ("Content-Type", "application/json"),
                    ("Accept", "application/json, text/event-stream"),
                    ("Origin", "http://127.0.0.1:8000"),
                    ("Origin", EVIL_ORIGIN),
                ]
            ),
            timeout=15,
        )
        assert resp.status_code == 403

    def test_hostile_origin_blocked_on_established_session_too(self, mcp_server_proc):
        """The boundary must hold per-request, not just at handshake."""
        session = MCPHttpSession(url=mcp_server_proc.url)
        session.initialize()
        session.origin = EVIL_ORIGIN  # attacker replays a captured session id
        resp = session.post("tools/list")
        assert resp.status_code == 403

    def test_rejections_are_audit_logged(self, mcp_server_proc):
        """Security denials must leave an audit trail in the server log."""
        _initialize_with_origin(mcp_server_proc.url, EVIL_ORIGIN)
        log = mcp_server_proc.read_log()
        assert "Rejected MCP HTTP request" in log
        assert EVIL_ORIGIN in log


class TestProtocolSurface:
    def test_delete_without_session_is_client_error(self, mcp_server_proc):
        resp = httpx.delete(mcp_server_proc.url, headers=BASE_HEADERS, timeout=15)
        assert 400 <= resp.status_code < 500

    def test_get_without_sse_accept_is_client_error(self, mcp_server_proc):
        resp = httpx.get(mcp_server_proc.url, headers={"Accept": "text/html"}, timeout=15)
        assert 400 <= resp.status_code < 500

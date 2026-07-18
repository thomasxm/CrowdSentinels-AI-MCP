"""Minimal raw MCP-over-streamable-HTTP client for API contract tests.

Deliberately NOT the official SDK client: the api tier asserts on raw HTTP
behaviour (status codes, headers, error envelopes) that a high-level client
hides. The e2e tier uses the real fastmcp Client instead.
"""

import json
from dataclasses import dataclass, field

import httpx

MCP_PROTOCOL_VERSION = "2025-03-26"

BASE_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


def parse_mcp_body(response: httpx.Response) -> dict:
    """Parse a JSON-RPC message from a JSON or SSE-encoded MCP response."""
    content_type = response.headers.get("content-type", "")
    if "text/event-stream" in content_type:
        for line in response.text.splitlines():
            if line.startswith("data:"):
                return json.loads(line[len("data:") :].strip())
        raise ValueError(f"No data: line in SSE response: {response.text[:300]}")
    return response.json()


@dataclass
class MCPHttpSession:
    """A raw MCP session: initialize + initialized, then JSON-RPC calls."""

    url: str
    origin: str | None = None
    session_id: str | None = None
    _next_id: int = 1
    initialize_response: httpx.Response | None = field(default=None, repr=False)

    def _headers(self) -> dict[str, str]:
        headers = dict(BASE_HEADERS)
        if self.origin is not None:
            headers["Origin"] = self.origin
        if self.session_id:
            headers["mcp-session-id"] = self.session_id
        return headers

    def _rpc_body(self, method: str, params: dict | None) -> dict:
        body = {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params or {}}
        self._next_id += 1
        return body

    def post(self, method: str, params: dict | None = None, timeout: float = 30) -> httpx.Response:
        """POST a JSON-RPC request; returns the raw response (no unwrapping)."""
        return httpx.post(self.url, json=self._rpc_body(method, params), headers=self._headers(), timeout=timeout)

    def post_raw(self, content: bytes, headers: dict[str, str] | None = None, timeout: float = 30) -> httpx.Response:
        """POST arbitrary bytes (for malformed-input tests)."""
        merged = self._headers()
        if headers:
            merged.update(headers)
        return httpx.post(self.url, content=content, headers=merged, timeout=timeout)

    def initialize(self, client_name: str = "cs-api-tier") -> dict:
        """Run initialize + notifications/initialized; returns the result dict."""
        resp = self.post(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": client_name, "version": "1.0"},
            },
        )
        self.initialize_response = resp
        resp.raise_for_status()
        self.session_id = resp.headers.get("mcp-session-id")
        message = parse_mcp_body(resp)
        if "error" in message:
            raise RuntimeError(f"initialize failed: {message['error']}")
        # Complete the handshake so subsequent requests are valid.
        httpx.post(
            self.url,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers=self._headers(),
            timeout=30,
        )
        return message["result"]

    def call(self, method: str, params: dict | None = None, timeout: float = 60) -> dict:
        """POST a request and return the parsed JSON-RPC message."""
        resp = self.post(method, params, timeout=timeout)
        resp.raise_for_status()
        return parse_mcp_body(resp)

    def list_tools(self) -> dict:
        return self.call("tools/list")

    def call_tool(self, name: str, arguments: dict | None = None, timeout: float = 60) -> dict:
        return self.call("tools/call", {"name": name, "arguments": arguments or {}}, timeout=timeout)

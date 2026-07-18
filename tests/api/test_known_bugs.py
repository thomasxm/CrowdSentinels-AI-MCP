"""Executable trackers for known upstream bugs (strict xfail).

Rules of this file:
- Every test here is @pytest.mark.xfail(strict=True) with the bug named in
  the reason. When a dependency upgrade fixes the bug, the test XPASSes,
  strict mode turns that into a hard failure, and the marker must be
  removed — the suite forces itself back into honesty.
- Every test runs against `disposable_mcp_server`, never the shared server:
  these probes can wedge the process for everything after them.
"""

import httpx
import pytest
from tests.suite.mcp_http import MCPHttpSession


@pytest.mark.xfail(
    strict=True,
    reason=(
        "mcp==1.9.2 streamable-http: a request with an unknown JSON-RPC method "
        "crashes the shared session-manager task group — every subsequent "
        "session gets HTTP 500. One malformed request is a full DoS. "
        "Fix: upgrade the mcp SDK (dedicated dependency PR), then delete this marker."
    ),
)
def test_unknown_jsonrpc_method_must_not_wedge_the_server(disposable_mcp_server):
    """DESIRED contract: unknown method -> JSON-RPC error; server keeps serving."""
    session = MCPHttpSession(url=disposable_mcp_server.url)
    session.initialize()

    # The poison request. Today this returns 200 + an empty SSE stream.
    session.post("definitely/not-a-method")

    # The server must still accept brand-new sessions afterwards.
    fresh = MCPHttpSession(url=disposable_mcp_server.url)
    try:
        fresh.initialize()
    except httpx.HTTPStatusError as exc:
        pytest.fail(f"Server wedged by unknown-method request: {exc}")
    assert fresh.session_id

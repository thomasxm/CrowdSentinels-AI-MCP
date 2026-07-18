"""Transport-level audit logging for the MCP HTTP transports.

Every exchange crossing the HTTP boundary is logged — including requests the
tool layer never sees (unknown tools, unknown methods, protocol errors).
Without this, a failed or hostile call can leave no trace at all, because
FastMCP's per-tool logging only fires for successfully-routed tools.

Only metadata is logged (JSON-RPC method, tool name, body size, path):
payloads may embed queries or credentials and never belong in the log.
"""

import json
import logging

logger = logging.getLogger("crowdsentinel.server")

MAX_PARSE_BYTES = 64 * 1024  # audit parsing is best-effort; never buffer-bomb the log


def summarise_exchange(body: bytes) -> str:
    """Best-effort one-line summary of a JSON-RPC request body."""
    if len(body) > MAX_PARSE_BYTES:
        return f"unparsed (body {len(body)} bytes exceeds audit parse limit)"
    try:
        message = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return f"unparseable body ({len(body)} bytes)"
    if not isinstance(message, dict):
        return f"non-object body ({len(body)} bytes)"
    method = message.get("method", "<no method>")
    summary = f"method={method}"
    if method == "tools/call":
        params = message.get("params")
        tool = params.get("name", "<unnamed>") if isinstance(params, dict) else "<unnamed>"
        summary += f" tool={tool}"
    return summary


class RequestAuditMiddleware:
    """Log every MCP HTTP exchange (pure ASGI, SSE-safe like the origin check)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "?")
        path = scope.get("path", "")

        if method != "POST":
            # GET opens the SSE stream, DELETE closes a session: session events.
            logger.info("MCP exchange: http=%s path=%s", method, path)
            await self.app(scope, receive, send)
            return

        # Buffer the (small, JSON-RPC) request body, log it, then replay it.
        chunks: list[dict] = []
        while True:
            event = await receive()
            chunks.append(event)
            if event["type"] != "http.request" or not event.get("more_body", False):
                break
        body = b"".join(c.get("body", b"") for c in chunks if c["type"] == "http.request")
        logger.info("MCP exchange: http=POST path=%s %s bytes=%d", path, summarise_exchange(body), len(body))

        queue = list(chunks)

        async def replay():
            if queue:
                return queue.pop(0)
            return await receive()

        await self.app(scope, replay, send)

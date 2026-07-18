"""Transport-level audit logging for the MCP HTTP transports.

Every exchange crossing the HTTP boundary is logged — including requests the
tool layer never sees (unknown tools, unknown methods, protocol errors).
Without this, a failed or hostile call can leave no trace at all, because
FastMCP's per-tool logging only fires for successfully-routed tools.

Hard rules, because this runs pre-authentication on every request:
- Bounded memory: request chunks are teed into an audit buffer capped at
  MAX_AUDIT_BYTES and stream straight through to the app — the middleware
  never accumulates an unbounded copy of the body.
- Metadata only: JSON-RPC method, tool name, body size, path. Payloads may
  embed queries or credentials and never belong in the log.
- Forgery-safe: logged fields are stripped of control characters and length-
  capped, so a hostile method/tool name cannot inject fake log lines.
"""

import json
import logging

logger = logging.getLogger("crowdsentinel.server")

MAX_AUDIT_BYTES = 64 * 1024  # tee cap; larger bodies are logged by size only
MAX_FIELD_CHARS = 120  # cap for attacker-controlled strings in log lines


def sanitise_field(value) -> str:
    """Make an attacker-controlled value safe to interpolate into one log line."""
    if not isinstance(value, str):
        return "<invalid>"
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in value)
    if len(cleaned) > MAX_FIELD_CHARS:
        return cleaned[:MAX_FIELD_CHARS] + "..."
    return cleaned


def summarise_exchange(body: bytes) -> str:
    """Best-effort one-line summary of a JSON-RPC request body."""
    try:
        message = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return f"unparseable body ({len(body)} bytes)"
    if not isinstance(message, dict):
        return f"non-object body ({len(body)} bytes)"
    method = sanitise_field(message.get("method", "<no method>"))
    summary = f"method={method}"
    if message.get("method") == "tools/call":
        params = message.get("params")
        tool = params.get("name", "<unnamed>") if isinstance(params, dict) else "<unnamed>"
        summary += f" tool={sanitise_field(tool)}"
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
        # Uvicorn percent-decodes the request target into scope["path"], so a
        # hostile client can smuggle %0A newlines or %1B terminal escapes here.
        # Sanitise once; every log site below uses the clean value.
        path = sanitise_field(scope.get("path", ""))

        if method != "POST":
            # GET opens the SSE stream, DELETE closes a session: session events.
            logger.info("MCP exchange: http=%s path=%s", method, path)
            await self.app(scope, receive, send)
            return

        # Tee the request stream: chunks pass straight through to the app while
        # at most MAX_AUDIT_BYTES are retained for the audit summary. The log
        # line is emitted exactly once, when the response starts — the one
        # point where the status is known and which is reached whether or not
        # the app ever reads the body.
        audited = bytearray()
        state = {"total": 0, "over_cap": False, "logged": False, "status": None}

        def emit_log():
            if state["logged"]:
                return
            state["logged"] = True
            if state["over_cap"]:
                summary = "unparsed (body exceeds audit limit)"
            else:
                summary = summarise_exchange(bytes(audited))
            status = state["status"] if state["status"] is not None else "-"
            logger.info("MCP exchange: http=POST path=%s %s bytes=%d status=%s", path, summary, state["total"], status)

        async def tee_receive():
            event = await receive()
            if event["type"] == "http.request":
                chunk = event.get("body", b"")
                state["total"] += len(chunk)
                if not state["over_cap"]:
                    if state["total"] <= MAX_AUDIT_BYTES:
                        audited.extend(chunk)
                    else:
                        state["over_cap"] = True
                        audited.clear()  # never retain partial oversized bodies
            return event

        async def audit_send(event):
            if event["type"] == "http.response.start":
                state["status"] = event.get("status")
                emit_log()
            await send(event)

        await self.app(scope, tee_receive, audit_send)

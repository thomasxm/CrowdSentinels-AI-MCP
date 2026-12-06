"""Per-tool-call logging for the MCP servers.

A `TracedFastMCP(FastMCP)` subclass that overrides `call_tool`. Every call emits
two lines through the `crowdsentinel.toolcalls` logger (which inherits the
`crowdsentinel` root's file + stderr handlers, so an operator running the
server with `--transport streamable-http` sees them in the terminal):

    >>> tool=<name> caller=<id> args={...redacted...}
    <<< tool=<name> status=ok|error elapsed_ms=42 result_bytes=1240

Args pass through `_redact` first — an allowlist of secret-named keys plus a
regex sweep over string values. Strings over 1024 chars are head-clipped so an
LLM-crafted megabyte argument cannot flood the terminal or DoS the regex sweep.

Server code must not write to stdout (see `tests/test_stdout_guard.py`): the
JSON-RPC envelope uses stdout on the stdio transport. This module logs through
the crowdsentinel logger stack, which the server's `configure_logging` routes
to stderr + the log file only.

The env var `CROWDSENTINEL_TOOLCALL_LOG=0` silences this logger (useful for
noisy CI runs); the default is on.
"""

from __future__ import annotations

import logging
import os
import re
import time
from typing import Any

from fastmcp import FastMCP

# Logger is chosen per-instance (see TracedFastMCP._tc_logger): the posture
# server uses a separate `crowdsentinel-posture.*` tree, so a hard-coded
# `crowdsentinel.toolcalls` would get silently dropped there.
_log = logging.getLogger("crowdsentinel.toolcalls")  # IR default / fallback

# Case-insensitive key names whose values are always replaced with <redacted>.
_SECRET_KEYS = frozenset({
    "password", "passwd", "pwd", "token", "api_key", "api-key", "apikey",
    "secret", "authorization", "auth", "cookie", "private_key", "privkey",
    "bearer", "session", "x-api-key",
})

# A short set of common secret shapes, swept over every string value (after
# the allowlist). Kept small on purpose: more patterns = more ReDoS surface.
_SECRET_PATTERNS = re.compile(
    r"pypi-[A-Za-z0-9_-]{20,}"           # PyPI tokens
    r"|sk_live_[A-Za-z0-9]{10,}"          # Stripe-style
    r"|ghp_[A-Za-z0-9]{20,}"              # GitHub PATs
    r"|ssh-(?:rsa|ed25519|dss)\s+[A-Za-z0-9+/=]{40,}"  # SSH keys
    r"|ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"  # JWTs
    r"|https?://[^:/\s]+:[^@/\s]+@"       # Basic-auth-in-URL (ES / registry)
)
_MAX_STRING = 1024
_RESULT_PREVIEW = 400


def _clip(text: str) -> str:
    return text if len(text) <= _MAX_STRING else f"{text[: _MAX_STRING // 2]}...(+{len(text) - _MAX_STRING // 2})"


def _scrub(value: Any) -> Any:
    """Allowlist-first redaction: known secret-named dict keys → <redacted>;
    regex-sweep remaining strings; recurse into dict / list / tuple."""
    if isinstance(value, str):
        return _SECRET_PATTERNS.sub("<redacted>", _clip(value))
    if isinstance(value, dict):
        return {k: ("<redacted>" if k.lower() in _SECRET_KEYS else _scrub(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(v) for v in value]
    return value


def _redact(args: dict[str, Any] | None) -> dict[str, Any]:
    """Redact the top-level argument dict a tool was called with."""
    if not args:
        return {}
    try:
        return {k: ("<redacted>" if k.lower() in _SECRET_KEYS else _scrub(v)) for k, v in args.items()}
    except Exception:  # redaction must never break the tool call
        return {"<redaction-failed>": True}


def _result_bytes(result: Any) -> int:
    """Length in chars of the serialised result; cheap to compute, useful for
    the operator (and matches the shape of the existing 'Response size …' log)."""
    try:
        return len(str(result))
    except Exception:
        return -1


def _caller(context: Any) -> str:
    """Best-effort caller id — session id for the MCP session, host for HTTP,
    'stdio' otherwise. Never raises; returns '-' on anything unexpected."""
    try:
        if context is None:
            return "-"
        session_id = getattr(context, "session_id", None)
        if session_id:
            return str(session_id)[:40]
        client_host = getattr(context, "client_host", None)
        if client_host:
            return str(client_host)
    except Exception:  # defensive — this is best-effort
        pass
    return "-"


class TracedFastMCP(FastMCP):
    """FastMCP with per-tool-call logging. Everything else — tool registration,
    transports, stdio safety — is unchanged. Overrides `_call_tool` as the
    FastMCP 2.x docs direct subclasses to do (not `call_tool` or
    `_mcp_call_tool`), so the call context is set up before this runs."""

    def _tc_logger(self) -> logging.Logger:
        """Pick the logger tree this server has `configure_logging`'d. The IR
        server uses `crowdsentinel.*`; the posture server uses
        `crowdsentinel-posture.*`. A hard-coded name would silently drop
        posture tool calls into a tree with no handlers."""
        name = getattr(self, "name", "") or ""
        if "posture" in name.lower():
            return logging.getLogger("crowdsentinel-posture.toolcalls")
        return _log

    async def _call_tool(self, key: str, arguments: dict[str, Any]) -> Any:
        if os.environ.get("CROWDSENTINEL_TOOLCALL_LOG") == "0":
            return await super()._call_tool(key, arguments)
        log = self._tc_logger()
        start = time.perf_counter()
        caller = _caller(getattr(self, "_mcp_session_id", None))
        try:
            redacted = _redact(arguments)
        except Exception:  # redaction must never break the tool call
            redacted = {"<redaction-failed>": True}
        log.info(f">>> tool={key} caller={caller} args={redacted}")
        try:
            result = await super()._call_tool(key, arguments)
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            size = _result_bytes(result)
            log.info(f"<<< tool={key} status=ok elapsed_ms={elapsed_ms} result_bytes={size}")
            return result
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            err = f"{type(exc).__name__}: {' '.join(str(exc).split())[:200]}"
            log.info(f"<<< tool={key} status=error elapsed_ms={elapsed_ms} err={err}")
            raise

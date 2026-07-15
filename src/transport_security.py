"""Origin validation for the MCP HTTP transports.

The MCP Streamable HTTP spec requires servers to validate the Origin header to
prevent DNS rebinding: a hostile page whose domain re-resolves to 127.0.0.1 looks
same-origin to the browser, so neither the loopback bind nor the absence of CORS
headers stops it reaching this server. This server has no authentication, so an
unvalidated request runs every registered tool.

Requests with no Origin header are always allowed. Only browsers send Origin; no
MCP client (stdio, Claude Code, Claude Desktop, curl) does, and rejecting them
would break every existing integration while blocking nothing.
"""

import ipaddress
import logging
import os
from urllib.parse import urlsplit

from starlette.datastructures import Headers
from starlette.responses import JSONResponse

logger = logging.getLogger("crowdsentinel.server")

ALLOWED_ORIGINS_ENV = "MCP_ALLOWED_ORIGINS"
WILDCARD = "*"
_LOOPBACK_HOSTNAMES = frozenset({"localhost"})
_ALLOWED_SCHEMES = frozenset({"http", "https"})


def _normalise(origin: str) -> str:
    """Case-fold and strip the trailing slash so comparisons are stable."""
    return origin.strip().rstrip("/").lower()


def parse_allowed_origins(raw: str | None) -> frozenset[str]:
    """Parse a comma-separated origin allowlist. `*` alone disables validation."""
    if not raw:
        return frozenset()
    entries = {_normalise(entry) for entry in raw.split(",")}
    entries.discard("")
    if WILDCARD in entries and len(entries) > 1:
        # A wildcard next to explicit origins is a typo or a stray shell glob, not
        # a request to trust everyone. Honouring it would silently disable the check.
        logger.warning(
            "Ignoring '*' in %s: a wildcard mixed with explicit origins is treated as a "
            "mistake. Set %s='*' on its own to disable Origin validation.",
            ALLOWED_ORIGINS_ENV,
            ALLOWED_ORIGINS_ENV,
        )
        entries.discard(WILDCARD)
    return frozenset(entries)


def allowed_origins_from_env() -> frozenset[str]:
    """Read the allowlist from MCP_ALLOWED_ORIGINS."""
    return parse_allowed_origins(os.environ.get(ALLOWED_ORIGINS_ENV))


def _is_loopback_origin(origin: str) -> bool:
    try:
        parts = urlsplit(origin)
        host = parts.hostname
    except ValueError:
        # urlsplit itself raises on a malformed bracketed IPv6 host ("http://[::1"),
        # so it must sit inside the guard: an uncaught error here would 500 instead
        # of rejecting, on every route.
        return False
    if parts.scheme not in _ALLOWED_SCHEMES:
        return False
    if not host:
        return False
    if host in _LOOPBACK_HOSTNAMES:
        return True
    try:
        # Covers all of 127.0.0.0/8 and ::1; a hostname raises and is not loopback.
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_origin_allowed(origin: str | None, allowed_origins: frozenset[str]) -> bool:
    """Allow loopback origins plus anything explicitly configured."""
    if not origin:
        return False
    if WILDCARD in allowed_origins:
        return True
    normalised = _normalise(origin)
    if normalised in allowed_origins:
        return True
    return _is_loopback_origin(normalised)


def describe_policy(allowed_origins: frozenset[str]) -> str:
    """Human-readable policy summary for the startup log."""
    if WILDCARD in allowed_origins:
        return "DISABLED (MCP_ALLOWED_ORIGINS=*) - any Origin accepted"
    if allowed_origins:
        return f"loopback + {sorted(allowed_origins)}"
    return "loopback only (set MCP_ALLOWED_ORIGINS to permit others)"


class OriginValidationMiddleware:
    """Reject browser requests carrying a disallowed Origin header.

    Implemented as pure ASGI rather than BaseHTTPMiddleware: the latter buffers
    responses and breaks the long-lived SSE stream the MCP GET endpoint depends on.
    """

    def __init__(self, app, allowed_origins: frozenset[str] = frozenset()):
        self.app = app
        self.allowed_origins = frozenset(allowed_origins)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            # lifespan and websocket scopes carry no Origin to check.
            await self.app(scope, receive, send)
            return

        origins = Headers(scope=scope).getlist("origin")

        if len(origins) > 1:
            # A request carries at most one Origin (RFC 6454). Starlette's .get()
            # would silently take the first of a smuggled pair.
            await self._reject(scope, receive, send, origins, "multiple Origin headers")
            return

        if origins and not is_origin_allowed(origins[0], self.allowed_origins):
            await self._reject(scope, receive, send, origins[0], "Origin not allowed")
            return

        await self.app(scope, receive, send)

    async def _reject(self, scope, receive, send, origin, reason):
        logger.warning(
            "Rejected MCP HTTP request (%s): Origin=%r path=%s",
            reason,
            origin,
            scope.get("path", ""),
        )
        response = JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Forbidden: Origin not allowed"},
            },
            status_code=403,
        )
        await response(scope, receive, send)

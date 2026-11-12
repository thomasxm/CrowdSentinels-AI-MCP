"""`crowdsentinel-posture-mcp-server`: the posture MCP server, separate from the IR server (plan §3)."""

from __future__ import annotations

import argparse
import logging
import os
from collections.abc import Mapping, Sequence
from pathlib import Path

from fastmcp import FastMCP
from starlette.middleware import Middleware

from src.logging_config import LOG_FILE_ENV, configure_logging
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.service import ServiceContext
from src.posture.tools.readonly import register_readonly_tools
from src.transport_audit import RequestAuditMiddleware
from src.transport_security import OriginValidationMiddleware, allowed_origins_from_env, describe_policy
from src.version import __version__

SERVER_NAME = "crowdsentinel-posture-mcp-server"
DEFAULT_HTTP_HOST = "127.0.0.1"
DEFAULT_HTTP_PORT = 8001  # the IR server defaults to 8000, so both can run side by side
HTTP_TRANSPORTS = ("streamable-http", "sse")
POSTURE_LOG_ENV = "CROWDSENTINEL_POSTURE_LOG_FILE"
INSTRUCTIONS = (
    "CrowdSentinel posture server: vulnerability and misconfiguration posture for hosts inside an "
    "explicit, human-imported rules-of-engagement scope. It is separate from the threat-hunting / "
    "incident-response server. Every host is checked against the scope; refusals carry reasons. "
    "Start with posture_doctor and posture_scope_summary."
)


def build_server(ctx: ServiceContext | None = None) -> FastMCP:
    mcp = FastMCP(SERVER_NAME, instructions=INSTRUCTIONS)
    lowlevel = getattr(mcp, "_mcp_server", None)  # FastMCP 2.8 takes no version argument
    if lowlevel is not None:
        lowlevel.version = __version__
    register_readonly_tools(mcp, ctx or ServiceContext.from_env())
    return mcp


def posture_log_file(home: PostureHome, env: Mapping[str, str]) -> Path:
    """`$CROWDSENTINEL_POSTURE_LOG_FILE`, else `<posture home>/logs/mcp-server.log`.

    The IR server's `CROWDSENTINEL_LOG_FILE` is deliberately ignored: posture never logs into the
    IR log (plan §3).
    """
    explicit = env.get(POSTURE_LOG_ENV, "").strip()
    return Path(explicit).expanduser() if explicit else home.logs_dir / "mcp-server.log"


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog=SERVER_NAME, description=INSTRUCTIONS)
    parser.add_argument("--transport", choices=["stdio", *HTTP_TRANSPORTS], default="stdio")
    parser.add_argument("--host", default=DEFAULT_HTTP_HOST, help=f"HTTP bind address (default {DEFAULT_HTTP_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_HTTP_PORT, help=f"HTTP port (default {DEFAULT_HTTP_PORT})")
    parser.add_argument("--path", default=None, help="URL path (default /mcp/, or /sse/ for sse)")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> None:
    args = _parse_args(argv)
    ctx = ServiceContext.from_env()
    log_file = posture_log_file(ctx.home, os.environ)
    ensure_private_dir(log_file.parent)
    os.environ[LOG_FILE_ENV] = str(log_file)  # configure_logging reads this; this process is posture-only
    configure_logging("crowdsentinel-posture")
    logger = logging.getLogger("crowdsentinel-posture.server")
    mcp = build_server(ctx)
    logger.info("Starting %s %s (%s), home %s", SERVER_NAME, __version__, args.transport, ctx.home.root)
    if args.transport in HTTP_TRANSPORTS:
        path = args.path or ("/sse/" if args.transport == "sse" else "/mcp/")
        origins = allowed_origins_from_env()
        logger.info("Origin validation: %s", describe_policy(origins))
        middleware = [
            Middleware(OriginValidationMiddleware, allowed_origins=origins),
            Middleware(RequestAuditMiddleware),
        ]
        mcp.run(transport=args.transport, host=args.host, port=args.port, path=path, middleware=middleware)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()

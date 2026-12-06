"""`crowdsentinel-posture-mcp-server`: the posture MCP server, separate from the IR server.

stdio (default): an MCP client starts it; there is no listener. streamable-http: a service
(setup installs its systemd unit). It never starts without JWT bearer auth (src/posture/auth.py),
never listens off loopback without TLS, and keeps the Origin check and request audit log. Bind,
TLS and auth come from posture.yaml `service`; --host/--port/--path override it (and are checked
the same way).
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from fastmcp import FastMCP
from pydantic import ValidationError
from starlette.middleware import Middleware

from src.logging_config import LOG_FILE_ENV, configure_logging
from src.posture.auth import AuthError, PostureTokenVerifier, auth_middleware
from src.posture.config.loader import load_posture_config
from src.posture.config.models import ServiceConfig
from src.posture.errors import ConfigError, validation_problems
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.service import ServiceContext
from src.posture.tools.bloodhound import register_bloodhound_tools
from src.posture.tools.exceptions import register_exception_tools
from src.posture.tools.gated import register_gated_tools
from src.posture.tools.operations import register_findings_tools, register_operation_tools
from src.posture.tools.readonly import register_guidance_tool, register_readonly_tools
from src.posture.tools.scan import register_scan_tools
from src.toolcalls import TracedFastMCP
from src.transport_audit import RequestAuditMiddleware
from src.transport_security import (
    OriginValidationMiddleware,
    allowed_origins_from_env,
    describe_policy,
    parse_allowed_origins,
)
from src.version import __version__

SERVER_NAME = "crowdsentinel-posture-mcp-server"
HTTP_TRANSPORTS = ("streamable-http",)
EXIT_REFUSED = 2
POSTURE_LOG_ENV = "CROWDSENTINEL_POSTURE_LOG_FILE"
INSTRUCTIONS = (
    "CrowdSentinel posture server: vulnerability and misconfiguration posture for hosts inside an "
    "explicit, human-imported rules-of-engagement scope. It is separate from the threat-hunting / "
    "incident-response server. Every host is checked against the scope; refusals carry reasons. "
    "Start with posture_doctor and posture_scope_summary."
)


def build_server(ctx: ServiceContext | None = None) -> FastMCP:
    mcp: FastMCP[Any] = TracedFastMCP(SERVER_NAME, instructions=INSTRUCTIONS)
    lowlevel = getattr(mcp, "_mcp_server", None)  # FastMCP 2.8 takes no version argument
    if lowlevel is not None:
        lowlevel.version = __version__
    service_ctx = ctx or ServiceContext.from_env()
    register_readonly_tools(mcp, service_ctx)
    register_guidance_tool(mcp, service_ctx)
    register_scan_tools(mcp, service_ctx)
    register_operation_tools(mcp, service_ctx)
    register_findings_tools(mcp, service_ctx)
    register_gated_tools(mcp, service_ctx)
    register_exception_tools(mcp, service_ctx)
    register_bloodhound_tools(mcp, service_ctx)
    _register_upstreams(mcp, service_ctx)
    if _remediation_enabled(service_ctx):
        from src.posture.tools.remediation import register_remediation_tools

        register_remediation_tools(mcp, service_ctx)
    return mcp


def _register_upstreams(mcp: FastMCP, ctx: ServiceContext) -> None:
    """Allowlisted upstream tools, read when the server starts."""
    from src.posture.errors import PostureError
    from src.posture.tools.upstreams import register_upstream_tools

    try:
        configured = load_posture_config(ctx.home).config.upstreams
    except (PostureError, OSError, ValueError):
        return
    register_upstream_tools(mcp, ctx, configured)


def _remediation_enabled(ctx: ServiceContext) -> bool:
    """remediate_* tools exist only when posture.yaml enables remediation, read when the
    server starts: enabling it later needs a server restart (disabling it later refuses every
    plan and apply at once). A config that cannot be read registers none."""
    from src.posture.config.loader import load_posture_config
    from src.posture.errors import PostureError

    try:
        return bool(load_posture_config(ctx.home).config.remediation.enabled)
    except (PostureError, OSError, ValueError) as exc:
        logging.getLogger("crowdsentinel-posture.server").warning(
            "remediation tools not registered: posture.yaml unreadable (%s)", type(exc).__name__
        )
        return False


def posture_log_file(home: PostureHome, env: Mapping[str, str]) -> Path:
    """`$CROWDSENTINEL_POSTURE_LOG_FILE`, else `<posture home>/logs/mcp-server.log`.

    The IR server's `CROWDSENTINEL_LOG_FILE` is deliberately ignored: posture never logs into the
    IR log.
    """
    explicit = env.get(POSTURE_LOG_ENV, "").strip()
    return Path(explicit).expanduser() if explicit else home.logs_dir / "mcp-server.log"


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog=SERVER_NAME, description=INSTRUCTIONS)
    parser.add_argument("--transport", choices=["stdio", *HTTP_TRANSPORTS], default="stdio")
    parser.add_argument("--host", default=None, help="HTTP bind address (default: posture.yaml service.host)")
    parser.add_argument("--port", type=int, default=None, help="HTTP port (default: posture.yaml service.port)")
    parser.add_argument("--path", default=None, help="URL path (default: posture.yaml service.path)")
    parser.add_argument("--tenant", default=None, help="serve this team's home only (<home>/tenants/NAME)")
    args = parser.parse_args(argv)
    if args.tenant is not None:
        from src.posture.home import ENV_TENANT

        os.environ[ENV_TENANT] = args.tenant  # resolve_home validates it; one server serves one team
    return args


def http_settings(home: PostureHome, args: argparse.Namespace) -> ServiceConfig:
    """posture.yaml `service` with the command-line overrides, validated as a whole (so an
    override cannot bind off loopback without TLS)."""
    service = load_posture_config(home).config.service
    overrides = {key: value for key in ("host", "port", "path") if (value := getattr(args, key)) is not None}
    try:
        return ServiceConfig.model_validate({**service.model_dump(), **overrides, "transport": args.transport})
    except ValidationError as exc:
        raise ConfigError(f"service settings: {validation_problems(exc)}") from exc


def _run_http(mcp: FastMCP, home: PostureHome, args: argparse.Namespace) -> None:
    logger = logging.getLogger("crowdsentinel-posture.server")
    service = http_settings(home, args)
    auth = PostureTokenVerifier(home, service.auth)  # AuthError when no key: never serve without auth
    origins = (
        parse_allowed_origins(",".join(service.allowed_origins))
        if service.allowed_origins
        else allowed_origins_from_env()
    )
    logger.info("Origin validation: %s", describe_policy(origins))
    issuer = "identity provider" if not service.auth.local_issuer else "local signing key"
    logger.info(
        "Token auth: RS256, issuer %s (%s), scopes %s", service.auth.issuer, issuer, service.auth.required_scopes
    )
    middleware = [  # outermost first: Origin check, audit (failed logins too), then the token
        Middleware(OriginValidationMiddleware, allowed_origins=origins),
        Middleware(RequestAuditMiddleware),
        *auth_middleware(auth, service.auth.required_scopes),
    ]
    tls = (
        {
            "ssl_certfile": str(Path(service.tls_cert_file).expanduser()),
            "ssl_keyfile": str(Path(service.tls_key_file).expanduser()),
        }
        if service.tls_cert_file and service.tls_key_file
        else {}
    )
    mcp.run(
        transport="streamable-http",
        host=service.host,
        port=service.port,
        path=service.path,
        middleware=middleware,
        uvicorn_config=tls,
    )


def main(argv: Sequence[str] | None = None) -> None:
    args = _parse_args(argv)
    ctx = ServiceContext.from_env()
    log_file = posture_log_file(ctx.home, os.environ)
    ensure_private_dir(log_file.parent)
    os.environ[LOG_FILE_ENV] = str(log_file)  # configure_logging reads this; this process is posture-only
    # Terminal output only for HTTP: over stdio the client owns stdout and shares our /dev/tty
    configure_logging("crowdsentinel-posture", terminal=args.transport in HTTP_TRANSPORTS)
    logger = logging.getLogger("crowdsentinel-posture.server")
    logger.info("Starting %s %s (%s), home %s", SERVER_NAME, __version__, args.transport, ctx.home.root)
    if args.transport not in HTTP_TRANSPORTS:
        build_server(ctx).run(transport="stdio")
        return
    try:
        _run_http(build_server(ctx), ctx.home, args)
    except (ConfigError, AuthError) as exc:
        logger.error("HTTP transport refused: %s", exc)  # noqa: TRY400 - a refused configuration: the reason is the whole story
        print(f"{SERVER_NAME}: HTTP transport refused: {exc}", file=sys.stderr)
        raise SystemExit(EXIT_REFUSED) from None


if __name__ == "__main__":
    main()

"""`crowdsentinel posture tenants list`: the teams on this controller (src/posture/tenants.py).
CLI only: an MCP server serves one team and never sees the others."""

from __future__ import annotations

import argparse
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    parser = commands.add_parser("tenants", help="The teams on this controller, each in its own home")
    parser.set_defaults(func=_print_help(parser))
    sub = parser.add_subparsers(dest="tenants_command", metavar="{list}")
    sub.add_parser("list", parents=[output_parent], help="Each team's home and what is wrong with it").set_defaults(
        func=_cmd_list
    )


def _cmd_list(args: argparse.Namespace) -> int:
    import os

    from src.posture.cli import _run
    from src.posture.home import ENV_TENANT, resolve_home
    from src.posture.tenants import list_tenants

    base = resolve_home({k: v for k, v in os.environ.items() if k != ENV_TENANT})  # the controller's own home
    return _run(args, "tenants", lambda _svc, _ctx: list_tenants(base), lambda data: data["ok"])

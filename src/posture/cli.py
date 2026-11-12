"""`crowdsentinel posture ...`, mounted into the main CLI by src/cli/main.py.

Imports only the standard library at module level, so the IR CLI keeps working when the
posture extra is not installed (enforced by tests/posture/test_boundaries.py).

Exit codes: 0 ok; 1 not ready (doctor) or no usable scope (scope show); 2 usage/config error.
"""

from __future__ import annotations

import argparse
import getpass
import socket
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

EXIT_OK, EXIT_NOT_READY, EXIT_USAGE = 0, 1, 2
EXTRA_HINT = "install the posture extra: pip install 'crowdsentinel-mcp-server[posture]' (Python >= 3.11)"


def register(subparsers: Any, output_parent: argparse.ArgumentParser) -> None:
    posture = subparsers.add_parser(
        "posture",
        help="Posture: vulnerability/misconfiguration scanning and patching (separate from IR)",
        description="Posture toolset. Nothing here touches a host outside the imported scope.",
    )
    posture.set_defaults(func=_print_help(posture))
    commands = posture.add_subparsers(dest="posture_command", metavar="{doctor,scope,inventory,check-access,tools}")

    doctor = commands.add_parser("doctor", parents=[output_parent], help="Readiness checks (exit 1 if not ready)")
    doctor.set_defaults(func=_cmd_doctor)

    scope = commands.add_parser("scope", help="Rules of engagement (scope.yaml)")
    scope.set_defaults(func=_print_help(scope))
    scope_commands = scope.add_subparsers(dest="scope_command", metavar="{show,import}")
    show = scope_commands.add_parser("show", parents=[output_parent], help="Show the installed scope")
    show.set_defaults(func=_cmd_scope_show)
    load = scope_commands.add_parser("import", parents=[output_parent], help="Validate and install a scope file")
    load.add_argument("file", type=Path, help="scope.yaml written and signed off by the approving authority")
    load.set_defaults(func=_cmd_scope_import)

    inventory = commands.add_parser("inventory", help="Inventory resolution through the scope guard")
    inventory.set_defaults(func=_print_help(inventory))
    inventory_commands = inventory.add_subparsers(dest="inventory_command", metavar="{resolve}")
    resolve = inventory_commands.add_parser("resolve", parents=[output_parent], help="Which hosts a selector reaches")
    resolve.add_argument("selector", help="all | group:<name> | host:<name>")
    resolve.set_defaults(func=_cmd_inventory_resolve)

    access = commands.add_parser(
        "check-access",
        parents=[output_parent],
        help="Read-only reach/authenticate check on in-scope hosts (exit 1 unless every host is ok)",
    )
    access.add_argument("selector", help="all | group:<name> | host:<name>")
    access.set_defaults(func=_cmd_check_access)

    tools = commands.add_parser("tools", help="Pinned, hash-verified scanner binaries (tool store)")
    tools.set_defaults(func=_print_help(tools))
    tool_commands = tools.add_subparsers(dest="tools_command", metavar="{list,install,verify}")
    listing = tool_commands.add_parser("list", parents=[output_parent], help="Lockfile tools and their state")
    listing.set_defaults(func=_cmd_tools_list)
    install = tool_commands.add_parser("install", parents=[output_parent], help="Download, verify and install")
    install.add_argument("tools", nargs="*", help="tool ids (default: every bundled tool in the lockfile)")
    install.set_defaults(func=_cmd_tools_install)
    verify = tool_commands.add_parser(
        "verify", parents=[output_parent], help="Re-hash installed tools (exit 1 if tampered)"
    )
    verify.set_defaults(func=_cmd_tools_verify)


def _print_help(parser: argparse.ArgumentParser) -> Callable[[argparse.Namespace], int]:
    def show_help(_args: argparse.Namespace) -> int:
        parser.print_help()
        return EXIT_OK

    return show_help


def _run(
    args: argparse.Namespace, kind: str, action: Callable[[Any, Any], dict[str, Any]], ok: Callable[[dict], bool]
) -> int:
    try:
        from src.posture import service
        from src.posture.output import render
    except ImportError as exc:
        print(f"posture unavailable ({exc}): {EXTRA_HINT}", file=sys.stderr)
        return EXIT_USAGE
    try:
        data = action(service, service.ServiceContext.from_env())
    except service.PostureError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        detail = getattr(exc, "detail", None)  # tool output for the operator; never sent to MCP clients
        if detail:
            print(detail, file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"Error: {exc.strerror or exc}{f' ({exc.filename})' if exc.filename else ''}", file=sys.stderr)
        return EXIT_USAGE
    print(render(kind, data, args.output))
    return EXIT_OK if ok(data) else EXIT_NOT_READY


def _cmd_doctor(args: argparse.Namespace) -> int:
    return _run(args, "doctor", lambda svc, ctx: svc.doctor(ctx), lambda data: data["ready"])


def _cmd_scope_show(args: argparse.Namespace) -> int:
    return _run(args, "scope", lambda svc, ctx: svc.scope_summary(ctx), lambda data: data["status"] == "active")


def _cmd_scope_import(args: argparse.Namespace) -> int:
    actor = f"{getpass.getuser()}@{socket.gethostname()}"
    return _run(args, "scope_import", lambda svc, ctx: svc.scope_import(ctx, args.file, actor), lambda _data: True)


def _cmd_inventory_resolve(args: argparse.Namespace) -> int:
    return _run(args, "resolve", lambda svc, ctx: svc.inventory_resolve(ctx, args.selector), lambda _data: True)


def _all_ok(data: dict[str, Any]) -> bool:
    return bool(data["results"]) and all(row["status"] == "ok" for row in data["results"])


def _cmd_check_access(args: argparse.Namespace) -> int:
    actor = f"{getpass.getuser()}@{socket.gethostname()}"
    return _run(args, "check_access", lambda svc, ctx: svc.check_access(ctx, args.selector, actor), _all_ok)


def _cmd_tools_list(args: argparse.Namespace) -> int:
    return _run(args, "tools", lambda svc, ctx: svc.tools_status(ctx), lambda _data: True)


def _cmd_tools_verify(args: argparse.Namespace) -> int:
    def all_trusted(data: dict[str, Any]) -> bool:
        return all(tool["state"] not in {"tampered", "untrusted", "error"} for tool in data["tools"])

    return _run(args, "tools", lambda svc, ctx: svc.tools_status(ctx), all_trusted)


def _cmd_tools_install(args: argparse.Namespace) -> int:
    actor = f"{getpass.getuser()}@{socket.gethostname()}"
    return _run(
        args,
        "tools_install",
        lambda svc, ctx: svc.tools_install(ctx, tuple(args.tools), actor),
        lambda data: all(r["result"] in {"installed", "already_installed"} for r in data["results"]),
    )

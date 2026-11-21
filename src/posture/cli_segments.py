"""`crowdsentinel posture segments`: the network zones posture reaches through a jump host
(posture.yaml `segments`; src/posture/segments.py). MCP: `posture_segments_status`."""

from __future__ import annotations

import argparse
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    parser = commands.add_parser("segments", help="Network zones posture reaches through a jump host")
    parser.set_defaults(func=_print_help(parser))
    sub = parser.add_subparsers(dest="segments_command", metavar="{status}")
    status = sub.add_parser("status", parents=[output_parent],
                            help="Each zone, its jump host, and what would stop a run through it (no connection)")  # fmt: skip
    status.set_defaults(func=_cmd_status)


def _cmd_status(args: argparse.Namespace) -> int:
    from src.posture import segments
    from src.posture.cli import _run

    return _run(args, "segments_status", lambda _svc, ctx: segments.status(ctx), lambda data: data["ready"])

"""`crowdsentinel posture bloodhound check`: the organisation's BloodHound CE (src/posture/bloodhound.py)
on the CLI, as MCP clients reach it (`posture_bloodhound_check`)."""

from __future__ import annotations

import argparse
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    bloodhound = commands.add_parser("bloodhound", help="The organisation's BloodHound CE (least-privilege tokens)")
    bloodhound.set_defaults(func=_print_help(bloodhound))
    sub = bloodhound.add_subparsers(dest="bloodhound_command", metavar="{check}")
    check = sub.add_parser("check", parents=[output_parent],
                           help="Reach the server; confirm each token's user has exactly its role")  # fmt: skip
    check.set_defaults(func=_cmd_check)


def _cmd_check(args: argparse.Namespace) -> int:
    from src.posture import bloodhound
    from src.posture.cli import _run

    return _run(args, "bloodhound_check", lambda _svc, ctx: bloodhound.check(ctx), lambda data: data["ready"])

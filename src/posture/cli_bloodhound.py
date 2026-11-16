"""`crowdsentinel posture bloodhound check | assess`: the organisation's BloodHound CE
(src/posture/bloodhound.py, bloodhound_assess.py) on the CLI, as MCP clients reach it
(`posture_bloodhound_check`, `posture_bloodhound_assess`)."""

from __future__ import annotations

import argparse
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    bloodhound = commands.add_parser("bloodhound", help="The organisation's BloodHound CE (least-privilege tokens)")
    bloodhound.set_defaults(func=_print_help(bloodhound))
    sub = bloodhound.add_subparsers(dest="bloodhound_command", metavar="{check,assess}")
    check = sub.add_parser("check", parents=[output_parent],
                           help="Reach the server; confirm each token's user has exactly its role")  # fmt: skip
    check.set_defaults(func=_cmd_check)
    assess = sub.add_parser("assess", parents=[output_parent],
                            help="Read-only queries of the graph for one domain, filed as findings")  # fmt: skip
    assess.add_argument("--domain", required=True, help="a domain the inventory names (posture_ad_domain)")
    assess.set_defaults(func=_cmd_assess)


def _cmd_check(args: argparse.Namespace) -> int:
    from src.posture import bloodhound
    from src.posture.cli import _run

    return _run(args, "bloodhound_check", lambda _svc, ctx: bloodhound.check(ctx), lambda data: data["ready"])


def _cmd_assess(args: argparse.Namespace) -> int:
    from src.posture import bloodhound_assess
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "bloodhound_assess", lambda _svc, ctx: bloodhound_assess.assess(ctx, args.domain, actor),
                lambda data: data["complete"])  # fmt: skip

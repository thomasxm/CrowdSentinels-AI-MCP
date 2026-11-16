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
    sub = bloodhound.add_subparsers(dest="bloodhound_command", metavar="{check,assess,query,lookup}")
    check = sub.add_parser("check", parents=[output_parent],
                           help="Reach the server; confirm each token's user has exactly its role")  # fmt: skip
    check.set_defaults(func=_cmd_check)
    assess = sub.add_parser("assess", parents=[output_parent],
                            help="Read-only queries of the graph for one domain, filed as findings")  # fmt: skip
    assess.add_argument("--domain", required=True, help="a domain the inventory names (posture_ad_domain)")
    assess.set_defaults(func=_cmd_assess)
    ask = sub.add_parser("query", parents=[output_parent],
                         help="One read-only Cypher query (MATCH ... RETURN ... LIMIT n, n at most 1000)")  # fmt: skip
    ask.add_argument("cypher")
    ask.add_argument("--properties", action="store_true", help="include the objects' properties")
    ask.set_defaults(func=_cmd_query)
    find = sub.add_parser("lookup", parents=[output_parent], help="Objects whose name contains NAME")
    find.add_argument("name")
    find.set_defaults(func=_cmd_lookup)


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


def _cmd_query(args: argparse.Namespace) -> int:
    from src.posture import bloodhound_query
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "bloodhound_query",
                lambda _svc, ctx: bloodhound_query.query(ctx, args.cypher, actor, args.properties),
                lambda data: not data["truncated"])  # fmt: skip


def _cmd_lookup(args: argparse.Namespace) -> int:
    from src.posture import bloodhound_query
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "bloodhound_query", lambda _svc, ctx: bloodhound_query.lookup(ctx, args.name, actor),
                lambda data: not data["truncated"])  # fmt: skip

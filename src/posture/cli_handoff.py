"""`crowdsentinel posture handoff import | list | report`: an investigation's handoff from IR and
posture's answer (src/posture/handoff.py). Scan a handoff's hosts with the `handoff:<id>`
selector. MCP: `posture_handoff_import`, `posture_handoffs` and `posture_handoff_report`."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    parser = commands.add_parser("handoff", help="Hosts an IR investigation asks posture about, and the answer")
    parser.set_defaults(func=_print_help(parser))
    sub = parser.add_subparsers(dest="handoff_command", metavar="{import,list,report}")
    load = sub.add_parser("import", parents=[output_parent], help="Import an IR handoff file (recorded)")
    load.add_argument("file", type=Path)
    load.set_defaults(func=_cmd_import)
    sub.add_parser("list", parents=[output_parent], help="The handoffs imported").set_defaults(func=_cmd_list)
    report = sub.add_parser("report", parents=[output_parent],
                            help="What posture knows about a handoff's hosts (context, not evidence)")  # fmt: skip
    report.add_argument("investigation_id")
    report.add_argument("--file", type=Path, help="also write it here (0600), for IR to import")
    report.set_defaults(func=_cmd_report)


def _cmd_import(args: argparse.Namespace) -> int:
    from src.posture import handoff
    from src.posture.cli import _actor, _run
    from src.posture.service import read_limited

    actor = _actor()
    return _run(args, "handoff_import",
                lambda _svc, ctx: handoff.import_handoff(ctx, read_limited(args.file), str(args.file), actor),
                lambda _d: True)  # fmt: skip


def _cmd_list(args: argparse.Namespace) -> int:
    from src.posture import handoff
    from src.posture.cli import _run

    return _run(args, "handoff_list", lambda _svc, ctx: handoff.list_handoffs(ctx), lambda _d: True)


def _cmd_report(args: argparse.Namespace) -> int:
    from src.posture import handoff
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "handoff_report",
                lambda _svc, ctx: handoff.report(ctx, args.investigation_id, actor, args.file), lambda _d: True)  # fmt: skip

"""`crowdsentinel posture export`: findings as ECS, CSV, OCSF or an HTML report (src/posture/
export.py). Without --file the export goes to standard output (for pipes) and its summary to
standard error. MCP: `posture_export` (always to a file under the posture home)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import add_finding_filters
    from src.posture.export import FORMATS

    parser = commands.add_parser("export", parents=[output_parent],
                                 help="Findings as ECS JSON lines, CSV, OCSF or an HTML report")  # fmt: skip
    parser.add_argument("--format", "-f", required=True, choices=FORMATS, dest="export_format")
    parser.add_argument("--file", type=Path, help="write it here (0600) instead of standard output")
    parser.add_argument("--force", action="store_true", help="with --file: replace a file that exists")
    add_finding_filters(parser)
    parser.set_defaults(func=_cmd_export)


def _cmd_export(args: argparse.Namespace) -> int:
    from src.posture.cli import EXIT_OK, EXIT_USAGE, _actor
    from src.posture.output import render

    try:
        from src.posture import service
        from src.posture.cli import finding_filters
        from src.posture.export import export

        ctx = service.ServiceContext.from_env()
        filters, wanted = finding_filters(service, args)
        stream = sys.stdout.buffer if args.file is None else None
        summary = export(ctx, _actor(), args.export_format, filters, wanted, target=args.file, stream=stream,
                         force=args.force)  # fmt: skip
    except BrokenPipeError:  # the reader stopped early (`| head`): the ledger says the export is incomplete
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())  # no second error when Python exits
        print("Error: the output was closed before the export finished (ledgered as incomplete)", file=sys.stderr)
        return EXIT_USAGE
    except Exception as exc:  # noqa: BLE001 - PostureError, OSError: the message, never a traceback
        from src.posture.errors import PostureError

        if not isinstance(exc, (PostureError, OSError)):
            raise
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.file is None:
        print(render("export", summary, "summary"), file=sys.stderr)
    else:
        print(render("export", summary, args.output))
    return EXIT_OK

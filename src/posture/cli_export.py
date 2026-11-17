"""`crowdsentinel posture export`: findings as ECS, CSV, OCSF or an HTML report (src/posture/
export.py). Without --file the export goes to standard output (for pipes) and its summary to
standard error. MCP: `posture_export` (always to a file under the posture home)."""

from __future__ import annotations

import argparse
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
        summary, text = export(ctx, _actor(), args.export_format, filters, wanted, target=args.file,
                               to_stdout=args.file is None)  # fmt: skip
    except Exception as exc:  # noqa: BLE001 - PostureError, OSError: the message, never a traceback
        from src.posture.errors import PostureError

        if not isinstance(exc, (PostureError, OSError)):
            raise
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if text is not None:
        sys.stdout.write(text)
        print(render("export", summary, "summary"), file=sys.stderr)
    else:
        print(render("export", summary, args.output))
    return EXIT_OK

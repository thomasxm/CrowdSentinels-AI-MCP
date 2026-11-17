"""`crowdsentinel posture executor sync | status`: the Semaphore project posture runs on (plan P9,
D1; src/posture/executors/semaphore_sync.py). MCP: `posture_executor_status` (read-only) and
`posture_executor_sync` (a queued operation)."""

from __future__ import annotations

import argparse
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    executor = commands.add_parser("executor", help="The external executor posture runs on (Semaphore)")
    executor.set_defaults(func=_print_help(executor))
    sub = executor.add_subparsers(dest="executor_command", metavar="{sync,status}")
    sync = sub.add_parser("sync", parents=[output_parent],
                          help="Create or bring back posture's repository, environment and templates there")  # fmt: skip
    sync.add_argument("--check", action="store_true", help="only say what would change")
    sync.set_defaults(func=_cmd_sync)
    status = sub.add_parser("status", parents=[output_parent], help="Is the project ready for posture's runs?")
    status.set_defaults(func=_cmd_status)


def _settings(ctx: Any) -> Any:
    from src.posture.config.loader import load_posture_config

    return load_posture_config(ctx.home).config.executor.semaphore


def _cmd_sync(args: argparse.Namespace) -> int:
    from src.posture.cli import _run
    from src.posture.executors import semaphore_sync

    return _run(args, "executor_sync", lambda _svc, ctx: semaphore_sync.sync(_settings(ctx), check=args.check),
                lambda data: data["in_sync"] or not data["check"])  # fmt: skip


def _cmd_status(args: argparse.Namespace) -> int:
    from src.posture.cli import _run
    from src.posture.executors import semaphore_sync

    return _run(args, "executor_status", lambda _svc, ctx: semaphore_sync.status(_settings(ctx)),
                lambda data: data["in_sync"])  # fmt: skip

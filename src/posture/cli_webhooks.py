"""`crowdsentinel posture webhooks status | deliver | test | reset`: the organisation's systems
posture tells about what happens (src/posture/webhooks.py). MCP: `posture_webhooks_status`,
`posture_webhooks_deliver` and `posture_webhook_test` (queued); reset is the operator's."""

from __future__ import annotations

import argparse
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    parser = commands.add_parser("webhooks", help="Tell the organisation's systems what happens in posture")
    parser.set_defaults(func=_print_help(parser))
    sub = parser.add_subparsers(dest="webhooks_command", metavar="{status,deliver,test,skip,reset}")
    sub.add_parser("status", parents=[output_parent], help="What each webhook received and what waits").set_defaults(
        func=_cmd_status
    )
    deliver = sub.add_parser("deliver", parents=[output_parent], help="Send what has not been sent yet")
    deliver.add_argument("name", nargs="?", help="one webhook (default: all)")
    deliver.add_argument("--now", action="store_true", help="retry now, without waiting after a failure")
    deliver.set_defaults(func=_cmd_deliver)
    test = sub.add_parser("test", parents=[output_parent], help="Send a test event now (recorded in the ledger)")
    test.add_argument("name")
    test.set_defaults(func=_cmd_test)
    skip = sub.add_parser("skip", parents=[output_parent],
                          help="Skip the one event a webhook is stuck on (a receiver that always refuses it); recorded")  # fmt: skip
    skip.add_argument("name")
    skip.set_defaults(func=_cmd_skip)
    reset = sub.add_parser("reset", parents=[output_parent],
                           help="Skip to the end of the ledger (after a ledger rebuild); recorded")  # fmt: skip
    reset.add_argument("name")
    reset.set_defaults(func=_cmd_reset)


def _cmd_status(args: argparse.Namespace) -> int:
    from src.posture import webhooks
    from src.posture.cli import _run

    return _run(args, "webhooks", lambda _svc, ctx: webhooks.status(ctx), lambda data: data["ok"])


def _cmd_deliver(args: argparse.Namespace) -> int:
    from src.posture import webhooks
    from src.posture.cli import _run

    return _run(args, "webhooks_deliver", lambda _svc, ctx: webhooks.deliver(ctx, only=args.name, force=args.now),
                lambda data: data["ok"])  # fmt: skip


def _cmd_skip(args: argparse.Namespace) -> int:
    from src.posture import webhooks
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "webhook_skip", lambda _svc, ctx: webhooks.skip(ctx, args.name, actor), lambda _d: True)


def _cmd_test(args: argparse.Namespace) -> int:
    from src.posture import webhooks
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "webhooks_deliver", lambda _svc, ctx: webhooks.test(ctx, args.name, actor),
                lambda data: data["ok"])  # fmt: skip


def _cmd_reset(args: argparse.Namespace) -> int:
    from src.posture import webhooks
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "webhook_reset", lambda _svc, ctx: webhooks.reset(ctx, args.name, actor), lambda _d: True)

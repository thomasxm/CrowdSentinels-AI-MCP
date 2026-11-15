"""`crowdsentinel posture approvals list | sign`: the person's side of requests an AI client made
over MCP (src/posture/approval_gate.py). The signer is shown what they approve before their key
signs it: a plan's ready hosts (and a configuration plan's scripts), or the exact record."""

from __future__ import annotations

import argparse
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    approvals = commands.add_parser("approvals", help="Approval requests from MCP clients: list them, sign them")
    approvals.set_defaults(func=_print_help(approvals))
    sub = approvals.add_subparsers(dest="approvals_command", metavar="{list,sign}")
    listing = sub.add_parser("list", parents=[output_parent], help="Requests waiting for an approver's signature")
    listing.set_defaults(func=_cmd_list)
    sign = sub.add_parser("sign", parents=[output_parent], help="Sign a request with your approver key")
    sign.add_argument("request_id", help="apr-<16 hex>, from `approvals list` or the client")
    sign.add_argument("--key", required=True, help="your approver key (private key file, or its .pub with ssh-agent)")
    sign.set_defaults(func=_cmd_sign)


def _cmd_list(args: argparse.Namespace) -> int:
    from src.posture import approval_gate
    from src.posture.cli import _run

    action = lambda _svc, ctx: {"requests": approval_gate.pending(ctx.home, ctx.now())}  # noqa: E731
    return _run(args, "approvals", action, lambda _data: True)


def _show(ctx: Any, record: dict[str, Any]) -> None:
    import base64
    import sys

    if record["action"] == "remediate_approve":
        from src.posture.cli_remediate import _scripts
        from src.posture.remediation import plans

        document, _ = plans.load(ctx.home, record["subject"])
        ready = [h["name"] for h in document["hosts"] if h["status"] == "ready"]
        print(f"{record['subject']}: ready hosts {', '.join(ready) or '-'}; requested by {record['requested_by']}",
              file=sys.stderr)  # fmt: skip
        if document.get("kind") == "config":
            print(_scripts(document), file=sys.stderr)
        return
    print(f"{record['action']} requested by {record['requested_by']}, exactly:", file=sys.stderr)
    print(base64.b64decode(record["message_b64"]).decode(errors="replace"), file=sys.stderr)


def _cmd_sign(args: argparse.Namespace) -> int:
    from pathlib import Path

    from src.posture.cli import _actor, _run

    actor = _actor()

    def action(_svc: Any, ctx: Any) -> dict[str, Any]:
        from src.posture import approval_gate
        from src.posture.config.loader import load_posture_config

        _show(ctx, approval_gate._load(ctx.home, args.request_id, ctx.now()))
        keys = load_posture_config(ctx.home).config.remediation.approver_keys
        return approval_gate.sign_stored(ctx.home, args.request_id, Path(args.key).expanduser(), keys, ctx.now(), actor)

    return _run(args, "approval_signed", action, lambda _data: True)

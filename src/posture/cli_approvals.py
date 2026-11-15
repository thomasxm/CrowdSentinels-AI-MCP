"""`crowdsentinel posture approvals list | sign | request | confirm`: the signed approval gate
(src/posture/approval_gate.py, src/posture/gated.py) on the CLI as over MCP. Whoever drives
posture (an AI over MCP or through this CLI) makes a `request`; the person holding an approver key
`sign`s it, shown first what they approve (a plan's ready hosts and a configuration plan's
scripts, or the exact record); `confirm` then carries it out."""

from __future__ import annotations

import argparse
from pathlib import Path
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
    _register_request(sub, output_parent)
    confirm = sub.add_parser("confirm", parents=[output_parent], help="Carry out a signed request")
    confirm.add_argument("request_id", help="apr-<16 hex>")
    confirm.add_argument("--signature-file", type=Path, help="the signature ssh-keygen wrote (default: the one "
                         "`approvals sign` stored)")  # fmt: skip
    confirm.set_defaults(func=_cmd_confirm)


def _register_request(sub: Any, output_parent: argparse.ArgumentParser) -> None:
    request = sub.add_parser("request", help="Ask an approver to sign one action")
    request.set_defaults(func=lambda args: (request.print_help(), 2)[1])
    actions = request.add_subparsers(dest="request_action", metavar="{remediate,scope-import,hold-ack,token,setup}")
    remediate = actions.add_parser("remediate", parents=[output_parent], help="Approve exactly this plan")
    remediate.add_argument("plan_id")
    remediate.add_argument("--sha256", required=True, help="the plan's SHA-256 (`remediate show`)")
    scope = actions.add_parser("scope-import", parents=[output_parent], help="Install this scope file")
    scope.add_argument("file", type=Path)
    hold = actions.add_parser("hold-ack", parents=[output_parent], help="Scan or check hosts IR holds, for an hour")
    hold.add_argument("selector", help="all | group:<name> | host:<name>")
    hold.add_argument("--investigation", action="append", required=True, help="(repeatable) from `holds list`")
    token = actions.add_parser("token", parents=[output_parent], help="Issue an HTTP bearer token")
    token.add_argument("subject")
    token.add_argument("--lifetime", default="30d")
    token.add_argument("--scope", action="append", default=[])
    setup = actions.add_parser("setup", parents=[output_parent], help="Run setup with this answers file")
    setup.add_argument("answers", type=Path)
    setup.add_argument("--step", action="append", default=[], help="(repeatable) only these steps")
    for parser in (remediate, scope, hold, token, setup):
        parser.set_defaults(func=_cmd_request)


def _ask(args: argparse.Namespace, ctx: Any, actor: str) -> dict[str, Any]:
    from src.posture import gated

    if args.request_action == "remediate":
        from src.posture.remediation import commands

        return commands.approval_request(ctx, args.plan_id, args.sha256, actor)["approval_request"]
    if args.request_action == "scope-import":
        from src.posture.config.loader import read_limited

        return gated.scope_import_request(ctx, read_limited(args.file).decode(), actor)
    if args.request_action == "hold-ack":
        return gated.hold_ack_request(ctx, args.selector, args.investigation, actor)
    if args.request_action == "token":
        return gated.token_create_request(ctx, args.subject, args.lifetime, args.scope, actor)
    return gated.setup_apply_request(ctx, str(args.answers), args.step, actor)


def _cmd_request(args: argparse.Namespace) -> int:
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "approval_request", lambda _svc, ctx: _ask(args, ctx, actor), lambda _data: True)


_RESULT_KINDS = {"remediate_approve": "remediate_decision", "scope_import": "scope_import", "hold_ack": "approval_grant",
                 "token_create": "token", "setup_apply": "setup"}  # fmt: skip


def _cmd_confirm(args: argparse.Namespace) -> int:
    import sys

    from src.posture import gated
    from src.posture.cli import EXIT_OK, EXIT_USAGE, _actor
    from src.posture.errors import PostureError
    from src.posture.output import render
    from src.posture.service import ServiceContext

    actor = _actor()
    try:
        signature = args.signature_file.read_text() if args.signature_file else None
        action, data = gated.confirm(ServiceContext.from_env(), args.request_id, signature, actor)
    except (PostureError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(render(_RESULT_KINDS[action], data, args.output))
    return EXIT_OK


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

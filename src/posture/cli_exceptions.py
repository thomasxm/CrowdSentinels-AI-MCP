"""`crowdsentinel posture exception request | approve | revoke | list | show` and `posture vex
import` (src/posture/exceptions.py, src/posture/vex.py). MCP: posture_exception_request,
posture_exceptions, posture_exception_show, posture_exception_revoke, posture_vex_import, and
approval through the approval gate (posture_exception_approve_request / posture_exception_approve)."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

SELECTOR_HELP = "the hosts: all (default) | group:<name> | host:<name> | handoff:<id>"


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    group = commands.add_parser(
        "exception", help="Risk acceptance, VEX not_affected, false positives: with an end date"
    )
    group.set_defaults(func=_print_help(group))
    sub = group.add_subparsers(dest="exception_command", metavar="{request,approve,revoke,list,show}")
    request = sub.add_parser("request", parents=[output_parent], help="Ask for an exception (changes nothing yet)")
    request.add_argument("--kind", choices=("accepted", "not_affected", "false_positive"), default="accepted")
    request.add_argument("--finding", action="append", default=[], help="a finding fingerprint (repeatable)")
    request.add_argument("--issue", help="a CVE, advisory or check id (instead of --finding)")
    request.add_argument("--selector", help=SELECTOR_HELP)
    request.add_argument("--package", help="only in this package (with --issue)")
    request.add_argument("--justification", required=True, help="why the risk is accepted or does not apply")
    request.add_argument("--owner", required=True, help="who owns the risk")
    request.add_argument("--compensating", default="", help="the controls that compensate")
    request.add_argument(
        "--until", required=True, help="the end: a date (2027-03-31) or datetime with a zone; <= 365 days"
    )
    request.set_defaults(func=_cmd_request)
    approve = sub.add_parser("approve", parents=[output_parent], help="Approve exactly this request")
    approve.add_argument("exception_id")
    approve.add_argument("--sha256", required=True, help="the request's SHA-256 (`exception show`)")
    approve.add_argument("--key", help="your approver key, when remediation.approver_keys is set")
    approve.set_defaults(func=_cmd_approve)
    revoke = sub.add_parser("revoke", parents=[output_parent], help="End an exception now: its findings reopen")
    revoke.add_argument("exception_id")
    revoke.add_argument("--reason", required=True)
    revoke.set_defaults(func=_cmd_revoke)
    listing = sub.add_parser("list", parents=[output_parent], help="Every exception and its state")
    listing.set_defaults(func=_cmd_list)
    show = sub.add_parser("show", parents=[output_parent], help="One exception: its record, state, findings")
    show.add_argument("exception_id")
    show.set_defaults(func=_cmd_show)
    vex = commands.add_parser("vex", help="VEX documents (OpenVEX, CycloneDX VEX, CSAF VEX)")
    vex.set_defaults(func=_print_help(vex))
    vex_sub = vex.add_subparsers(dest="vex_command", metavar="{import}")
    imported = vex_sub.add_parser("import", parents=[output_parent],
                                  help="Request a not_affected exception from a VEX document")  # fmt: skip
    imported.add_argument("file", type=Path)
    imported.add_argument("--owner", required=True, help="who owns the decision to trust it")
    imported.add_argument("--until", required=True, help="the end: a date or datetime with a zone; <= 365 days")
    imported.add_argument("--selector", help=SELECTOR_HELP)
    imported.set_defaults(func=_cmd_vex)


def _cmd_request(args: argparse.Namespace) -> int:
    from src.posture import exceptions
    from src.posture.cli import _actor, _run

    actor = _actor()

    def action(_svc: Any, ctx: Any) -> dict[str, Any]:
        rules = exceptions.build_rules(ctx, args.finding, args.issue, args.selector, args.package)
        return exceptions.request(ctx, actor, kind=args.kind, justification=args.justification, owner=args.owner,
                                  until=args.until, rules=rules, compensating=args.compensating)  # fmt: skip

    return _run(args, "exception_request", action, lambda _d: True)


def _confirm_at_terminal(shown: dict[str, Any]) -> None:
    """Without approver keys: a person at an interactive terminal retypes the start of the hash."""
    import json
    import sys

    from src.posture.errors import PostureError

    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise PostureError(
            "approval needs an interactive terminal (or remediation.approver_keys and --key): nothing approved"
        )
    print(json.dumps(shown, indent=2), file=sys.stderr)
    typed = input(f"Approve {shown['exception_id']}? Type the first 12 characters of its SHA-256: ").strip().lower()
    if typed != shown["sha256"][:12]:
        raise PostureError("confirmation did not match: nothing approved")


def _cmd_approve(args: argparse.Namespace) -> int:
    from src.posture import exceptions
    from src.posture.cli import _actor, _run

    actor = _actor()

    def action(_svc: Any, ctx: Any) -> dict[str, Any]:
        shown = exceptions.show(ctx, args.exception_id)
        exceptions.approval_core(ctx, args.exception_id, args.sha256, actor, "terminal")  # refusals before the prompt
        if not args.key and not exceptions._approver_keys(ctx):
            _confirm_at_terminal({k: shown[k] for k in ("exception_id", "sha256", "kind", "until", "owner", "justification",
                                                         "compensating", "scope", "rule_count", "matches_now")})  # fmt: skip
        key = Path(args.key).expanduser() if args.key else None
        return exceptions.approve(ctx, args.exception_id, args.sha256, actor, key)

    return _run(args, "exception_decision", action, lambda _d: True)


def _cmd_revoke(args: argparse.Namespace) -> int:
    from src.posture import exceptions
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "exception_decision",
                lambda _svc, ctx: exceptions.revoke(ctx, args.exception_id, args.reason, actor), lambda _d: True)  # fmt: skip


def _cmd_list(args: argparse.Namespace) -> int:
    from src.posture import exceptions
    from src.posture.cli import _run

    return _run(args, "exceptions", lambda _svc, ctx: exceptions.listing(ctx), lambda _d: True)


def _cmd_show(args: argparse.Namespace) -> int:
    from src.posture import exceptions
    from src.posture.cli import _run

    return _run(args, "exception_show", lambda _svc, ctx: exceptions.show(ctx, args.exception_id), lambda _d: True)


def _cmd_vex(args: argparse.Namespace) -> int:
    from src.posture import vex
    from src.posture.cli import _actor, _run

    actor = _actor()

    def action(_svc: Any, ctx: Any) -> dict[str, Any]:
        content = vex.read_document(args.file)
        return vex.vex_import(ctx, actor, content, args.until, args.owner, args.selector)

    return _run(args, "exception_request", action, lambda _d: True)

"""`crowdsentinel posture remediate ...`. Approval is a person's: on the CLI they
type the plan's SHA-256 (or sign with their approver key); an AI client over MCP asks for
approval and the person signs the request with `posture approvals sign` or ssh-keygen
(src/posture/approval_gate.py, src/posture/cli_approvals.py)."""

from __future__ import annotations

import argparse
from typing import Any

from src.posture.output_remediation import printable  # one escape for every display (re-exported)

SEVERITIES = ["critical", "high", "medium", "low", "unknown"]
LAYERS = [
    "os_packages",
    "os_patches",
    "app_dependencies",
    "config",
    "hardening",
    "local_weakness",
    "integrity",
    "active_directory",
    "network",
    "triage",
]  # the findings layers (src/posture/findings/models.py)


def _commands() -> Any:
    from src.posture.remediation import commands  # imported only when used

    return commands


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    remediate = commands.add_parser("remediate", help="Plan, approve and apply remediation (patching)")
    sub = remediate.add_subparsers(
        dest="remediate_command", metavar="{plan,list,show,status,guidance,approve,reject,apply,verify,rollback}"
    )
    from src.posture.cli import _print_help

    remediate.set_defaults(func=_print_help(remediate))
    _register_plan(sub, output_parent)
    listing = sub.add_parser("list", parents=[output_parent], help="Stored plans and their approval state")
    listing.set_defaults(func=_cmd_list)
    show = sub.add_parser("show", parents=[output_parent], help="One plan in full, with its SHA-256")
    show.add_argument("plan_id")
    show.add_argument("--script", metavar="HOST", help="print a configuration plan's script for HOST, line-numbered")
    show.set_defaults(func=_cmd_show)
    approve = sub.add_parser("approve", parents=[output_parent], help="Approve exactly this plan (by its SHA-256)")
    approve.add_argument("plan_id")
    approve.add_argument("--sha256", required=True, help="the plan's SHA-256, as `remediate show` prints it")
    approve.add_argument("--key", help="your approver key (private key, or its .pub with ssh-agent / a FIDO key)")
    approve.set_defaults(func=_cmd_approve)
    ticket = sub.add_parser("ticket", parents=[output_parent],
                            help="Open the change ticket for exactly this plan (approval_backend: itsm_webhook)")  # fmt: skip
    ticket.add_argument("plan_id")
    ticket.add_argument("--sha256", required=True, help="the plan's SHA-256, as `remediate show` prints it")
    ticket.set_defaults(func=_cmd_ticket)
    ticket_sync = sub.add_parser("ticket-sync", parents=[output_parent],
                                 help="Read change tickets' decisions (one plan, or every pending one)")  # fmt: skip
    ticket_sync.add_argument("plan_id", nargs="?")
    ticket_sync.set_defaults(func=_cmd_ticket_sync)
    reject = sub.add_parser("reject", parents=[output_parent], help="Reject a plan (it can never be applied)")
    reject.add_argument("plan_id")
    reject.add_argument("--reason", required=True)
    reject.set_defaults(func=_cmd_reject)
    guidance = sub.add_parser(
        "guidance",
        parents=[output_parent],
        help="The fix for each finding: the change, the commands to run on the host, and the posture plan that "
        "makes it",
    )
    guidance.add_argument("--host", action="append", default=[], metavar="HOST", help="(repeatable) host id or name, "
                          "or ad:DOMAIN")  # fmt: skip
    guidance.add_argument("--layer", action="append", default=[], choices=LAYERS, help="(repeatable)")
    guidance.add_argument("--severity", action="append", default=[], choices=[*SEVERITIES, "info"], help="(repeatable)")
    guidance.add_argument("--finding", action="append", default=[], metavar="FINGERPRINT", help="(repeatable; >= 8 "
                          "chars) exactly these findings")  # fmt: skip
    guidance.add_argument("--limit", type=int, default=100, help="findings per page (most severe first; max 500)")
    guidance.add_argument("--offset", type=int, default=0)
    guidance.set_defaults(func=_cmd_guidance)
    status = sub.add_parser(
        "status", parents=[output_parent], help="A plan's state and, once applied, each host's outcome"
    )
    status.add_argument("plan_id")
    status.set_defaults(func=_cmd_status)
    apply = sub.add_parser("apply", parents=[output_parent], help="Apply an approved plan (changes the hosts)")
    apply.add_argument("plan_id")
    apply.add_argument(
        "--interactive",
        "-i",
        action="store_true",
        help="Approve each host individually at apply time (TTY only; y/n/s/q per host)",
    )
    apply.set_defaults(func=_cmd_apply)
    verify = sub.add_parser("verify", parents=[output_parent], help="Rescan an applied plan's hosts; what it fixed")
    verify.add_argument("plan_id")
    verify.set_defaults(func=_cmd_verify)
    rollback = sub.add_parser(
        "rollback", parents=[output_parent], help="Plan putting an applied plan's packages back (needs approval)"
    )
    rollback.add_argument("plan_id")
    rollback.set_defaults(func=_cmd_rollback)


def _register_plan(sub: Any, output_parent: argparse.ArgumentParser) -> None:
    plan = sub.add_parser(
        "plan", parents=[output_parent], help="Plan package fixes for findings (check mode: nothing is installed)"
    )
    plan.add_argument("selector", help="all | group:<name> | host:<name> | handoff:<id> (an IR handoff's hosts)")
    plan.add_argument(
        "--layer",
        choices=["os_packages", "os_patches", "config", "integrity", "onboard"],
        default="os_packages",
        help="os_packages (package updates, default), os_patches (Windows updates), config (failed benchmark "
        "rules: the host's OpenSCAP fixes on Linux, the baseline's values on Windows), integrity (fix what "
        "posture's own checks found: quarantine, restore from the package or by System File Checker, disable "
        "entries and lines, narrow permissions, lock accounts; with an undo) or onboard (prepare targets: scan and "
        "patch accounts, keys, sudo rules; as posture_onboard_user)",
    )
    plan.add_argument("--kev", action="store_true", help="only findings in CISA KEV")
    plan.add_argument("--decision", action="append", default=[], metavar="SSVC", help="act | attend | track* | track")
    plan.add_argument("--due-within", type=int, metavar="DAYS", help="only findings due within DAYS")
    plan.add_argument("--severity", action="append", default=[], choices=SEVERITIES, help="(repeatable)")
    plan.add_argument("--finding", action="append", default=[], metavar="FINGERPRINT", help="(repeatable; >= 12 chars)")
    plan.add_argument("--ack-hold", action="append", default=[], metavar="INVESTIGATION_ID", help="as for check-access")
    plan.add_argument("--hold-grant", metavar="GRANT_ID", help="as for check-access")
    plan.set_defaults(func=_cmd_plan)


def _criteria(args: argparse.Namespace) -> Any:
    from src.posture.errors import PostureError
    from src.posture.remediation.planner import Criteria

    short = [f for f in args.finding if len(f) < 12 or not all(c in "0123456789abcdef" for c in f)]
    if short:
        raise PostureError(f"--finding takes a fingerprint or a prefix of at least 12 hex characters: {short[0]!r}")
    if args.due_within is not None and args.due_within < 0:
        raise PostureError("--due-within takes a number of days (0 or more)")
    return Criteria(
        kev_only=args.kev,
        decisions=tuple(d.lower() for d in args.decision),
        due_within_days=args.due_within,
        severities=tuple(dict.fromkeys(args.severity)),
        fingerprints=tuple(dict.fromkeys(args.finding)),
    )


def _cmd_plan(args: argparse.Namespace) -> int:
    from src.posture.cli import _actor, _run

    actor = _actor()

    def action(_svc: Any, ctx: Any) -> dict[str, Any]:
        from src.posture.cli import _acknowledged

        held = _acknowledged(ctx, args, actor)
        return _commands().plan(ctx, args.selector, actor, _criteria(args), held, args.layer)

    return _run(args, "remediate_plan", action, _has_ready_host)


def _has_ready_host(data: dict[str, Any]) -> bool:
    return any(h["status"] == "ready" for h in (data.get("plan") or {}).get("hosts", []))


def _cmd_list(args: argparse.Namespace) -> int:
    from src.posture.cli import _run

    return _run(args, "remediate_list", lambda _svc, ctx: _commands().list_plans(ctx), lambda _data: True)


def numbered(script: str) -> str:
    """A script as a person should read it: numbered lines, anything not printable escaped."""
    lines = script.split("\n")
    width = len(str(len(lines)))
    return "\n".join(f"{n:>{width}}  {printable(line)}" for n, line in enumerate(lines, 1))


def _scripts(document: dict[str, Any], only: str | None = None) -> str:
    parts = []
    for entry in document["hosts"]:
        if entry.get("script") and (only is None or entry["name"] == only):
            head = printable(f"=== {entry['name']}: {len(entry['script'].splitlines())} lines, "
                             f"sha256 {entry['script_sha256']}")  # fmt: skip
            parts.append(f"{head}\n{numbered(entry['script'])}")
            if entry.get("undo"):  # a host-fix plan: what its rollback would run, read with it
                parts.append(printable(f"=== {entry['name']}: undo, sha256 {entry['undo_sha256']}") + "\n"
                             + numbered(entry["undo"]))  # fmt: skip
    return "\n\n".join(parts)


def _cmd_show_script(args: argparse.Namespace) -> int:
    import sys

    from src.posture.cli import EXIT_OK, EXIT_USAGE
    from src.posture.errors import PostureError
    from src.posture.remediation import plans
    from src.posture.service import ServiceContext

    try:
        document, _ = plans.load(ServiceContext.from_env().home, args.plan_id)
    except PostureError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    text = _scripts(document, args.script)
    if not text:
        print(f"Error: plan {args.plan_id} has no script for {args.script}", file=sys.stderr)
        return EXIT_USAGE
    print(text)
    return EXIT_OK


def _cmd_show(args: argparse.Namespace) -> int:
    if args.script:
        return _cmd_show_script(args)
    from src.posture.cli import _run

    return _run(args, "remediate_show", lambda _svc, ctx: _commands().show(ctx, args.plan_id), lambda _data: True)


def _confirm_at_terminal(plan_id: str, sha256: str) -> None:
    """Without approver keys, approval needs a person at an interactive terminal who retypes the
    start of the hash: a script, a pipe or an MCP server cannot answer this prompt."""
    import sys

    from src.posture.errors import PostureError

    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise PostureError(
            "approval needs an interactive terminal (or remediation.approver_keys and --key): nothing approved"
        )
    typed = input(f"Approve {plan_id}? Type the first 12 characters of its SHA-256 to confirm: ").strip().lower()
    if typed != sha256.strip().lower()[:12]:
        raise PostureError("confirmation did not match: nothing approved")


def _cmd_approve(args: argparse.Namespace) -> int:
    from pathlib import Path

    from src.posture.cli import _actor, _run

    actor = _actor()

    def action(_svc: Any, ctx: Any) -> dict[str, Any]:
        import sys

        from src.posture.remediation import plans

        commands = _commands()
        if commands._policy(ctx).approval_backend == "itsm_webhook":  # before asking anyone to confirm
            raise plans.PlanError(plans.ITSM_ONLY)
        document, _ = plans.load(ctx.home, args.plan_id)
        if document.get("kind") in ("config", "hostfix", "onboard", "winfix", "pfsensefix"):  # exactly what will run
            print(_scripts(document), file=sys.stderr)
        if not commands.needs_key(ctx):
            _confirm_at_terminal(args.plan_id, args.sha256)
        key = Path(args.key).expanduser() if args.key else None
        return commands.approve(ctx, args.plan_id, args.sha256, actor, key)

    return _run(args, "remediate_decision", action, lambda data: data["state"] == "approved")


def _cmd_status(args: argparse.Namespace) -> int:
    from src.posture.cli import _run

    return _run(args, "remediate_status", lambda _svc, ctx: _commands().status(ctx, args.plan_id), lambda _data: True)


def _cmd_guidance(args: argparse.Namespace) -> int:
    from src.posture.cli import _run
    from src.posture.remediation.guidance import guidance

    def action(_svc: Any, ctx: Any) -> dict[str, Any]:
        return guidance(ctx, hosts=tuple(args.host), layers=tuple(args.layer), severities=tuple(args.severity),
                        fingerprints=tuple(args.finding), limit=args.limit, offset=args.offset)  # fmt: skip

    return _run(args, "remediate_fix_guidance", action, lambda _data: True)


def _cmd_ticket(args: argparse.Namespace) -> int:
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "remediate_ticket", lambda _svc, ctx: _commands().ticket(ctx, args.plan_id, args.sha256, actor),
                lambda _d: True)  # fmt: skip


def _cmd_ticket_sync(args: argparse.Namespace) -> int:
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "remediate_ticket_sync", lambda _svc, ctx: _commands().ticket_sync(ctx, args.plan_id, actor),
                lambda d: not any("error" in p for p in d["plans"]))  # fmt: skip


def _cmd_reject(args: argparse.Namespace) -> int:
    from src.posture.cli import _actor, _run

    actor = _actor()
    action = lambda _svc, ctx: _commands().reject(ctx, args.plan_id, args.reason, actor)  # noqa: E731
    return _run(args, "remediate_decision", action, lambda data: data["state"] == "rejected")


def _tty_confirmer() -> Any:
    """Prompt stderr once per host: y (apply) / n (skip, plan stays open) / s (show apply list) / q (quit)."""
    import sys

    from src.posture.errors import PostureError

    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise PostureError("--interactive requires a TTY on stdin and stderr")

    def ask(entry: dict[str, Any]) -> str:
        changes = entry.get("apply") or []
        held = entry.get("held") or []
        print(
            f"\nhost: {entry['name']}  changes: {len(changes)}  held: {len(held)}",
            file=sys.stderr,
        )
        if held:
            print(f"  left alone (held on the host): {', '.join(held)}", file=sys.stderr)
        preview = ", ".join(changes[:5]) + (f", ... (+{len(changes) - 5} more)" if len(changes) > 5 else "")
        print(f"  will apply: {preview or '(nothing)'}", file=sys.stderr)
        while True:
            print("  [y]es apply / [n]o skip / [s]how full apply list / [q]uit: ", end="", file=sys.stderr, flush=True)
            answer = input().strip().lower()
            if answer in ("y", "yes"):
                return "yes"
            if answer in ("n", "no", "skip"):
                return "no"
            if answer in ("s", "show"):
                print("    " + "\n    ".join(changes), file=sys.stderr)
                continue
            if answer in ("q", "quit"):
                return "quit"

    return ask


def _cmd_apply(args: argparse.Namespace) -> int:
    from src.posture.cli import _actor, _run

    actor = _actor()
    confirmer = _tty_confirmer() if getattr(args, "interactive", False) else None
    action = lambda _svc, ctx: _commands().apply(ctx, args.plan_id, actor, interactive_confirm=confirmer)  # noqa: E731
    return _run(args, "remediate_apply", action, lambda data: all(h["status"] == "applied" for h in data["hosts"]))


def _cmd_verify(args: argparse.Namespace) -> int:
    from src.posture.cli import _actor, _run

    actor = _actor()
    action = lambda _svc, ctx: _commands().verify(ctx, args.plan_id, actor)  # noqa: E731
    return _run(args, "remediate_verify", action, lambda data: data["status"] == "verified")


def _cmd_rollback(args: argparse.Namespace) -> int:
    from src.posture.cli import _actor, _run

    actor = _actor()
    action = lambda _svc, ctx: _commands().rollback(ctx, args.plan_id, actor)  # noqa: E731
    return _run(args, "remediate_plan", action, _has_ready_host)

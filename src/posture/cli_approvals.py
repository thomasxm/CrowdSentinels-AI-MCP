"""`crowdsentinel posture approvals list | sign | request | confirm`: the signed approval gate
(src/posture/approval_gate.py, src/posture/gated.py) on the CLI as over MCP. Whoever drives
posture (an AI over MCP or through this CLI) makes a `request`; the person holding an approver key
`sign`s it, shown first what they approve (for a plan its hash, expiry, ready hosts and what
each will install, and a configuration plan's scripts; for setup the answers and the files they
import; for a scope its text; always the exact signed record), with everything a terminal could
act on escaped, and types part of the request id to sign; `confirm` then carries it out."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any


def register(commands: Any, output_parent: argparse.ArgumentParser) -> None:
    from src.posture.cli import _print_help

    approvals = commands.add_parser("approvals", help="Approval requests from MCP clients: list them, sign them")
    approvals.set_defaults(func=_print_help(approvals))
    sub = approvals.add_subparsers(dest="approvals_command", metavar="{list,sign,request,confirm,cancel}")
    listing = sub.add_parser("list", parents=[output_parent], help="Requests waiting for an approver's signature")
    listing.set_defaults(func=_cmd_list)
    sign = sub.add_parser("sign", parents=[output_parent], help="Sign a request with your approver key")
    sign.add_argument("request_id", help="apr-<16 hex>, from `approvals list` or the client")
    sign.add_argument("--key", required=True, help="your approver key (private key file, or its .pub with ssh-agent)")
    sign.add_argument("--yes", action="store_true", help="sign without the typed confirmation (no terminal)")
    sign.set_defaults(func=_cmd_sign)
    _register_request(sub, output_parent)
    confirm = sub.add_parser("confirm", parents=[output_parent], help="Carry out a signed request")
    confirm.add_argument("request_id", help="apr-<16 hex>")
    confirm.add_argument("--signature-file", type=Path, help="the signature ssh-keygen wrote (default: the one "
                         "`approvals sign` stored)")  # fmt: skip
    confirm.set_defaults(func=_cmd_confirm)
    cancel = sub.add_parser("cancel", parents=[output_parent], help="Withdraw a request you made (before it is used)")
    cancel.add_argument("request_id", help="apr-<16 hex>")
    cancel.set_defaults(func=_cmd_cancel)


def _register_request(sub: Any, output_parent: argparse.ArgumentParser) -> None:
    request = sub.add_parser("request", help="Ask an approver to sign one action")
    request.set_defaults(func=lambda _args: (request.print_help(), 2)[1])
    actions = request.add_subparsers(dest="request_action",
                                     metavar="{remediate,scope-import,hold-ack,token,setup,exception}")  # fmt: skip
    remediate = actions.add_parser("remediate", parents=[output_parent], help="Approve exactly this plan")
    remediate.add_argument("plan_id")
    remediate.add_argument("--sha256", required=True, help="the plan's SHA-256 (`remediate show`)")
    scope = actions.add_parser("scope-import", parents=[output_parent], help="Install this scope file")
    scope.add_argument("file", type=Path)
    hold = actions.add_parser("hold-ack", parents=[output_parent], help="Scan or check hosts IR holds, for an hour")
    hold.add_argument("selector", help="all | group:<name> | host:<name> | handoff:<id> (an IR handoff's hosts)")
    hold.add_argument("--investigation", action="append", required=True, help="(repeatable) from `holds list`")
    token = actions.add_parser("token", parents=[output_parent], help="Issue an HTTP bearer token")
    token.add_argument("subject")
    token.add_argument("--lifetime", default="8h", help="e.g. 8h, 30m (at most service.auth.max_token_lifetime_hours)")
    token.add_argument("--scope", action="append", default=[])
    setup = actions.add_parser("setup", parents=[output_parent], help="Run setup with this answers file")
    setup.add_argument("answers", type=Path)
    setup.add_argument("--step", action="append", default=[], help="(repeatable) only these steps")
    exception = actions.add_parser("exception", parents=[output_parent], help="Approve exactly this exception")
    exception.add_argument("exception_id")
    exception.add_argument("--sha256", required=True, help="the request's SHA-256 (`exception show`)")
    for parser in (remediate, scope, hold, token, setup, exception):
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
    if args.request_action == "exception":
        return gated.exception_approve_request(ctx, args.exception_id, args.sha256, actor)
    return gated.setup_apply_request(ctx, str(args.answers), args.step, actor)


def _cmd_request(args: argparse.Namespace) -> int:
    from src.posture.cli import _actor, _run

    actor = _actor()
    return _run(args, "approval_request", lambda _svc, ctx: _ask(args, ctx, actor), lambda _data: True)


_RESULT_KINDS = {"remediate_approve": "remediate_decision", "scope_import": "scope_import", "hold_ack": "approval_grant",
                 "token_create": "token", "setup_apply": "setup", "exception_approve": "exception_decision"}  # fmt: skip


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
    print(render(_RESULT_KINDS.get(action, "approval_signed"), data, args.output))
    return EXIT_OK


def _cmd_cancel(args: argparse.Namespace) -> int:
    from src.posture import approval_gate
    from src.posture.cli import _actor, _run

    actor = _actor()
    action = lambda _svc, ctx: approval_gate.cancel(ctx.home, args.request_id, actor, ctx.now())  # noqa: E731
    return _run(args, "approval_cancelled", action, lambda _data: True)


def _cmd_list(args: argparse.Namespace) -> int:
    from src.posture import approval_gate
    from src.posture.cli import _run

    def listing(_svc: Any, ctx: Any) -> dict[str, Any]:
        from src.posture.cli_remediate import printable

        rows = approval_gate.pending(ctx.home, ctx.now())
        return {"requests": [{k: printable(v) if isinstance(v, str) else v for k, v in row.items()} for row in rows]}

    return _run(args, "approvals", listing, lambda _data: True)


MAX_SHOWN = 40  # packages listed per host before "... and N more"


def _gate_error(text: str) -> Exception:
    from src.posture.approval_gate import GateError

    return GateError(text)


def _show_plan(ctx: Any, record: dict[str, Any], message: dict[str, Any]) -> list[str]:
    from src.posture.cli_remediate import _scripts, printable
    from src.posture.remediation import plans

    document, digest = plans.load(ctx.home, record["subject"])
    if digest != message.get("sha256"):  # the plan on disk is not the one the record names: never shown as it
        raise _gate_error(f"plan {record['subject']} is not the plan this request names: nothing signed")
    lines = [printable(f"plan {record['subject']}  sha256 {message.get('sha256')}  approval valid until "
                       f"{message.get('expires_at')}")]  # fmt: skip
    for host in document["hosts"]:
        if host["status"] != "ready":
            continue
        specs = [str(spec) for spec in host.get("apply") or ()]
        more = f" ... and {len(specs) - MAX_SHOWN} more" if len(specs) > MAX_SHOWN else ""
        reboot = "; a reboot is likely" if host.get("reboot_likely") else ""
        lines.append(printable(f"  {host['name']}: {', '.join(specs[:MAX_SHOWN]) or '-'}{more}{reboot}"))
    if document.get("kind") in ("config", "onboard"):  # the signer sees exactly what will run as root
        lines.append(_scripts(document))
    return lines


def _show_content(ctx: Any, record: dict[str, Any], message: dict[str, Any]) -> list[str]:
    """What a request acts on beyond its record: a scope's text, setup's answers and imports."""
    import base64
    import json

    from src.posture import approval_gate, gated
    from src.posture.cli_remediate import numbered, printable

    try:
        content = approval_gate.payload(ctx.home, record["request_id"])
    except approval_gate.GateError:
        return []
    if not gated.kept_content_matches(message, content):
        raise approval_gate.GateError("the content kept with this request is not what its record names: nothing signed")
    if record["action"] == "scope_import":
        return ["the scope, as it will be installed:", numbered(content.decode("utf-8", errors="replace"))]
    if record["action"] != "setup_apply":
        return []
    bundle = json.loads(content)
    lines = ["the answers, as setup will run them:",
             numbered(base64.b64decode(bundle["answers"]).decode("utf-8", errors="replace"))]  # fmt: skip
    for name, data in sorted(bundle.get("imports", {}).items()):
        where = (message.get("imports") or {}).get(name, {}).get("path", "?")
        lines += [printable(f"{name} from {where}, as it will be imported:"),
                  numbered(base64.b64decode(data).decode("utf-8", errors="replace"))]  # fmt: skip
    return lines


def _show(ctx: Any, record: dict[str, Any]) -> bytes:
    import base64
    import json
    import sys

    from src.posture.cli_remediate import numbered, printable

    raw = base64.b64decode(record["message_b64"])
    message = json.loads(raw)
    lines = [printable(f"{record['request_id']}: {record['action']} {record['subject']}, requested by "
                       f"{record['requested_by']}, valid until {record['valid_until']}")]  # fmt: skip
    if record["action"] == "remediate_approve":
        lines += _show_plan(ctx, record, message)
    lines += _show_content(ctx, record, message)
    if record["action"] == "setup_apply":
        lines.append("files posture.yaml will point at, as they are now (checked again before setup runs):")
        lines += [
            printable(f"  {path}  {digest}") for path, digest in sorted(message.get("reference_sha256", {}).items())
        ]
    lines += ["the signed record, exactly:", numbered(json.dumps(message, indent=2, sort_keys=True,
                                                                  ensure_ascii=False))]  # fmt: skip
    print("\n".join(lines), file=sys.stderr)
    return raw


def _confirm_signing(request_id: str, yes: bool) -> None:
    import sys

    from src.posture.errors import PostureError

    if yes:
        return
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        raise PostureError("signing asks for a typed confirmation at a terminal (or --yes): nothing signed")
    print(f"Sign {request_id}? Type its last 4 characters to sign: ", end="", file=sys.stderr, flush=True)
    if sys.stdin.readline().strip().lower() != request_id[-4:]:
        raise PostureError("confirmation did not match: nothing signed")


def _warn_untouched_key(key: Path) -> None:
    """A key that signs without a touch lets anything that can read it (or reach its agent) approve."""
    import sys

    public = key if key.suffix == ".pub" else key.with_name(key.name + ".pub")
    try:
        kind = public.read_text(encoding="utf-8", errors="replace").split(maxsplit=1)[0]
    except (OSError, IndexError):
        print(f"Note: no {public.name} next to the key: posture cannot tell whether it needs a touch to sign.",
              file=sys.stderr)  # fmt: skip
        return
    if not kind.startswith("sk-"):
        print(f"Warning: {key} ({kind[:40]}) signs without a touch: anything that can read it can approve. "
              "A FIDO key (ssh-keygen -t ed25519-sk) needs a person's touch for every signature.", file=sys.stderr)  # fmt: skip


def _cmd_sign(args: argparse.Namespace) -> int:
    from pathlib import Path

    from src.posture.cli import _actor, _run

    actor = _actor()

    def action(_svc: Any, ctx: Any) -> dict[str, Any]:
        from src.posture import approval_gate
        from src.posture.config.loader import load_posture_config

        shown = _show(ctx, approval_gate._load(ctx.home, args.request_id, ctx.now()))
        key = Path(args.key).expanduser()
        _warn_untouched_key(key)
        _confirm_signing(args.request_id, args.yes)
        keys = load_posture_config(ctx.home).config.remediation.approver_keys
        return approval_gate.sign_stored(ctx.home, args.request_id, key, keys, ctx.now(), actor, shown=shown)

    return _run(args, "approval_signed", action, lambda _data: True)

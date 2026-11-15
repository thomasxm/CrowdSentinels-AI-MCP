"""The gated actions besides remediation approval, for MCP clients (src/posture/approval_gate.py):
each is a request (validated, nothing done) and a confirmation (the approver's signature
verified, then exactly the requested thing done, the signer in the ledger).

- scope_import: install a scope (the rules of engagement) from the content the client gave;
  the signed record names its SHA-256, authority, validity and include/exclude rules.
- hold_ack: acknowledge IR holds (investigation ids) for one selector, for an hour: a grant
  `posture_scan_prepare` and `posture_check_access` take (`hold_grant`).
- token_create: issue an HTTP bearer token (subject, lifetime, scopes).
- setup_apply: run setup with the answers the client gave (it writes posture.yaml, approver keys
  included, so the person signs the answers' SHA-256).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.posture import approval_gate as gate
from src.posture.config.loader import load_posture_config, parse_scope
from src.posture.errors import PostureError
from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry
from src.posture.service import ServiceContext

GRANT_TTL = timedelta(hours=1)
MAX_SCOPE_BYTES = 256 << 10
_INVESTIGATION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _keys(ctx: ServiceContext) -> tuple[Any, ...]:
    keys = load_posture_config(ctx.home).config.remediation.approver_keys
    if not keys:
        raise gate.GateError("this needs remediation.approver_keys (a person's signing key) over MCP")
    return tuple(keys)


def _ask(ctx: ServiceContext, action: str, subject: str, record: dict[str, Any], actor: str,
         payload: bytes | None = None) -> dict[str, Any]:  # fmt: skip
    _keys(ctx)
    message = _canonical({"action": action, **record, "requested_by": actor, "requested_at": ctx.now().isoformat()})
    return gate.request(ctx.home, action, subject, message, actor, ctx.now(), payload)


def _confirm(ctx: ServiceContext, action: str, request_id: str, signature: str | None) -> tuple[dict, str]:
    _, message, _, signer = gate.take(ctx.home, request_id, action, signature, _keys(ctx), ctx.now())
    return json.loads(message), signer


def _payload(ctx: ServiceContext, request_id: str, record: dict[str, Any], field: str) -> bytes:
    content = gate.payload(ctx.home, request_id)
    if hashlib.sha256(content).hexdigest() != record[field]:
        raise gate.GateError(f"the content kept with {request_id} is not what was signed: nothing done")
    return content


# ── scope import ─────────────────────────────────────────────────────────────────────────────
def scope_import_request(ctx: ServiceContext, content: str, actor: str) -> dict[str, Any]:
    raw = content.encode()
    if len(raw) > MAX_SCOPE_BYTES:
        raise PostureError("scope: larger than posture reads")
    scope = parse_scope(raw, Path("<scope from the MCP client>"))
    if scope.valid_until <= ctx.now():
        raise PostureError(f"scope expired at {scope.valid_until.isoformat()}: nothing to import")
    digest = hashlib.sha256(raw).hexdigest()
    record: dict[str, Any] = {"sha256": digest, "authorised_by": scope.authorised_by,
              "valid_from": scope.valid_from.isoformat(), "valid_until": scope.valid_until.isoformat(),
              "include": scope.include.model_dump(mode="json"), "exclude": scope.exclude.model_dump(mode="json"),
              "network_scanning": scope.network_scanning.model_dump(mode="json")}  # fmt: skip
    return _ask(ctx, "scope_import", digest[:16], record, actor, raw)


def scope_import_confirm(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> dict[str, Any]:
    from src.posture.service import scope_import

    record, signer = _confirm(ctx, "scope_import", request_id, signature)
    try:
        content = _payload(ctx, request_id, record, "sha256")
        folder = ensure_private_dir(ctx.home.root / "state" / "approvals")
        with tempfile.NamedTemporaryFile(dir=folder, prefix=f".{request_id}-", suffix=".yaml") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            result = scope_import(ctx, Path(handle.name), f"{actor}, approved by {signer}")
    finally:
        gate.done(ctx.home, request_id)
    return {**result, "approved_by": signer}


# ── IR hold acknowledgement ──────────────────────────────────────────────────────────────────
def _grants(ctx: ServiceContext) -> Path:
    return ensure_private_dir(ctx.home.root / "state" / "approvals" / "grants")


def hold_ack_request(ctx: ServiceContext, selector: str, investigations: list[str], actor: str) -> dict[str, Any]:
    ids = sorted(set(investigations))
    if not ids or len(ids) > 50 or any(not _INVESTIGATION.fullmatch(i) for i in ids):
        raise PostureError("investigations: one to 50 investigation ids as `posture_holds_list` shows them")
    if not selector or len(selector) > 256:
        raise PostureError("selector: all | group:<name> | host:<name>")
    return _ask(ctx, "hold_ack", selector, {"selector": selector, "investigations": ids}, actor)


def hold_ack_confirm(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> dict[str, Any]:
    record, signer = _confirm(ctx, "hold_ack", request_id, signature)
    grant = {"grant_id": request_id, "selector": record["selector"], "investigations": record["investigations"],
             "approved_by": signer, "valid_until": (ctx.now() + GRANT_TTL).isoformat()}  # fmt: skip
    path = _grants(ctx) / f"{request_id}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(grant, handle, sort_keys=True)
    append_entry(ctx.home.ledger_file, actor=f"{actor}, approved by {signer}", action="hold_ack_granted",
                 subject=request_id, detail={k: grant[k] for k in ("selector", "investigations", "valid_until")})  # fmt: skip
    return grant


def acknowledged(ctx: ServiceContext, grant_id: str | None, selector: str) -> frozenset[str]:
    """The investigations a signed grant acknowledges for exactly this selector (none without one)."""
    if not grant_id:
        return frozenset()
    if not gate.REQUEST_ID.fullmatch(grant_id):
        raise PostureError("hold_grant: a grant id as `posture_hold_ack` returned it")
    try:
        grant = json.loads((_grants(ctx) / f"{grant_id}.json").read_text())
    except FileNotFoundError as exc:
        raise PostureError(f"no hold grant {grant_id}") from exc
    if ctx.now() >= datetime.fromisoformat(grant["valid_until"]):
        raise PostureError(f"hold grant {grant_id} expired at {grant['valid_until']}: ask again")
    if grant["selector"] != selector:
        raise PostureError(f"hold grant {grant_id} is for {grant['selector']!r}, not {selector!r}")
    return frozenset(grant["investigations"])


# ── tokens ───────────────────────────────────────────────────────────────────────────────────
def token_create_request(ctx: ServiceContext, subject: str, lifetime: str, scopes: list[str], actor: str) -> dict:
    from src.posture.auth import parse_ttl, signing_key_path

    parse_ttl(lifetime)  # refused now, not after the person signed
    if not signing_key_path(ctx.home).is_file():
        raise PostureError("no token signing key: setup's `service` step makes it (posture_setup_apply_request)")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}", subject or ""):
        raise PostureError("subject: who the token is for (letters, digits, ._@:-)")
    record = {"subject": subject, "lifetime": lifetime, "scopes": sorted(set(scopes or ()))}
    return _ask(ctx, "token_create", subject, record, actor)


def token_create_confirm(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> dict[str, Any]:
    from src.posture.tokens import token_create

    record, signer = _confirm(ctx, "token_create", request_id, signature)
    issued = token_create(ctx, record["subject"], record["lifetime"], tuple(record["scopes"]),
                          f"{actor}, approved by {signer}")  # fmt: skip
    return {**issued, "approved_by": signer}


# ── setup apply ──────────────────────────────────────────────────────────────────────────────
def setup_apply_request(ctx: ServiceContext, answers_path: str, steps: list[str] | None, actor: str) -> dict:
    from src.posture.config.loader import read_limited
    from src.posture.setup.answers import load_answers

    path = Path(answers_path).expanduser().resolve()
    content = read_limited(path)
    load_answers(path, content)  # malformed answers are refused before anyone signs
    record = {"answers_path": str(path), "answers_sha256": hashlib.sha256(content).hexdigest(),
              "steps": sorted(set(steps or ()))}  # fmt: skip
    return _ask(ctx, "setup_apply", str(path), record, actor, content)


def setup_apply_confirm(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> dict[str, Any]:
    from src.posture.setup import engine
    from src.posture.setup.answers import load_answers, resolve_settings
    from src.posture.setup.steps import catalogue

    record, signer = _confirm(ctx, "setup_apply", request_id, signature)
    try:
        content = _payload(ctx, request_id, record, "answers_sha256")
        path = Path(record["answers_path"])
        settings = resolve_settings(load_answers(path, content), answers_dir=path.parent, mode_flag=None, purge=False)
        setup = engine.SetupContext.create(settings, check=False, actor=f"{actor}, approved by {signer}",
                                           uninstall=False, lock_request=None)  # fmt: skip
        steps = frozenset(record["steps"]) or None
        report = engine.run_setup(setup, catalogue(system=settings.mode == "system", uninstall=False), only=steps,
                                  skip=frozenset(), uninstall=False)  # fmt: skip
    finally:
        gate.done(ctx.home, request_id)
    return {**report, "approved_by": signer}


# ── one entry point for any signed request (the CLI's `approvals confirm`) ─────────────────────
def confirm(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> tuple[str, dict[str, Any]]:
    """(action, result): carry out whatever the signed request asks for."""
    action = gate._load(ctx.home, request_id, ctx.now())["action"]
    if action == "remediate_approve":
        from src.posture.remediation import commands

        return action, commands.approve_requested(ctx, request_id, signature, actor)
    handlers = {"scope_import": scope_import_confirm, "hold_ack": hold_ack_confirm,
                "token_create": token_create_confirm, "setup_apply": setup_apply_confirm}  # fmt: skip
    return action, handlers[action](ctx, request_id, signature, actor)

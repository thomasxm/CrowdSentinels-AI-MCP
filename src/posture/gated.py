"""The gated actions besides remediation approval, for MCP clients (src/posture/approval_gate.py):
each is a request (validated, nothing done) and a confirmation (the approver's signature
verified, then exactly the requested thing done, the signer in the ledger). Every signed message
names its request id, its expiry and the caller; only that caller confirms it.

- scope_import: install a scope (the rules of engagement) from the content the client gave;
  the signed record names its SHA-256, authority, validity, windows and include/exclude rules.
- hold_ack: acknowledge IR holds (investigation ids) for one selector until a time the signed
  record names (an hour from the request): a grant only the requesting caller can use, with
  `posture_scan_prepare`, `posture_check_access` or `remediate_plan` (`hold_grant`).
- token_create: issue an HTTP bearer token (subject, lifetime, scopes), checked as issuing
  checks it, scopes resolved before signing.
- setup_apply: run setup with the answers the client gave (it writes posture.yaml, approver keys
  included). Signed: the answers' SHA-256; every file setup imports (the scope, known_hosts or
  the host CA: their content kept with the request and used in place of the file); the files
  posture.yaml will point at (JWT key, TLS, CA bundles, inventories, the store keys) with their
  SHA-256 now, checked again before setup runs (posture reads them whenever it runs: whoever can
  write them later still can); and where setup writes (posture home, user home, MCP client
  config, mode). User mode only: system mode is set up by root (`crowdsentinel-posture-admin`).
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.posture import approval_gate as gate
from src.posture.config.loader import load_posture_config, parse_scope
from src.posture.errors import PostureError, SelectorError
from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry
from src.posture.service import ServiceContext

GRANT_TTL = timedelta(hours=1)
MAX_SCOPE_BYTES = 256 << 10
MAX_SETUP_BYTES = 2 << 20  # answers plus the files they import
ANSWERS_DIR = "answers"  # <home>/answers: the only answers files an MCP client may name
_INVESTIGATION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
# posture.yaml keys whose value is a path (or paths) posture reads when it runs
_PATH_KEYS = frozenset({"sources", "ca_bundle", "tls_cert_file", "tls_key_file", "public_key_file", "ca_cert",
                        "api_key_file"})  # fmt: skip


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _keys(ctx: ServiceContext) -> tuple[Any, ...]:
    keys = load_posture_config(ctx.home).config.remediation.approver_keys
    if not keys:
        raise gate.GateError("this needs remediation.approver_keys (a person's signing key) over MCP")
    return tuple(keys)


def _ask(ctx: ServiceContext, action: str, subject: str, record: dict[str, Any], actor: str,
         payload: bytes | None = None) -> dict[str, Any]:  # fmt: skip
    _keys(ctx)
    _prune_grants(ctx)
    now, request_id = ctx.now(), gate.new_request_id()
    message = _canonical({"action": action, **record, "request_id": request_id,
                          "request_valid_until": (now + gate.REQUEST_TTL).isoformat(), "requested_by": actor,
                          "requested_at": now.isoformat()})  # fmt: skip
    from src.posture.remediation import approvals

    config = load_posture_config(ctx.home).config
    signers = approvals.authorized(config.remediation.approver_keys, approvals.key_folders(config))
    found = signers if any("key_file" in s for s in signers) else None  # else the wording stays generic
    return gate.request(ctx.home, action, subject, message, actor, now, payload, request_id=request_id,
                        signers=found)  # fmt: skip


def _confirm(ctx: ServiceContext, action: str, request_id: str, signature: str | None, actor: str) -> tuple[dict, str]:
    _, message, _, signer = gate.take(ctx.home, request_id, action, signature, _keys(ctx), ctx.now(), actor)
    return json.loads(message), signer


def _payload(ctx: ServiceContext, request_id: str, record: dict[str, Any], field: str) -> bytes:
    content = gate.payload(ctx.home, request_id)
    if _sha256(content) != record[field]:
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
    digest = _sha256(raw)
    record: dict[str, Any] = {"sha256": digest, "authorised_by": scope.authorised_by,
              "valid_from": scope.valid_from.isoformat(), "valid_until": scope.valid_until.isoformat(),
              "include": scope.include.model_dump(mode="json"), "exclude": scope.exclude.model_dump(mode="json"),
              "windows": [window.model_dump(mode="json") for window in scope.windows],
              "network_scanning": scope.network_scanning.model_dump(mode="json")}  # fmt: skip
    return _ask(ctx, "scope_import", digest[:16], record, actor, raw)


def scope_import_confirm(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> dict[str, Any]:
    from src.posture.service import scope_import

    record, signer = _confirm(ctx, "scope_import", request_id, signature, actor)
    try:
        content = _payload(ctx, request_id, record, "sha256")
        result = scope_import(ctx, Path(f"<approval request {request_id}>"), f"{actor}, approved by {signer}",
                              content=content)  # fmt: skip
    finally:
        gate.done(ctx.home, request_id)
    return {**result, "approved_by": signer}


# ── IR hold acknowledgement ──────────────────────────────────────────────────────────────────
def _grants(ctx: ServiceContext) -> Path:
    return ensure_private_dir(ctx.home.root / "state" / "approvals" / "grants")


def _prune_grants(ctx: ServiceContext) -> None:
    for path in _grants(ctx).glob("apr-*.json"):
        try:
            if ctx.now() >= datetime.fromisoformat(json.loads(path.read_bytes())["valid_until"]):
                path.unlink(missing_ok=True)
        except (OSError, ValueError, KeyError, TypeError):
            path.unlink(missing_ok=True)


def _selector(raw: str) -> str:
    from src.posture.inventory.resolve import parse_selector

    try:
        return parse_selector(raw).raw
    except SelectorError as exc:
        raise PostureError(str(exc)) from exc


def hold_ack_request(ctx: ServiceContext, selector: str, investigations: list[str], actor: str) -> dict[str, Any]:
    ids = sorted(set(investigations))
    if not ids or len(ids) > 50 or any(not _INVESTIGATION.fullmatch(i) for i in ids):
        raise PostureError("investigations: one to 50 investigation ids as `posture_holds_list` shows them")
    chosen = _selector(selector)
    until = (ctx.now() + GRANT_TTL).isoformat()
    return _ask(ctx, "hold_ack", chosen, {"selector": chosen, "investigations": ids, "grant_valid_until": until}, actor)


def hold_ack_confirm(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> dict[str, Any]:
    record, signer = _confirm(ctx, "hold_ack", request_id, signature, actor)
    if ctx.now() >= datetime.fromisoformat(record["grant_valid_until"]):
        raise gate.GateError(f"the grant this request asked for ended at {record['grant_valid_until']}: ask again")
    grant = {"grant_id": request_id, "selector": record["selector"], "investigations": record["investigations"],
             "approved_by": signer, "requested_by": actor, "valid_until": record["grant_valid_until"]}  # fmt: skip
    path = _grants(ctx) / f"{request_id}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(grant, handle, sort_keys=True)
    append_entry(ctx.home.ledger_file, actor=f"{actor}, approved by {signer}", action="hold_ack_granted",
                 subject=request_id, detail={k: grant[k] for k in ("selector", "investigations", "valid_until")})  # fmt: skip
    return grant


def grant_holds(
    ctx: ServiceContext, grant_id: str | None, selector: str, actor: str
) -> tuple[frozenset[str], str | None]:
    """(the investigations a signed grant acknowledges for exactly this selector, when the grant
    ends); nothing without a grant. Only the caller that asked for the grant may use it."""
    if not grant_id:
        return frozenset(), None
    if not gate.REQUEST_ID.fullmatch(grant_id):
        raise PostureError("hold_grant: a grant id as `posture_hold_ack` returned it")
    try:
        grant = json.loads((_grants(ctx) / f"{grant_id}.json").read_bytes())
        until = datetime.fromisoformat(grant["valid_until"])
    except FileNotFoundError as exc:
        raise PostureError(f"no hold grant {grant_id}") from exc
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise PostureError(f"hold grant {grant_id} is unreadable: ask again") from exc
    if ctx.now() >= until:
        raise PostureError(f"hold grant {grant_id} expired at {grant['valid_until']}: ask again")
    if grant.get("requested_by") != actor:
        raise PostureError(f"hold grant {grant_id} was asked for by another caller: ask for your own")
    if grant["selector"] != _selector(selector):
        raise PostureError(f"hold grant {grant_id} is for {grant['selector']!r}, not {selector!r}")
    return frozenset(grant["investigations"]), grant["valid_until"]


def holds_current(ctx: ServiceContext, until: str | None) -> None:
    """Refuse to go on once the grant behind acknowledged holds has ended (a queued or prepared run)."""
    if until is not None and ctx.now() >= datetime.fromisoformat(until):
        raise PostureError(f"the hold grant for this run ended at {until}: ask for a new one")


# ── tokens ───────────────────────────────────────────────────────────────────────────────────
def token_create_request(ctx: ServiceContext, subject: str, lifetime: str, scopes: list[str], actor: str) -> dict:
    from src.posture.auth import SCOPE, SUBJECT, parse_ttl, signing_key_path

    auth = load_posture_config(ctx.home).config.service.auth
    if not auth.local_issuer:
        raise PostureError("tokens come from your identity provider (service.auth.jwks_uri/public_key_file)")
    seconds = parse_ttl(lifetime).total_seconds()  # refused now, not after the person signed
    if not 60 <= seconds <= auth.max_token_lifetime_hours * 3600:
        raise PostureError(f"lifetime must be between 1 minute and {auth.max_token_lifetime_hours} hours")
    if not signing_key_path(ctx.home).is_file():
        raise PostureError("no token signing key: setup's `service` step makes it (posture_setup_apply_request)")
    if not SUBJECT.fullmatch(subject or ""):
        raise PostureError("subject: who the token is for (letters, digits and @._-, up to 128)")
    chosen = sorted(set(scopes or ())) or sorted(auth.required_scopes)  # what is signed is what is issued
    if not chosen or not all(SCOPE.fullmatch(scope) for scope in chosen):
        raise PostureError("scopes: one or more of [a-z0-9:_.-]")
    return _ask(ctx, "token_create", subject, {"subject": subject, "lifetime": lifetime, "scopes": chosen}, actor)


def token_create_confirm(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> dict[str, Any]:
    from src.posture.tokens import token_create

    record, signer = _confirm(ctx, "token_create", request_id, signature, actor)
    issued = token_create(ctx, record["subject"], record["lifetime"], tuple(record["scopes"]),
                          f"{actor}, approved by {signer}")  # fmt: skip
    return {**issued, "approved_by": signer}


# ── setup apply ──────────────────────────────────────────────────────────────────────────────
def _setup_settings(path: Path, content: bytes) -> Any:
    from src.posture.setup.answers import load_answers, resolve_settings

    return resolve_settings(load_answers(path, content), answers_dir=path.parent, mode_flag=None, purge=False)


def setup_imports(settings: Any) -> dict[str, Path]:
    """The files setup copies in from these answers (their content is what gets signed)."""
    files = {"scope_file": settings.scope_file, "known_hosts": settings.known_hosts.path}
    return {name: path for name, path in files.items() if path is not None}


def setup_references(settings: Any) -> dict[str, Any]:
    """The paths posture.yaml will point at (read whenever posture runs) and setup's admin key."""
    refs: dict[str, Any] = {".".join(key): (list(value) if isinstance(value, tuple) else value)
                            for key, value in settings.config_overrides if key[-1] in _PATH_KEYS and value}  # fmt: skip
    if settings.store_admin_key_file is not None:
        refs["store.admin_api_key_file (read by setup)"] = str(settings.store_admin_key_file)
    return refs


def mcp_answers_path(ctx: ServiceContext, raw: str) -> str:
    """An answers file an MCP client names: only inside <home>/answers. The server reads with the
    service account's rights; any path would tell a client which files exist and their shape."""
    folder = (ctx.home.root / ANSWERS_DIR).resolve()
    path = Path(raw).expanduser()
    path = (path if path.is_absolute() else folder / path).resolve()
    if not path.is_relative_to(folder):
        raise PostureError(f"answers_path: over MCP, answers files are read from {folder} only (put the file there)")
    return str(path)


def setup_targets(settings: Any) -> dict[str, str]:
    """Where setup writes: signed, so another environment at confirm cannot move it."""
    return {"mode": settings.mode, "posture_home": str(settings.home.root), "user_home": str(settings.user_home),
            "claude_config_dir": str(settings.claude_config_dir)}  # fmt: skip


def reference_digests(references: dict[str, Any]) -> dict[str, str]:
    """SHA-256 of each referenced file as it is now ("missing" or "unreadable" otherwise)."""
    from src.posture.config.loader import read_limited
    from src.posture.errors import ConfigError

    paths = [p for value in references.values() for p in (value if isinstance(value, list) else [value])]
    digests = {}
    for raw in sorted(set(paths)):
        try:
            digests[raw] = _sha256(read_limited(Path(raw)))
        except ConfigError as exc:
            digests[raw] = "missing" if "not found" in str(exc) else "unreadable"
    return digests


def kept_content_matches(message: dict[str, Any], content: bytes) -> bool:
    """Whether the content kept with a request is what its signed record names (shown, then signed)."""
    if message.get("action") == "scope_import":
        return _sha256(content) == message.get("sha256")
    if message.get("action") != "setup_apply":
        return True
    try:
        bundle = json.loads(content)
        answers = base64.b64decode(bundle["answers"], validate=True)
        imported = {name: base64.b64decode(data, validate=True) for name, data in bundle["imports"].items()}
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    signed = message.get("imports") or {}
    return (_sha256(answers) == message.get("answers_sha256") and set(imported) == set(signed)
            and all(_sha256(imported[n]) == signed[n]["sha256"] for n in signed))  # fmt: skip


def setup_apply_request(ctx: ServiceContext, answers_path: str, steps: list[str] | None, actor: str) -> dict:
    from src.posture.config.loader import read_limited

    path = Path(answers_path).expanduser().resolve()
    content = read_limited(path)
    settings = _setup_settings(path, content)  # malformed answers are refused before anyone signs
    if settings.mode != "user":
        raise PostureError("setup over the approval gate is user mode only: system mode is set up by root "
                           "(crowdsentinel-posture-admin setup)")  # fmt: skip
    imported = {name: read_limited(file) for name, file in setup_imports(settings).items()}
    if len(content) + sum(map(len, imported.values())) > MAX_SETUP_BYTES:
        raise PostureError(f"the answers and the files they import are larger than {MAX_SETUP_BYTES >> 20} MiB")
    record: dict[str, Any] = {"answers_path": str(path), "answers_sha256": _sha256(content), "steps": sorted(set(steps or ())),
              "imports": {name: {"path": str(file), "sha256": _sha256(imported[name])}
                          for name, file in setup_imports(settings).items()},
              "references": setup_references(settings), "targets": setup_targets(settings)}  # fmt: skip
    record["reference_sha256"] = reference_digests(record["references"])
    bundle = {"answers": base64.b64encode(content).decode(),
              "imports": {name: base64.b64encode(data).decode() for name, data in imported.items()}}  # fmt: skip
    shown = _ask(ctx, "setup_apply", str(path), record, actor, json.dumps(bundle, sort_keys=True).encode())
    return {**shown, "answers": content.decode("utf-8", errors="replace")}


def _signed_setup(ctx: ServiceContext, request_id: str, record: dict[str, Any]) -> Any:
    """The settings to run: from the signed answers, the imported files' signed content pinned."""
    try:
        bundle = json.loads(gate.payload(ctx.home, request_id))
        content = base64.b64decode(bundle["answers"], validate=True)
        imported = {name: base64.b64decode(data, validate=True) for name, data in bundle["imports"].items()}
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise gate.GateError(f"the content kept with {request_id} is unreadable: nothing done") from exc
    signed = record["imports"]
    if (
        _sha256(content) != record["answers_sha256"]
        or set(imported) != set(signed)
        or any(_sha256(imported[name]) != signed[name]["sha256"] for name in signed)
    ):
        raise gate.GateError(f"the content kept with {request_id} is not what was signed: nothing done")
    settings = _setup_settings(Path(record["answers_path"]), content)
    if (
        {n: str(p) for n, p in setup_imports(settings).items()} != {n: s["path"] for n, s in signed.items()}
        or _canonical(setup_references(settings)) != _canonical(record["references"])
        or setup_targets(settings) != record["targets"]
    ):
        raise gate.GateError("the answers now resolve to other files or places than were signed: nothing done")
    changed = sorted(
        k for k, v in reference_digests(record["references"]).items() if record["reference_sha256"].get(k) != v
    )
    if changed:
        raise gate.GateError(f"changed since it was signed: {', '.join(changed)[:300]}: nothing done, ask again")
    pinned = tuple((Path(signed[name]["path"]), imported[name]) for name in signed)
    return dataclasses.replace(settings, pinned=pinned)


def setup_apply_confirm(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> dict[str, Any]:
    from src.posture.setup import engine
    from src.posture.setup.steps import catalogue

    record, signer = _confirm(ctx, "setup_apply", request_id, signature, actor)
    try:
        settings = _signed_setup(ctx, request_id, record)
        setup = engine.SetupContext.create(settings, check=False, actor=f"{actor}, approved by {signer}",
                                           uninstall=False, lock_request=None)  # fmt: skip
        steps = frozenset(record["steps"]) or None
        report = engine.run_setup(setup, catalogue(system=settings.mode == "system", uninstall=False), only=steps,
                                  skip=frozenset(), uninstall=False)  # fmt: skip
    finally:
        gate.done(ctx.home, request_id)
    return {**report, "approved_by": signer}


# ── one entry point for any signed request (the CLI's `approvals confirm`) ─────────────────────
# ── exception approval ──────────────────────────────────────────────────────────────────────
def exception_approve_request(ctx: ServiceContext, exception_id: str, sha256: str, actor: str) -> dict[str, Any]:
    """Ask a person to approve exactly this exception request (it hides findings until it ends)."""
    from src.posture import exceptions

    core = exceptions.approval_core(ctx, exception_id, sha256, actor, "signature")  # refused now, not after signing
    record = exceptions.status(ctx, exception_id)["record"]
    shown = {"exception_id": exception_id, "sha256": core["sha256"], "kind": record["kind"], "until": record["until"],
             "owner": record["owner"], "justification": record["justification"][:500],
             "compensating": record["compensating"][:500], "scope": exceptions.scope(record["rules"]),
             "rules": len(record["rules"]), "requested_by": record["requested_by"],
             "matches_now": exceptions.show(ctx, exception_id)["matches_now"]["findings"]}  # fmt: skip
    return _ask(ctx, "exception_approve", exception_id, shown, actor)


def exception_approve_confirm(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> dict:
    from src.posture import exceptions

    record, signer = _confirm(ctx, "exception_approve", request_id, signature, actor)
    core = exceptions.approval_core(ctx, record["exception_id"], record["sha256"], actor, "signature")
    return exceptions.store_approval(
        ctx, {**core, "approver": signer, "signer": signer, "request_id": request_id}, actor
    )


def confirm(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> tuple[str, dict[str, Any]]:
    """(action, result): carry out whatever the signed request asks for."""
    action = gate._load(ctx.home, request_id, ctx.now())["action"]
    if action == "remediate_approve":
        from src.posture.remediation import commands

        return action, commands.approve_requested(ctx, request_id, signature, actor)
    handlers = {"scope_import": scope_import_confirm, "hold_ack": hold_ack_confirm,
                "token_create": token_create_confirm, "setup_apply": setup_apply_confirm,
                "exception_approve": exception_approve_confirm}  # fmt: skip
    if action not in handlers:
        raise gate.GateError(f"request {request_id} asks for {str(action)[:40]!r}, which posture does not carry out")
    return action, handlers[action](ctx, request_id, signature, actor)

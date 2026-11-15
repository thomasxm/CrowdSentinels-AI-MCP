"""The person's approval for gated actions an AI client asks for over MCP (owner, 2026-11-15:
"everything should be known by AI via MCP but yes for important patching actions human approval
gate should be needed").

Every posture operation is an MCP tool; the gated ones run in two calls. The first fixes exactly
what will happen as a canonical record (for a remediation plan, the approval record the CLI would
sign: plan id, SHA-256, caller, times) and stores it as a one-use request under
`state/approvals/`, valid for REQUEST_TTL. The person holding an approver key
(`remediation.approver_keys`, ideally a FIDO key that needs a touch) signs those bytes, either
with `crowdsentinel posture approvals sign <request>` on the controller or with `ssh-keygen -Y sign`
anywhere. Gated: approving a remediation plan (it changes hosts), and what changes what the AI may
do: importing a scope, acknowledging an IR hold, creating an access token, applying setup (which
writes posture.yaml, approver keys included). Content a request acts on (a scope, setup answers)
is kept with it and its SHA-256 is in the signed record. The second call passes the signature (or finds the stored one); posture verifies it
against the approver keys, takes the request so it can never be used again, and only then acts,
recording the signer in the ledger. The AI can ask, show and follow; it cannot sign. Without
approver keys nothing gated runs over MCP: the terminal confirmation the CLI offers cannot reach
a person through an AI client.

A request is carried out only by the caller that made it, its signed message names its own id
and expiry (a signature fits that one request), and at most MAX_PENDING wait at a time (expired
ones are removed as new ones come).

The boundary is the approver key and the account posture runs as. In system mode the service
account owns posture.yaml and the state; operators (and an AI with an operator's shell) reach
administrator actions only through this gate. In user mode the AI's own account owns
posture.yaml, approver keys included: the gate then binds a client that has MCP and no shell.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.ledger import append_entry
from src.posture.remediation import approvals

ACTIONS = ("remediate_approve", "scope_import", "hold_ack", "token_create", "setup_apply")
REQUEST_TTL = timedelta(minutes=30)
REQUEST_ID = re.compile(r"apr-[0-9a-f]{16}")
MAX_MESSAGE = 16 << 10
MAX_PAYLOAD = 3 << 20  # setup answers with the scope and known_hosts they import, base64 in JSON
MAX_PENDING = 32  # unexpired requests at a time
KEEP_USED = timedelta(days=1)  # a used request's record, then it goes (the ledger keeps the history)
_ARMOUR = "-----BEGIN SSH SIGNATURE-----"


class GateError(PostureError):
    """A gated request cannot be made, signed or used."""


def _folder(home: PostureHome) -> Path:
    return ensure_private_dir(home.root / "state" / "approvals")


def _path(home: PostureHome, request_id: str, suffix: str = ".json") -> Path:
    if not REQUEST_ID.fullmatch(request_id):
        raise GateError("request_id: an approval request id as the request returned it (apr-<16 hex>)")
    return _folder(home) / f"{request_id}{suffix}"


def sign_command(message: bytes, request_id: str = "", action: str = "") -> str:
    """The command a person runs anywhere: the first line says which request it signs (the bytes
    are exactly `message`, which names the request id too)."""
    encoded = base64.b64encode(message).decode()
    head = f"# {request_id} {action}: signs exactly the request's `message`\n" if request_id else ""
    return (f"{head}printf %s '{encoded}' | base64 -d | ssh-keygen -Y sign -n {approvals.NAMESPACE} "
            "-f <your approver key>")  # fmt: skip


def new_request_id() -> str:
    return f"apr-{secrets.token_hex(8)}"


def _prune(home: PostureHome, now: datetime) -> int:
    """Remove expired requests and old used ones; the number still waiting."""
    folder, waiting = _folder(home), 0
    for path in folder.glob("apr-*.json"):
        if not REQUEST_ID.fullmatch(path.stem):
            continue
        try:
            expired = now >= datetime.fromisoformat(json.loads(path.read_bytes())["valid_until"])
        except (OSError, ValueError, KeyError, TypeError):
            expired = True
        if not expired:
            waiting += 1
            continue
        for suffix in (".json", ".payload", ".sig"):
            _path(home, path.stem, suffix).unlink(missing_ok=True)
    for path in folder.glob("apr-*.used"):
        try:
            old = now.timestamp() - path.stat().st_mtime > KEEP_USED.total_seconds()
        except OSError:
            continue
        if old and REQUEST_ID.fullmatch(path.stem):
            path.unlink(missing_ok=True)
            _path(home, path.stem, ".payload").unlink(missing_ok=True)
    return waiting


def _write_private(path: Path, content: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(content)


def request(
    home: PostureHome, action: str, subject: str, message: bytes, actor: str, now: datetime,
    payload: bytes | None = None, request_id: str | None = None,
) -> dict[str, Any]:  # fmt: skip
    """A one-use request for the person to sign; returns what the caller shows them. `payload`
    (content the action uses) must already be named by its SHA-256 inside `message`, and
    `request_id` (from new_request_id) too when given."""
    if action not in ACTIONS or len(message) > MAX_MESSAGE:
        raise GateError(f"no approval request for {action!r}")
    if len(payload or b"") > MAX_PAYLOAD:
        raise GateError(f"the content to approve is larger than {MAX_PAYLOAD >> 20} MiB")
    if _prune(home, now) >= MAX_PENDING:
        raise GateError(f"{MAX_PENDING} approval requests are waiting already: sign, use or let them expire first")
    request_id = request_id or new_request_id()
    if not REQUEST_ID.fullmatch(request_id):
        raise GateError("request_id: apr-<16 hex>")
    if payload is not None:
        _write_private(_path(home, request_id, ".payload"), payload)
    record = {"request_id": request_id, "action": action, "subject": subject, "requested_by": actor,
              "issued_at": now.isoformat(), "valid_until": (now + REQUEST_TTL).isoformat(),
              "message_b64": base64.b64encode(message).decode()}  # fmt: skip
    _write_private(_path(home, request_id), json.dumps(record, sort_keys=True).encode())
    append_entry(home.ledger_file, actor=actor, action="approval_requested", subject=request_id,
                 detail={"action": action, "subject": subject, "valid_until": record["valid_until"]})  # fmt: skip
    return {**{k: record[k] for k in ("request_id", "action", "subject", "valid_until")},
            "message": message.decode(), "sign_on_controller": f"crowdsentinel posture approvals sign {request_id} --key <your approver key>",
            "sign_anywhere": sign_command(message, request_id, action)}  # fmt: skip


def _load(home: PostureHome, request_id: str, now: datetime) -> dict[str, Any]:
    try:
        fd = os.open(_path(home, request_id), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError as exc:
        raise GateError(f"no pending approval request {request_id} (used, or never made): request it again") from exc
    with os.fdopen(fd) as handle:
        try:
            record = json.load(handle)
            until = datetime.fromisoformat(record["valid_until"])
        except (ValueError, KeyError, TypeError) as exc:
            raise GateError(f"approval request {request_id} is unreadable: request it again") from exc
    if now >= until:
        raise GateError(f"approval request {request_id} expired at {record['valid_until']}: request it again")
    return record


def pending(home: PostureHome, now: datetime) -> list[dict[str, Any]]:
    rows = []
    for path in sorted(_folder(home).glob("apr-*.json")):
        try:
            record = _load(home, path.stem, now)
        except (GateError, ValueError, KeyError, OSError):
            continue
        rows.append({**{k: record[k] for k in ("request_id", "action", "subject", "requested_by", "valid_until")},
                     "signed": _path(home, path.stem, ".sig").exists()})  # fmt: skip
    return rows


def sign_stored(home: PostureHome, request_id: str, key_file: Path, keys: tuple[Any, ...], now: datetime,
                actor: str) -> dict[str, Any]:  # fmt: skip
    """The person signs a pending request on the controller; the AI's next call finds the signature."""
    record = _load(home, request_id, now)
    message = base64.b64decode(record["message_b64"])
    signature = approvals.sign(key_file, message)
    signer = approvals.signer_of(keys, signature, message)
    if signer is None:
        raise GateError("the key that signed is not one of remediation.approver_keys: nothing signed")
    fd = os.open(_path(home, request_id, ".sig"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(signature)
    append_entry(home.ledger_file, actor=actor, action="approval_signed", subject=request_id,
                 detail={"action": record["action"], "subject": record["subject"], "signer": signer})  # fmt: skip
    return {"request_id": request_id, "action": record["action"], "subject": record["subject"], "signer": signer}


def _signature(home: PostureHome, request_id: str, given: str | None) -> bytes:
    if given is None or not given.strip():
        try:
            return _path(home, request_id, ".sig").read_bytes()
        except FileNotFoundError as exc:
            raise GateError(f"request {request_id} is not signed yet: the approver signs it, then call again") from exc
    text = given.strip()
    if not text.startswith(_ARMOUR) or len(text) > 16 << 10:
        raise GateError("signature: the armoured SSH signature `ssh-keygen -Y sign` printed")
    return (text + "\n").encode()


def payload(home: PostureHome, request_id: str) -> bytes:
    """The content kept with a request (read after `take`, before the action runs)."""
    try:
        return _path(home, request_id, ".payload").read_bytes()
    except FileNotFoundError as exc:
        raise GateError(f"request {request_id} carries no content") from exc


def take(home: PostureHome, request_id: str, action: str, signature: str | None, keys: tuple[Any, ...],
         now: datetime, actor: str) -> tuple[dict[str, Any], bytes, bytes, str]:  # fmt: skip
    """(request, message, signature, signer) once the signature verifies; the request is used up
    (its content, if any, stays readable with `payload` until `done`). Only `actor`, the caller
    that made the request, can take it."""
    if not keys:
        raise GateError("remediation.approver_keys is not set: over MCP an approval needs a person's signing key")
    record = _load(home, request_id, now)
    if record["action"] != action:
        raise GateError(f"request {request_id} is for {record['action']}, not {action}")
    if record.get("requested_by") != actor:
        raise GateError(f"request {request_id} was made by another caller: only that caller can carry it out")
    message = base64.b64decode(record["message_b64"])
    signed = _signature(home, request_id, signature)
    signer = approvals.signer_of(keys, signed, message)
    if signer is None:
        raise GateError("the signature does not verify against remediation.approver_keys: nothing done")
    try:  # one use: of two calls with the same signed request, one proceeds
        os.rename(_path(home, request_id), _path(home, request_id, ".used"))
    except FileNotFoundError as exc:
        raise GateError(f"approval request {request_id} was already used") from exc
    _path(home, request_id, ".sig").unlink(missing_ok=True)
    return record, message, signed, signer


def done(home: PostureHome, request_id: str) -> None:
    """Remove what a used request kept (its content)."""
    _path(home, request_id, ".payload").unlink(missing_ok=True)

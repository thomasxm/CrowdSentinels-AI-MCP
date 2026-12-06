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

A request is carried out (or cancelled) only by the caller that made it, its signed message names
its own id and expiry (a signature fits that one request), and each caller has at most
MAX_PENDING_PER_CALLER waiting (MAX_PENDING in all), so no caller can crowd out another's; expired
ones are removed as new ones come.

The boundary is the approver key and the account posture runs as. In system mode the service
account owns posture.yaml and the state; operators (and an AI with an operator's shell) reach
administrator actions only through this gate. In user mode the AI's own account owns
posture.yaml, approver keys included: the gate then binds a client that has MCP and no shell.
"""

from __future__ import annotations

import base64
import fcntl
import json
import os
import re
import secrets
import shlex
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.ledger import append_entry
from src.posture.remediation import approvals

ACTIONS = ("remediate_approve", "scope_import", "hold_ack", "token_create", "setup_apply", "exception_approve")
REQUEST_TTL = timedelta(minutes=30)
REQUEST_ID = re.compile(r"apr-[0-9a-f]{16}")
MAX_MESSAGE = 64 << 10
MAX_PAYLOAD = 3 << 20  # setup answers with the scope and known_hosts they import, base64 in JSON
MAX_PENDING_PER_CALLER = 8  # unexpired requests one caller may have waiting
MAX_PENDING = 64  # unexpired requests in all (disk: payloads are kept with them)
KEEP_USED = timedelta(days=1)  # a used request's record, then it goes (the ledger keeps the history)
GRACE = timedelta(minutes=2)  # a file being written, or a request being made, is never pruned
_ARMOUR = "-----BEGIN SSH SIGNATURE-----"


class GateError(PostureError):
    """A gated request cannot be made, signed or used."""


def _folder(home: PostureHome) -> Path:
    return ensure_private_dir(home.root / "state" / "approvals")


def _path(home: PostureHome, request_id: str, suffix: str = ".json") -> Path:
    if not REQUEST_ID.fullmatch(request_id):
        raise GateError("request_id: an approval request id as the request returned it (apr-<16 hex>)")
    return _folder(home) / f"{request_id}{suffix}"


def _key(signers: list[dict[str, str]] | None) -> str:
    """The key file as the sign command takes it: the private key's path when posture found the one
    authorized key pair on this controller (remediation/approvals.py authorized), so the command is
    ready to run; else what to put there, in angle brackets."""
    if signers and len(signers) == 1 and signers[0].get("key_file"):
        return shlex.quote(signers[0]["key_file"])
    return f"<{_who(signers)}>"


def _who(signers: list[dict[str, str]] | None) -> str:
    """How to name the key the operator signs with when posture did not find its file: the
    configured approver identity (and its fingerprint), so the instruction is not a bare placeholder."""
    if not signers:
        return "your approver key"
    if len(signers) == 1:
        one = signers[0]
        tail = f" ({one['fingerprint']})" if one.get("fingerprint") else ""
        return f"the approver key for {one['identity']}{tail}"
    return "an authorized approver key for one of: " + ", ".join(s["identity"] for s in signers)


def sign_command(
    message: bytes, request_id: str = "", action: str = "", signers: list[dict[str, str]] | None = None
) -> str:
    """The command a person runs anywhere: the first line says which request it signs (the bytes
    are exactly `message`, which names the request id too) and which approver key is expected."""
    encoded = base64.b64encode(message).decode()
    head = f"# {request_id} {action}: signs exactly the request's `message`\n" if request_id else ""
    return (f"{head}printf %s '{encoded}' | base64 -d | ssh-keygen -Y sign -n {approvals.NAMESPACE} "
            f"-f {_key(signers)}")  # fmt: skip


def new_request_id() -> str:
    return f"apr-{secrets.token_hex(8)}"


def _age(path: Path, now: datetime) -> float | None:
    try:
        return now.timestamp() - path.stat().st_mtime
    except OSError:
        return None


def _remove(home: PostureHome, request_id: str, *suffixes: str) -> None:
    for suffix in suffixes:
        _path(home, request_id, suffix).unlink(missing_ok=True)


def _prune(home: PostureHome, now: datetime) -> dict[str, int]:
    """Remove expired requests, old used ones, and leftovers of a request that was never finished
    (each only once older than GRACE); the number still waiting per caller."""
    folder = _folder(home)
    waiting: dict[str, int] = {}
    for path in folder.glob("apr-*.json"):
        if not REQUEST_ID.fullmatch(path.stem):
            continue
        try:
            record = json.loads(path.read_bytes())
            expired = now >= datetime.fromisoformat(record["valid_until"])
        except (OSError, ValueError, KeyError, TypeError):
            age = _age(path, now)
            if age is not None and age > GRACE.total_seconds():
                _remove(home, path.stem, ".json", ".payload", ".sig")
            continue
        if expired:
            _remove(home, path.stem, ".json", ".payload", ".sig")
        else:
            caller = str(record.get("requested_by"))
            waiting[caller] = waiting.get(caller, 0) + 1
    for path in folder.glob("apr-*.used"):
        age = _age(path, now)
        if age is not None and age > KEEP_USED.total_seconds() and REQUEST_ID.fullmatch(path.stem):
            _remove(home, path.stem, ".used", ".payload")
    for path in folder.glob(".apr-*.tmp"):  # a write interrupted before its link
        age = _age(path, now)
        if age is not None and age > GRACE.total_seconds():
            path.unlink(missing_ok=True)
    for path in [*folder.glob("apr-*.payload"), *folder.glob("apr-*.sig")]:  # a request that never got its record
        stem, age = path.name.rsplit(".", 1)[0], _age(path, now)
        orphan = not (folder / f"{stem}.json").exists() and not (folder / f"{stem}.used").exists()
        if REQUEST_ID.fullmatch(stem) and orphan and age is not None and age > GRACE.total_seconds():
            path.unlink(missing_ok=True)
    return waiting


@contextmanager
def _locked(home: PostureHome) -> Iterator[None]:
    fd = os.open(_folder(home) / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _write_private(path: Path, content: bytes) -> None:
    """Write whole or not at all: a temporary name, then a hard link to the final name (which fails
    if it exists: a request id is never reused) and the temporary name removed."""
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path)  # fails if `path` exists: a request id is never reused
    finally:
        temporary.unlink(missing_ok=True)


def request(  # noqa: PLR0913 - callers outside this module (remediation/commands.py) pass these positionally
    home: PostureHome, action: str, subject: str, message: bytes, actor: str, now: datetime,
    payload: bytes | None = None, request_id: str | None = None, signers: list[dict[str, str]] | None = None,
) -> dict[str, Any]:  # fmt: skip
    """A one-use request for the person to sign; returns what the caller shows them. `payload`
    (content the action uses) must already be named by its SHA-256 inside `message`, and
    `request_id` (from new_request_id) too when given. `signers` (identity + fingerprint) are the
    approver keys allowed to sign; posture shows them so the operator knows which key to use."""
    if action not in ACTIONS:
        raise GateError(f"no approval request for {action!r}")
    if len(message) > MAX_MESSAGE:
        raise GateError(f"the record to sign is larger than {MAX_MESSAGE >> 10} KiB (a scope with very many rules?)")
    if len(payload or b"") > MAX_PAYLOAD:
        raise GateError(f"the content to approve is larger than {MAX_PAYLOAD >> 20} MiB")
    request_id = request_id or new_request_id()
    if not REQUEST_ID.fullmatch(request_id):
        raise GateError("request_id: apr-<16 hex>")
    record = {"request_id": request_id, "action": action, "subject": subject, "requested_by": actor,
              "issued_at": now.isoformat(), "valid_until": (now + REQUEST_TTL).isoformat(),
              "signers": signers or [], "message_b64": base64.b64encode(message).decode()}  # fmt: skip
    with _locked(home):  # the caps hold across processes (several MCP servers, the CLI)
        waiting = _prune(home, now)
        if waiting.get(actor, 0) >= MAX_PENDING_PER_CALLER:
            raise GateError(f"you have {MAX_PENDING_PER_CALLER} approval requests waiting already: have them "
                            "signed, cancel some (`approvals cancel`, posture_approval_cancel) or let them expire")  # fmt: skip
        if sum(waiting.values()) >= MAX_PENDING:
            raise GateError(f"{MAX_PENDING} approval requests are waiting already: let them be signed or expire first")
        if payload is not None:
            _write_private(_path(home, request_id, ".payload"), payload)
        _write_private(_path(home, request_id), json.dumps(record, sort_keys=True).encode())
    append_entry(home.ledger_file, actor=actor, action="approval_requested", subject=request_id,
                 detail={"action": action, "subject": subject, "valid_until": record["valid_until"]})  # fmt: skip
    return {**{k: record[k] for k in ("request_id", "action", "subject", "valid_until")},
            "message": message.decode(), "authorized_signers": signers or [],
            "sign_on_controller": f"crowdsentinel posture approvals sign {request_id} --key {_key(signers)}",
            "sign_anywhere": sign_command(message, request_id, action, signers)}  # fmt: skip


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


def cancel(home: PostureHome, request_id: str, actor: str, now: datetime) -> dict[str, Any]:
    """Withdraw a pending request; only the caller that made it can."""
    record = _load(home, request_id, now)
    if record.get("requested_by") != actor:
        raise GateError(f"request {request_id} was made by another caller: only that caller can cancel it")
    _remove(home, request_id, ".json", ".payload", ".sig")
    append_entry(home.ledger_file, actor=actor, action="approval_cancelled", subject=request_id,
                 detail={"action": record["action"], "subject": record["subject"]})  # fmt: skip
    return {"request_id": request_id, "action": record["action"], "subject": record["subject"], "cancelled": True}


def sign_stored(home: PostureHome, request_id: str, key_file: Path, keys: tuple[Any, ...], now: datetime,
                actor: str, shown: bytes | None = None) -> dict[str, Any]:  # fmt: skip
    """The person signs a pending request on the controller; the AI's next call finds the signature.
    `shown`: the record the person was shown; anything else is not signed."""
    record = _load(home, request_id, now)
    message = base64.b64decode(record["message_b64"])
    if shown is not None and message != shown:
        raise GateError(f"request {request_id} changed while it was shown: nothing signed")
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

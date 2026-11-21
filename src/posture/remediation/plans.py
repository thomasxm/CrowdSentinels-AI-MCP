"""Remediation plans on disk: state/plans/<plan_id>/.

- `plan.json`: the plan as canonical JSON, written once; its SHA-256 is the plan hash a human
  approves and apply re-checks. The ledger entry `plan_created` records it too.
- `approval.json` (+ `approval.sig` with approver keys) / `rejection.json`: written once, after
  their ledger entry. An approval counts only if the ledger's `plan_created` and `plan_approved`
  entries name the same hash and expiry and, with `remediation.approver_keys`, the signature
  verifies: editing files under state/ cannot approve, re-target or extend anything.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.ledger import append_entry, read_entries
from src.posture.remediation import approvals

PLAN_ID = re.compile(r"plan-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_PLAN_BYTES = 16 << 20
APPROVAL_FIELDS = ("plan_id", "sha256", "approver", "approved_at", "expires_at", "method")


class PlanError(PostureError):
    """A plan cannot be stored, found, approved or used."""


def canonical(document: dict[str, Any]) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def plans_dir(home: PostureHome) -> Path:
    return home.state_dir / "plans"


def _dir(home: PostureHome, plan_id: str) -> Path:
    if not PLAN_ID.fullmatch(plan_id):
        raise PlanError(f"not a plan id: {plan_id!r} (plan-<run id>)")
    folder = plans_dir(home) / plan_id
    try:
        mode = os.lstat(folder).st_mode
    except FileNotFoundError as exc:
        raise PlanError(f"no plan {plan_id}") from exc
    if not stat.S_ISDIR(mode):
        raise PlanError(f"plan {plan_id} is not a plain directory: refusing it")
    return folder


def _write_once(path: Path, content: bytes) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError as exc:
        raise PlanError(f"{path.name} already exists for this plan: written once, never replaced") from exc
    with os.fdopen(fd, "wb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


def _read(path: Path) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise PlanError(f"{path.name}: cannot be read safely ({exc.strerror})") from exc
    with os.fdopen(fd, "rb") as handle:
        data = handle.read(MAX_PLAN_BYTES + 1)
    if len(data) > MAX_PLAN_BYTES:
        raise PlanError(f"{path.name} is larger than {MAX_PLAN_BYTES} bytes")
    return data


def store(home: PostureHome, plan: dict[str, Any], actor: str) -> str:
    """Write a new plan (atomically: a half-written plan never appears) and record it in the
    ledger; returns its SHA-256."""
    content = canonical(plan)
    digest = hashlib.sha256(content).hexdigest()
    plan_id = plan["plan_id"]
    if not PLAN_ID.fullmatch(plan_id):
        raise PlanError(f"not a plan id: {plan_id!r}")
    parent = ensure_private_dir(plans_dir(home))
    if os.path.lexists(parent / plan_id):
        raise PlanError(f"plan {plan_id} already exists")
    staging = parent / f".new-{plan_id}"  # plan ids come from unique run ids: a leftover is a crashed attempt
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(mode=0o700)
    try:
        _write_once(staging / "plan.json", content)
        os.rename(staging, parent / plan_id)  # fails if the plan appeared meanwhile (a non-empty directory)
    except OSError as exc:
        raise PlanError(f"plan {plan_id} already exists or cannot be written ({exc.strerror})") from exc
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    detail = {
        "sha256": digest,
        "kind": plan["kind"],
        "hosts": [h["name"] for h in plan["hosts"] if h["status"] == "ready"],
        "expires_at": plan["expires_at"],
    }
    append_entry(home.ledger_file, actor=actor, action="plan_created", subject=plan_id, detail=detail)
    return digest


def load(home: PostureHome, plan_id: str) -> tuple[dict[str, Any], str]:
    """(plan, SHA-256 of the stored bytes)."""
    try:
        content = _read(_dir(home, plan_id) / "plan.json")
    except FileNotFoundError as exc:
        raise PlanError(f"no plan {plan_id}") from exc
    try:
        document = json.loads(content)
    except ValueError as exc:
        raise PlanError(f"plan {plan_id} is not valid JSON: refusing it") from exc
    if not isinstance(document, dict) or document.get("plan_id") != plan_id:
        raise PlanError(f"plan {plan_id} does not describe itself: refusing it")
    return document, hashlib.sha256(content).hexdigest()


def _record(home: PostureHome, plan_id: str, name: str) -> dict[str, Any] | None:
    try:
        value = json.loads(_read(_dir(home, plan_id) / name))
    except FileNotFoundError:
        return None
    except ValueError as exc:
        raise PlanError(f"{name} of plan {plan_id} is not valid JSON") from exc
    if not isinstance(value, dict) or value.get("plan_id") != plan_id:
        raise PlanError(f"{name} of plan {plan_id} is not a record of this plan: refusing it")
    return value


def _ledger(home: PostureHome, plan_id: str) -> dict[str, dict[str, Any]]:
    """The latest ledger detail per plan_* action for this plan."""
    found: dict[str, dict[str, Any]] = {}
    for entry in read_entries(home.ledger_file):
        if entry.get("subject") == plan_id and str(entry.get("action", "")).startswith("plan_"):
            found[entry["action"]] = dict(entry.get("detail") or {})
    return found


ITSM_ONLY = (
    "remediation.approval_backend is itsm_webhook: plans are approved in their change ticket "
    "(`posture remediate ticket` / `ticket-sync`)"
)


def _approval_problem(home: PostureHome, plan_id: str, approval: dict, digest: str, policy: Any) -> str | None:
    """Why an approval record does not count, or None."""
    ledger = _ledger(home, plan_id)
    if (ledger.get("plan_created") or {}).get("sha256") != digest:
        return "the plan does not match the hash the ledger recorded when it was made"
    if approval.get("sha256") != digest:
        return "the plan changed after it was approved"
    approved = ledger.get("plan_approved") or {}
    if approved.get("sha256") != digest or approved.get("expires_at") != approval.get("expires_at"):
        return "the approval does not match the ledger's plan_approved entry"
    if getattr(policy, "approval_backend", "local") == "itsm_webhook":  # the ticket, whatever keys exist
        ticket, opened = _record(home, plan_id, "ticket.json"), ledger.get("plan_ticket_opened") or {}
        if (approval.get("method") != "itsm" or not ticket or ticket.get("sha256") != digest
                or (opened.get("ticket"), opened.get("sha256")) != (ticket.get("ticket"), digest)):  # fmt: skip
            return "the approval did not come from this plan's change ticket"
    elif policy.approver_keys:
        try:
            signature = _read(_dir(home, plan_id) / "approval.sig")
        except FileNotFoundError:
            return "approver keys are configured, but the approval is not signed"
        core = {k: approval.get(k) for k in APPROVAL_FIELDS}
        if approvals.signer_of(policy.approver_keys, signature, canonical(core)) != approval.get("signer"):
            return "the approval signature does not verify against remediation.approver_keys"
    elif approval.get("method") != "terminal":
        return "approval method unknown"
    return None


def status(home: PostureHome, plan_id: str, now: datetime, policy: Any) -> dict[str, Any]:
    """{state, sha256, approval, rejection, problem}: pending_approval | approved |
    approval_expired | expired | rejected | tampered."""
    plan, digest = load(home, plan_id)
    approval, rejection = _record(home, plan_id, "approval.json"), _record(home, plan_id, "rejection.json")
    problem = _approval_problem(home, plan_id, approval, digest, policy) if approval is not None else None
    if rejection is not None:
        state = "rejected"
    elif problem:
        state = "tampered"
    elif approval is not None:
        state = "approved" if now < datetime.fromisoformat(approval["expires_at"]) else "approval_expired"
    elif (_ledger(home, plan_id).get("plan_created") or {}).get("sha256") != digest:
        state, problem = "tampered", "the plan does not match the hash the ledger recorded when it was made"
    else:
        state = "pending_approval" if now < datetime.fromisoformat(plan["expires_at"]) else "expired"
    return {"state": state, "sha256": digest, "approval": approval, "rejection": rejection, "problem": problem}


def approval_core(
    home: PostureHome, plan_id: str, sha256: str, actor: str, now: datetime, policy: Any
) -> dict[str, Any]:
    """The approval record for exactly the plan whose hash the approver gave (never "the latest
    plan"): what an approver key signs. Refuses a plan that is not pending or has another hash."""
    wanted = sha256.strip().lower()
    if not SHA256.fullmatch(wanted):
        raise PlanError("--sha256 takes the plan's 64-character SHA-256 (from `posture remediate show`)")
    current = status(home, plan_id, now, policy)
    if current["state"] != "pending_approval":
        raise PlanError(f"plan {plan_id} is {current['state']}: only a pending plan can be approved")
    if current["sha256"] != wanted:
        raise PlanError(f"plan {plan_id} has SHA-256 {current['sha256']}, not the one given: nothing approved")
    plan, _ = load(home, plan_id)
    expires = min(now + timedelta(hours=policy.approval_ttl_hours), datetime.fromisoformat(plan["expires_at"]))
    return {"plan_id": plan_id, "sha256": wanted, "approver": actor, "approved_at": now.isoformat(),
            "expires_at": expires.isoformat(), "method": "signature" if policy.approver_keys else "terminal"}  # fmt: skip


def _store_approval(
    home: PostureHome, plan_id: str, core: dict[str, Any], signature: bytes | None, signer: str | None, actor: str
) -> dict[str, Any]:
    record: dict[str, Any] = {**core, **({"signer": signer} if signer else {})}
    detail = {"sha256": core["sha256"], "expires_at": core["expires_at"], "method": core["method"], "signer": signer}
    folder = _dir(home, plan_id)
    # written once before the ledger entry: of two approvals at the same moment one fails here, and
    # only the one that was stored is recorded (a ledger entry without its record reads as tampered)
    if signature is not None:
        _write_once(folder / "approval.sig", signature)
    _write_once(folder / "approval.json", canonical(record))
    append_entry(home.ledger_file, actor=actor, action="plan_approved", subject=plan_id, detail=detail)
    return record


def approve(
    home: PostureHome,
    plan_id: str,
    sha256: str,
    actor: str,
    now: datetime,
    policy: Any,
    key_file: Path | None = None,
) -> dict[str, Any]:
    """Approve on the CLI. With approver keys, `key_file` signs the approval; without, the caller
    has confirmed at a terminal. With change tickets, the ticket is the authority: refused here."""
    if getattr(policy, "approval_backend", "local") == "itsm_webhook":
        raise PlanError(ITSM_ONLY)
    if policy.approver_keys and key_file is None:
        approval_core(home, plan_id, sha256, actor, now, policy)  # the plan's own refusals first
        raise PlanError("remediation.approver_keys is set: approve with --key <your approver key>")
    core = approval_core(home, plan_id, sha256, actor, now, policy)
    signature = signer = None
    if policy.approver_keys and key_file is not None:
        signature = approvals.sign(key_file, canonical(core))
        signer = approvals.signer_of(policy.approver_keys, signature, canonical(core))
        if signer is None:
            raise PlanError("the key that signed is not one of remediation.approver_keys: nothing approved")
    return _store_approval(home, plan_id, core, signature, signer, actor)


def approve_signed(
    home: PostureHome,
    core: dict[str, Any],
    signature: bytes,
    signer: str,
    actor: str,
    now: datetime,
    policy: Any,
) -> dict[str, Any]:
    """Record an approval an approver key signed outside posture (src/posture/approval_gate.py)
    over the record `approval_core` fixed when it was requested; the caller verified `signer`."""
    if getattr(policy, "approval_backend", "local") == "itsm_webhook":
        raise PlanError(ITSM_ONLY)
    plan_id = str(core.get("plan_id"))
    if set(core) != set(APPROVAL_FIELDS) or core.get("method") != "signature" or not PLAN_ID.fullmatch(plan_id):
        raise PlanError("the signed approval record is not one posture made")
    current = status(home, plan_id, now, policy)
    if current["state"] != "pending_approval":
        raise PlanError(f"plan {plan_id} is {current['state']}: only a pending plan can be approved")
    if current["sha256"] != core["sha256"]:
        raise PlanError(f"plan {plan_id} changed since the approval was requested: nothing approved")
    if now >= datetime.fromisoformat(core["expires_at"]):
        raise PlanError(f"the approval requested for {plan_id} would already have expired: request it again")
    return _store_approval(home, plan_id, core, signature, signer, actor)


def reject(home: PostureHome, plan_id: str, reason: str, actor: str, now: datetime, policy: Any) -> dict:
    current = status(home, plan_id, now, policy)
    if current["state"] == "rejected":
        raise PlanError(f"plan {plan_id} is already rejected")
    record = {"plan_id": plan_id, "sha256": current["sha256"], "by": actor, "at": now.isoformat(),
              "reason": " ".join(reason.split())[:500]}  # fmt: skip
    detail = {"sha256": current["sha256"], "reason": record["reason"]}
    append_entry(home.ledger_file, actor=actor, action="plan_rejected", subject=plan_id, detail=detail)
    _write_once(_dir(home, plan_id) / "rejection.json", canonical(record))
    return record


def plan_ids(home: PostureHome) -> Iterator[str]:
    folder = plans_dir(home)
    if folder.is_dir():
        yield from sorted((p.name for p in folder.iterdir() if PLAN_ID.fullmatch(p.name)), reverse=True)

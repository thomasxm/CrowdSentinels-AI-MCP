"""Change-ticket approvals (remediation.approval_backend: itsm_webhook; plan §10.2).

The organisation's ITSM tool approves remediation plans, not a person at posture's terminal.
Posture speaks a small generic contract, which an adapter for any product (ServiceNow, Jira
Service Management, ...) can implement:

    POST {url}/changes           {"source": "crowdsentinel-posture", "plan_id", "plan_sha256",
                                  "summary", "hosts", "expires_at", "requested_by"}
                                 -> 201 {"ticket": "CHG0012345"}
    GET  {url}/changes/{ticket}  -> 200 {"ticket", "state": "pending" | "approved" | "rejected",
                                        "plan_sha256", "decided_by", "decided_at", "comment"}

Every request carries `Authorization: Bearer <token_file>`. Every reply must carry
`X-Change-Signature: sha256=HMAC(secret_file, body)`; a reply without it, or with a wrong one,
is refused.

Posture never accepts an inbound call; it asks:
- `posture remediate ticket PLAN --sha256 H` opens the ticket;
- `posture remediate ticket-sync [PLAN]` reads the decision, and an apply reads it too.

A plan is approved only when:
- the ticket is the one posture opened for it;
- the ticket names the plan's exact SHA-256;
- the decision is "approved", made after the ticket was opened and not in the future.

The approval lasts `approval_ttl_hours` from the sync. A rejection rejects the plan. With this
backend, local and signed approvals are refused: the ticket is the authority. The apply, and each
later ring of a rollout, re-read the ticket (`recheck`): a ticket that no longer says approved for
this plan, or an ITSM that cannot be reached, stops the change. A withdrawal is recorded as the
plan's rejection.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import ssl
import stat
import unicodedata
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError
from src.posture.ledger import append_entry
from src.posture.remediation import plans

TICKET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_RECORD_BYTES = 4096
STATES = ("pending", "approved", "rejected")
MAX_REPLY_BYTES = 1 << 20
SKEW = timedelta(minutes=5)


class ItsmError(PostureError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _private(path_text: str, what: str) -> bytes:
    path = Path(path_text).expanduser()
    try:
        info = path.lstat()
    except OSError as exc:
        raise ItsmError(f"itsm {what} {path}: {exc.strerror}") from None
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise ItsmError(f"itsm {what} {path} must be a regular file readable by its owner only")
    value = path.read_bytes().strip()
    if not value:
        raise ItsmError(f"itsm {what} {path} is empty")
    return value


def _call(settings: Any, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": "Bearer " + _private(settings.token_file, "token_file").decode(),
               "Accept": "application/json", "User-Agent": "crowdsentinel-posture-itsm/1"}  # fmt: skip
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(settings.url + path, data=data, headers=headers, method=method)  # noqa: S310 - https or loopback (config)
    try:
        context = ssl.create_default_context(
            cafile=str(Path(settings.ca_cert).expanduser()) if settings.ca_cert else None
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                             urllib.request.HTTPSHandler(context=context))  # fmt: skip
        with opener.open(request, timeout=settings.timeout_seconds) as reply:
            raw = reply.read(MAX_REPLY_BYTES + 1)
            signature = reply.headers.get("X-Change-Signature", "")
    except urllib.error.HTTPError as exc:
        raise ItsmError(f"ITSM {method} {path}: HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise ItsmError(f"ITSM {method} {path}: {' '.join(str(reason).split())[:160]}") from None
    if len(raw) > MAX_REPLY_BYTES:
        raise ItsmError(f"ITSM {method} {path}: reply larger than {MAX_REPLY_BYTES} bytes")
    expected = "sha256=" + hmac.new(_private(settings.secret_file, "secret_file"), raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise ItsmError(f"ITSM {method} {path}: the reply is not signed with the shared secret: refused")
    try:
        found = json.loads(raw)
    except ValueError:
        raise ItsmError(f"ITSM {method} {path}: the reply is not JSON") from None
    if not isinstance(found, dict):
        raise ItsmError(f"ITSM {method} {path}: the reply is not a JSON object")
    return found


def _policy(ctx: Any) -> Any:
    from src.posture.config.loader import load_posture_config

    policy = load_posture_config(ctx.home).config.remediation
    if policy.approval_backend != "itsm_webhook" or policy.itsm is None:
        raise ItsmError("change tickets need remediation.approval_backend: itsm_webhook and remediation.itsm")
    return policy


def _text(value: Any, cap: int) -> str:
    """ITSM-supplied text for the ledger and terminals: no control or format characters, one line."""
    kept = "".join(ch for ch in str(value or "") if unicodedata.category(ch)[0] != "C")
    return " ".join(kept.split())[:cap]


def ticket_record(home: Any, plan_id: str) -> dict[str, Any] | None:
    """The plan's ticket.json, checked: a regular file, the expected fields, and the same ticket
    and hash the ledger recorded when it was opened. None when no ticket was opened."""
    path = plans._dir(home, plan_id) / "ticket.json"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    problem = f"the change ticket record for {plan_id} is not one posture wrote: nothing done"
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_RECORD_BYTES:
        raise ItsmError(problem)
    try:
        record = json.loads(path.read_bytes())
        opened = datetime.fromisoformat(record["opened_at"])
    except (ValueError, KeyError, TypeError):
        raise ItsmError(problem) from None
    if (not isinstance(record, dict) or record.get("plan_id") != plan_id or opened.tzinfo is None
            or not TICKET.fullmatch(str(record.get("ticket", ""))) or not SHA256.fullmatch(str(record.get("sha256", "")))):  # fmt: skip
        raise ItsmError(problem)
    logged = plans._ledger(home, plan_id).get("plan_ticket_opened") or {}
    if (logged.get("ticket"), logged.get("sha256"), logged.get("opened_at")) != (
            record["ticket"], record["sha256"], record["opened_at"]):  # fmt: skip
        raise ItsmError(f"the change ticket record for {plan_id} does not match the ledger: nothing done")
    return record


class _Locked:
    """One ticket per plan: opening holds the plan's ticket lock."""

    def __init__(self, folder: Path) -> None:
        self.path = folder / "ticket.lock"

    def __enter__(self) -> None:
        try:
            self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as exc:
            raise ItsmError(f"{self.path}: {exc.strerror}: not opening a ticket") from None
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX)
        except OSError:
            os.close(self.fd)
            raise

    def __exit__(self, *_exc: Any) -> None:
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


def open_ticket(ctx: Any, plan_id: str, sha256: str, actor: str) -> dict[str, Any]:
    """Open the change ticket for exactly this plan and hash (once: again, the same ticket)."""
    policy, now = _policy(ctx), ctx.now()
    core = plans.approval_core(ctx.home, plan_id, sha256, actor, now, policy)  # pending, this exact hash
    with _Locked(plans._dir(ctx.home, plan_id)):
        existing = ticket_record(ctx.home, plan_id)
        if existing is not None:
            return {**existing, "status": "already_open"}
        return _open(ctx, policy, plan_id, core["sha256"], actor, now)


def _open(ctx: Any, policy: Any, plan_id: str, digest: str, actor: str, now: datetime) -> dict[str, Any]:
    plan, _ = plans.load(ctx.home, plan_id)
    hosts = sorted(
        {str(h["name"]) for h in plan.get("hosts") or [] if isinstance(h, dict) and h.get("status") == "ready"}
    )[:1000]
    body = {"source": "crowdsentinel-posture", "plan_id": plan_id, "plan_sha256": digest,
            "summary": f"Posture remediation plan {plan_id}: {len(hosts)} host(s)", "hosts": hosts,
            "expires_at": plan.get("expires_at"), "requested_by": actor}  # fmt: skip
    reply = _call(policy.itsm, "POST", "/changes", body)
    ticket = str(reply.get("ticket", ""))
    if not TICKET.fullmatch(ticket):
        raise ItsmError("the ITSM did not answer with a ticket id")
    record = {"ticket": ticket, "plan_id": plan_id, "sha256": digest, "opened_at": now.isoformat(),
              "url": policy.itsm.url}  # fmt: skip
    append_entry(ctx.home.ledger_file, actor=actor, action="plan_ticket_opened", subject=plan_id,
                 detail={"ticket": ticket, "sha256": digest, "opened_at": record["opened_at"]})  # fmt: skip
    plans._write_once(plans._dir(ctx.home, plan_id) / "ticket.json", plans.canonical(record))
    return {**record, "status": "opened"}


def _when(value: Any) -> datetime | None:
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else None


def sync(ctx: Any, plan_id: str, actor: str) -> dict[str, Any]:
    """Read the ticket's decision; record an approval or a rejection. Pending changes nothing."""
    policy, now = _policy(ctx), ctx.now()
    record = ticket_record(ctx.home, plan_id)
    if record is None:
        raise ItsmError(f"no change ticket for {plan_id}: `posture remediate ticket {plan_id} --sha256 ...`")
    current = plans.status(ctx.home, plan_id, now, policy)
    if current["state"] == "approved":  # still approved in the ticket? a withdrawal rejects the plan
        problem, withdrawn = _recheck(ctx, plan_id, actor)
        state = "rejected" if withdrawn else current["state"]
        return {"plan_id": plan_id, "ticket": record["ticket"], "state": state, "changed": state != current["state"],
                **({"problem": problem} if problem else {})}  # fmt: skip
    if current["state"] != "pending_approval":
        return {"plan_id": plan_id, "ticket": record["ticket"], "state": current["state"], "changed": False}
    reply = _decision(policy, record)
    state = reply["state"]
    if state == "pending":
        return {"plan_id": plan_id, "ticket": record["ticket"], "state": "pending_approval", "changed": False}
    if record["sha256"] != current["sha256"]:
        raise ItsmError(f"ticket {record['ticket']} decides another plan hash than {plan_id}'s: nothing recorded")
    decided_by = _checked(reply, record, now)
    if state == "rejected":
        comment = _text(reply.get("comment"), 300)
        plans.reject(ctx.home, plan_id, f"rejected in change {record['ticket']} by {decided_by}: {comment}", actor, now,
                     policy)  # fmt: skip
        return {"plan_id": plan_id, "ticket": record["ticket"], "state": "rejected", "changed": True}
    plan, _ = plans.load(ctx.home, plan_id)
    expires = min(now + timedelta(hours=policy.approval_ttl_hours), datetime.fromisoformat(plan["expires_at"]))
    core = {"plan_id": plan_id, "sha256": record["sha256"], "approver": f"itsm:{decided_by}",
            "approved_at": now.isoformat(), "expires_at": expires.isoformat(), "method": "itsm"}  # fmt: skip
    plans._store_approval(ctx.home, plan_id, core, None, None, actor)
    return {"plan_id": plan_id, "ticket": record["ticket"], "state": "approved", "changed": True,
            "approver": core["approver"], "expires_at": core["expires_at"]}  # fmt: skip


def _decision(policy: Any, record: dict[str, Any]) -> dict[str, Any]:
    """The ticket's reply, about this ticket and this plan hash, in a known state."""
    reply = _call(policy.itsm, "GET", f"/changes/{record['ticket']}")
    state = str(reply.get("state", ""))
    if reply.get("ticket") != record["ticket"] or state not in STATES:
        raise ItsmError(f"the ITSM's answer for {record['ticket']} is not about that ticket or has no known state")
    if state != "pending" and reply.get("plan_sha256") != record["sha256"]:
        raise ItsmError(
            f"ticket {record['ticket']} decides another plan hash than {record['plan_id']}'s: nothing recorded"
        )
    return {**reply, "state": state}


def _checked(reply: dict[str, Any], record: dict[str, Any], now: datetime) -> str:
    """The decider, if the decision has one and a possible time (after the opening, not ahead)."""
    decided_by = _text(reply.get("decided_by"), 200)
    decided_at = _when(reply.get("decided_at"))
    opened = datetime.fromisoformat(record["opened_at"])
    if not decided_by or decided_at is None or decided_at < opened - SKEW or decided_at > now + SKEW:
        raise ItsmError(
            f"ticket {record['ticket']}: the decision has no decider or an impossible time: nothing recorded"
        )
    return decided_by


def recheck(ctx: Any, plan_id: str, actor: str) -> str | None:
    """Before an apply or a ring: does the ticket still approve exactly this plan? None if so,
    else why not. An ITSM that cannot be reached is a no. A withdrawal rejects the plan."""
    return _recheck(ctx, plan_id, actor)[0]


def _recheck(ctx: Any, plan_id: str, actor: str) -> tuple[str | None, bool]:
    """(why the ticket no longer approves the plan, or None; whether it was withdrawn)."""
    policy, now = _policy(ctx), ctx.now()
    try:
        record = ticket_record(ctx.home, plan_id)
        if record is None:
            return "no change ticket for this plan", False
        reply = _decision(policy, record)
    except PostureError as exc:
        return f"the change ticket could not be confirmed ({exc})", False
    if reply["state"] == "approved":
        return None, False
    if reply["state"] == "rejected":
        who = _text(reply.get("decided_by"), 200) or "the ITSM"
        reason = f"withdrawn in change {record['ticket']} by {who}: {_text(reply.get('comment'), 300)}"
        try:
            plans.reject(ctx.home, plan_id, reason, actor, now, policy)
        except plans.PlanError:
            pass  # already rejected
        return f"change ticket {record['ticket']} {reason}", True
    return f"change ticket {record['ticket']} is {reply['state']} again, not approved", False


def sync_all(ctx: Any, actor: str) -> dict[str, Any]:
    """Every pending plan with a ticket: read its decision."""
    results = []
    for plan_id in plans.plan_ids(ctx.home):
        if ticket_record(ctx.home, plan_id) is None:
            continue
        try:
            results.append(sync(ctx, plan_id, actor))
        except PostureError as exc:
            results.append({"plan_id": plan_id, "error": str(exc)})
    return {"plans": results}

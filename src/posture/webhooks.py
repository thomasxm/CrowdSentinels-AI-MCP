"""Webhooks (posture.yaml `webhooks`): what happens in posture, POSTed to the organisation's own
systems (chat, ticketing, SOAR).

The events are the activity ledger's entries, so nothing posture records can be missed:
- each webhook keeps a cursor into the ledger (`<home>/state/webhooks/<name>.json`);
- delivery sends the subscribed entries after it, in ledger order, one POST each;
- a failure stops that webhook where it is and retries later with a growing wait;
- a new webhook starts at the end of the ledger, so it never receives history;
- if the ledger is rewritten under a cursor, that webhook stops until an operator resets it.

Every POST:
- carries `X-Posture-Delivery`, the ledger entry's SHA-256, which is stable across retries, so a
  receiver can de-duplicate;
- carries `X-Posture-Timestamp`;
- with `secret_file`, carries `X-Posture-Signature: sha256=HMAC(secret, timestamp + "." + body)`;
- follows no redirect, and reads at most 64 KB of the reply.

Delivery runs:
- after each `posture` command and each queued job, briefly and best-effort;
- on demand: `posture webhooks deliver`.

A findings event lists the new, reopened and fixed findings at or above the webhook's
`min_severity`. Each is identified only by fingerprint, host, issue, severity, state and
package; no free text from hosts is sent.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError
from src.posture.findings.models import SEVERITY_RANK
from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry, read_entries
from src.posture.setup.files import atomic_write

GROUPS: dict[str, frozenset[str]] = {
    "findings": frozenset({"findings_ingested"}),
    "approvals": frozenset(
        {
            "plan_created",
            "plan_approved",
            "plan_rejected",
            "approval_requested",
            "approval_signed",
            "approval_cancelled",
        }
    ),  # fmt: skip
    "rollouts": frozenset({"apply_started", "apply_ring_finished", "apply_finished", "rollout_stopped"}),
    "runs": frozenset(
        {
            "run_finished",
            "scan_start_refused",
            "network_scan_finished",
            "nuclei_scan_finished",
            "network_discovery_finished",
        }
    ),  # fmt: skip
    "scope": frozenset({"scope_imported"}),
    "holds": frozenset({"hold_ack_granted"}),
    "test": frozenset({"webhook_test"}),
}
TEST_ACTION = "webhook_test"
MAX_REPLY_BYTES = 64 << 10
MAX_PER_DELIVERY = 200  # events one webhook sends per delivery round
BACKOFF_SECONDS, MAX_BACKOFF_SECONDS = 30, 3600
MAX_LISTED = 300  # findings one findings event lists (the counts are always complete)


class WebhookError(PostureError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a receiver cannot send posture's events (and signature) elsewhere


def _subscribed(action: str, groups: tuple[str, ...]) -> str | None:
    """The group of `action` among `groups`, or None. A queued job that failed counts as a run."""
    for group in groups:
        if action in GROUPS[group] or (group == "runs" and action.endswith("_job_failed")):
            return group
    return None


def _cursor_path(home: Any, name: str) -> Path:
    return ensure_private_dir(home.state_dir / "webhooks") / f"{name}.json"


def _load_cursor(home: Any, name: str) -> dict[str, Any] | None:
    path = _cursor_path(home, name)
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise WebhookError(f"webhook {name}: its cursor {path} cannot be read ({exc})") from exc


def _save_cursor(home: Any, name: str, cursor: dict[str, Any]) -> None:
    atomic_write(_cursor_path(home, name), json.dumps(cursor, sort_keys=True).encode())


def _start(entries: tuple[dict[str, Any], ...]) -> dict[str, Any]:
    """A new cursor at the end of the ledger: a webhook never receives history."""
    return {"index": len(entries), "sha256": entries[-1]["sha256"] if entries else None, "attempts": 0,
            "next_at": None, "last_error": None, "delivered": 0, "last_delivered_at": None}  # fmt: skip


def _cursor_problem(cursor: dict[str, Any], entries: tuple[dict[str, Any], ...]) -> str | None:
    index = int(cursor.get("index", 0))
    if index > len(entries):
        return f"the ledger has {len(entries)} entries, fewer than the {index} already delivered"
    if index and entries[index - 1]["sha256"] != cursor.get("sha256"):
        return "the ledger entry at the cursor is not the one delivered: the ledger was rewritten"
    return None


def _secret(webhook: Any) -> bytes | None:
    if not webhook.secret_file:
        return None
    path = Path(webhook.secret_file).expanduser()
    try:
        info = path.lstat()
        if info.st_mode & 0o077 or not path.is_file() or path.is_symlink():
            raise WebhookError(f"webhook {webhook.name}: {path} must be a regular file readable by its owner only")
        value = path.read_bytes().strip()
    except OSError as exc:
        raise WebhookError(f"webhook {webhook.name}: secret file {path} unreadable ({exc.strerror})") from exc
    if len(value) < 16:
        raise WebhookError(f"webhook {webhook.name}: the secret in {path} is shorter than 16 bytes")
    return value


def _findings(home: Any, tenant: str, changed: dict[str, list[str]], floor: str) -> list[dict[str, Any]]:
    """The changed findings at or above `floor`, identifiers only."""
    from src.posture.findings.store import FindingsStore

    store, listed = FindingsStore(home.findings_db), []
    if not store.exists():
        return listed
    for transition in ("new", "reopened", "fixed"):
        for fp in changed.get(transition, []):
            try:
                document = store.get(tenant, fp)
            except PostureError:
                continue  # gone since (a purge): the counts still say it happened
            issue = document.get("vulnerability") or document.get("rule") or {}
            severity = str(issue.get("severity") or "unknown")
            if SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK[floor] or len(listed) >= MAX_LISTED:
                continue
            package = document.get("package") or {}
            listed.append({"fingerprint": fp, "transition": transition, "state": document["posture"]["state"],
                           "host": document["host"].get("name"), "host_id": document["host"].get("id"),
                           "layer": document["posture"]["layer"], "issue": issue.get("id"), "severity": severity,
                           "package": package.get("name"), "package_version": package.get("version")})  # fmt: skip
    return listed


def payload(home: Any, webhook: Any, entry: dict[str, Any], group: str, tenant: str) -> dict[str, Any]:
    from src.version import __version__

    body = {"webhook_version": 1, "source": "crowdsentinel-posture", "posture_version": __version__,
            "tenant": tenant, "group": group, "event": entry["action"], "delivery": entry["sha256"],
            "ts": entry["ts"], "actor": entry["actor"], "subject": entry["subject"],
            "detail": {k: v for k, v in (entry.get("detail") or {}).items() if k != "changed"}}  # fmt: skip
    changed = (entry.get("detail") or {}).get("changed")
    if entry["action"] == "findings_ingested" and changed:
        body["findings"] = _findings(home, tenant, changed, webhook.min_severity)
        body["findings_min_severity"] = webhook.min_severity
    return body


def _post(webhook: Any, body: bytes, delivery: str, event: str, now: datetime) -> int:
    stamp = str(int(now.timestamp()))
    headers = {"Content-Type": "application/json", "User-Agent": "crowdsentinel-posture-webhook/1",
               "X-Posture-Event": event, "X-Posture-Delivery": delivery, "X-Posture-Timestamp": stamp}  # fmt: skip
    secret = _secret(webhook)
    if secret is not None:
        digest = hmac.new(secret, stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
        headers["X-Posture-Signature"] = f"sha256={digest}"
    context = ssl.create_default_context(cafile=str(Path(webhook.ca_cert).expanduser()) if webhook.ca_cert else None)
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(webhook.url, data=body, headers=headers, method="POST")  # noqa: S310 - https or loopback http (config)
    try:
        with opener.open(request, timeout=webhook.timeout_seconds) as reply:
            reply.read(MAX_REPLY_BYTES)
            return int(reply.status)
    except urllib.error.HTTPError as exc:
        raise WebhookError(f"HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise WebhookError(f"{type(exc).__name__}: {' '.join(str(reason).split())[:160]}") from None


def _deliver_one(ctx: Any, webhook: Any, entries: tuple, tenant: str, now: datetime) -> dict[str, Any]:
    cursor = _load_cursor(ctx.home, webhook.name)
    if cursor is None:
        cursor = _start(entries)
        _save_cursor(ctx.home, webhook.name, cursor)
    problem = _cursor_problem(cursor, entries)
    if problem:
        return {"name": webhook.name, "sent": 0, "pending": None, "error": problem}
    if cursor.get("next_at") and now < datetime.fromisoformat(cursor["next_at"]):
        return {"name": webhook.name, "sent": 0, "error": cursor.get("last_error"), "retry_at": cursor["next_at"]}
    sent = 0
    for index in range(int(cursor["index"]), len(entries)):
        entry = entries[index]
        group = _subscribed(entry["action"], webhook.events)
        if group is not None:
            if sent >= MAX_PER_DELIVERY:
                break
            body = json.dumps(payload(ctx.home, webhook, entry, group, tenant), sort_keys=True).encode()
            try:
                _post(webhook, body, entry["sha256"], entry["action"], now)
            except WebhookError as exc:
                attempts = int(cursor.get("attempts", 0)) + 1
                wait = min(BACKOFF_SECONDS * 2 ** (attempts - 1), MAX_BACKOFF_SECONDS)
                cursor = {**cursor, "attempts": attempts, "last_error": str(exc),
                          "next_at": (now + timedelta(seconds=wait)).isoformat()}  # fmt: skip
                _save_cursor(ctx.home, webhook.name, cursor)
                return {"name": webhook.name, "sent": sent, "error": str(exc), "retry_at": cursor["next_at"]}
            sent += 1
            cursor = {**cursor, "delivered": int(cursor.get("delivered", 0)) + 1, "last_delivered_at": now.isoformat()}
        cursor = {**cursor, "index": index + 1, "sha256": entry["sha256"], "attempts": 0, "next_at": None,
                  "last_error": None}  # fmt: skip
        _save_cursor(ctx.home, webhook.name, cursor)
    return {"name": webhook.name, "sent": sent, "error": None}


def deliver(ctx: Any, only: str | None = None) -> dict[str, Any]:
    """Send what each webhook (or `only`) has not received yet."""
    from src.posture.config.loader import load_posture_config

    config = load_posture_config(ctx.home).config
    hooks = [w for w in config.webhooks if only is None or w.name == only]
    if only is not None and not hooks:
        raise WebhookError(f"no webhook named {only!r} in posture.yaml")
    entries = read_entries(ctx.home.ledger_file) if hooks else ()
    now = ctx.now()
    results = [_deliver_one(ctx, w, entries, config.tenant, now) for w in hooks]
    return {"webhooks": results, "sent": sum(r["sent"] for r in results), "ok": not any(r["error"] for r in results)}


def deliver_quietly(ctx: Any) -> None:
    """After a command or a job: best-effort delivery that never fails the caller."""
    try:
        from src.posture.config.loader import load_posture_config

        if load_posture_config(ctx.home).config.webhooks:
            deliver(ctx)
    except Exception:  # noqa: BLE001,S110 - the operation already succeeded; status shows delivery problems
        pass


def test(ctx: Any, name: str, actor: str) -> dict[str, Any]:
    """Record a test event in the ledger and deliver it to `name` now."""
    from src.posture.config.loader import load_posture_config

    webhook = next((w for w in load_posture_config(ctx.home).config.webhooks if w.name == name), None)
    if webhook is None:
        raise WebhookError(f"no webhook named {name!r} in posture.yaml")
    if "test" not in webhook.events:
        raise WebhookError(f"webhook {name} does not subscribe to `test` events (posture.yaml events)")
    if _load_cursor(ctx.home, name) is None:
        _save_cursor(ctx.home, name, _start(read_entries(ctx.home.ledger_file)))
    append_entry(ctx.home.ledger_file, actor=actor, action=TEST_ACTION, subject=name, detail={"webhook": name})
    return deliver(ctx, only=name)


def reset(ctx: Any, name: str, actor: str) -> dict[str, Any]:
    """Move `name`'s cursor to the end of the ledger (after a ledger rebuild, or to skip a backlog);
    what it skips is recorded."""
    from src.posture.config.loader import load_posture_config

    if not any(w.name == name for w in load_posture_config(ctx.home).config.webhooks):
        raise WebhookError(f"no webhook named {name!r} in posture.yaml")
    entries = read_entries(ctx.home.ledger_file)
    previous = _load_cursor(ctx.home, name) or {}
    _save_cursor(ctx.home, name, _start(entries))
    skipped = max(0, len(entries) - int(previous.get("index", len(entries))))
    append_entry(ctx.home.ledger_file, actor=actor, action="webhook_reset", subject=name,
                 detail={"skipped_entries": skipped})  # fmt: skip
    return {"name": name, "skipped_entries": skipped}


def status(ctx: Any) -> dict[str, Any]:
    """Read-only: each webhook, what it has received and what is waiting."""
    from src.posture.config.loader import load_posture_config

    config = load_posture_config(ctx.home).config
    entries = read_entries(ctx.home.ledger_file) if config.webhooks else ()
    rows = []
    for webhook in config.webhooks:
        cursor = _load_cursor(ctx.home, webhook.name)
        problem = _cursor_problem(cursor, entries) if cursor else None
        start = int(cursor["index"]) if cursor else len(entries)
        pending = None if problem else sum(1 for e in entries[start:] if _subscribed(e["action"], webhook.events))
        try:
            _secret(webhook)
            secret_problem = None
        except WebhookError as exc:
            secret_problem = str(exc)
        rows.append({"name": webhook.name, "url": webhook.url, "events": list(webhook.events),
                     "signed": bool(webhook.secret_file), "pending": pending,
                     "delivered": (cursor or {}).get("delivered", 0),
                     "last_delivered_at": (cursor or {}).get("last_delivered_at"),
                     "last_error": problem or secret_problem or (cursor or {}).get("last_error"),
                     "retry_at": (cursor or {}).get("next_at")})  # fmt: skip
    return {"webhooks": rows, "ok": not any(r["last_error"] for r in rows)}

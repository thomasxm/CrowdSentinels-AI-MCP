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

import fcntl
import hashlib
import hmac
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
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
    ),
    "rollouts": frozenset({"apply_started", "apply_ring_finished", "apply_finished", "rollout_stopped"}),
    "runs": frozenset(
        {
            "run_finished",
            "scan_start_refused",
            "network_scan_finished",
            "nuclei_scan_finished",
            "network_discovery_finished",
        }
    ),
    "scope": frozenset({"scope_imported"}),
    "holds": frozenset({"hold_ack_granted"}),
    "test": frozenset({"webhook_test"}),
}  # fmt: skip
TEST_ACTION = "webhook_test"
MAX_REPLY_BYTES = 64 << 10
MAX_PER_DELIVERY = 200  # events one webhook sends per delivery round
BACKOFF_SECONDS, MAX_BACKOFF_SECONDS = 30, 3600
TRANSITIONS = ("new", "reopened", "fixed")
DETAIL_KEYS = frozenset({"counts", "hosts", "host_count", "scanner", "scanner_version", "tenant", "batch_sha256",
                         "run_id", "playbook", "status", "executor", "identity", "selector", "plan_id", "sha256",
                         "ring", "rings", "hosts_ok", "hosts_failed", "valid_until", "action", "subject", "reason",
                         "webhook", "approver", "signed_by", "findings", "recorded_late", "rc"})  # fmt: skip
MAX_DETAIL_TEXT, MAX_DETAIL_ITEMS = 200, 200
QUIET_DEADLINE_SECONDS = 8  # what delivery after a command or a job may take; the rest waits


class WebhookError(PostureError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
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

    store = FindingsStore(home.findings_db)
    listed: list[dict[str, Any]] = []
    if not store.exists():
        return listed
    for transition in TRANSITIONS:
        for fp in changed.get(transition, []):
            try:
                document = store.get(tenant, fp)
            except PostureError:
                continue  # gone since (a purge): the counts still say it happened
            issue = document.get("vulnerability") or document.get("rule") or {}
            severity = str(issue.get("severity") or "unknown")
            if SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK[floor]:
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
            "detail": _detail(entry.get("detail") or {})}  # fmt: skip
    detail = entry.get("detail") or {}
    changed = detail.get("changed")
    if entry["action"] == "findings_ingested" and changed:
        counts = detail.get("counts") or {}
        body["findings"] = _findings(home, tenant, changed, webhook.min_severity)
        body["findings_min_severity"] = webhook.min_severity
        # each transition lists its 100 most severe changes: say when a list is not all of them
        body["findings_complete"] = all(len(changed.get(t, [])) >= int(counts.get(t, 0)) for t in TRANSITIONS)
    return body


def _detail(detail: dict[str, Any]) -> dict[str, Any]:
    """Only the detail keys a receiver needs; text from hosts or errors stays in the ledger."""
    kept = {}
    for key in DETAIL_KEYS & set(detail):
        value = detail[key]
        if isinstance(value, str):
            value = value[:MAX_DETAIL_TEXT]
        elif isinstance(value, list):
            value = [v[:MAX_DETAIL_TEXT] if isinstance(v, str) else v for v in value[:MAX_DETAIL_ITEMS]]
        kept[key] = value
    return kept


def _post(webhook: Any, body: bytes, delivery: str, event: str, now: datetime) -> int:
    stamp = str(int(now.timestamp()))
    headers = {"Content-Type": "application/json", "User-Agent": "crowdsentinel-posture-webhook/1",
               "X-Posture-Event": event, "X-Posture-Delivery": delivery, "X-Posture-Timestamp": stamp}  # fmt: skip
    secret = _secret(webhook)
    if secret is not None:
        digest = hmac.new(secret, stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
        headers["X-Posture-Signature"] = f"sha256={digest}"
    request = urllib.request.Request(webhook.url, data=body, headers=headers, method="POST")  # noqa: S310 - https or loopback http (config)
    try:
        cafile = str(Path(webhook.ca_cert).expanduser()) if webhook.ca_cert else None
        context = ssl.create_default_context(cafile=cafile)
        # the configured proxy or none: http(s)_proxy from the environment is never used
        proxies = {"http": webhook.proxy, "https": webhook.proxy} if webhook.proxy else {}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxies), _NoRedirect(),
                                             urllib.request.HTTPSHandler(context=context))  # fmt: skip
        with opener.open(request, timeout=webhook.timeout_seconds) as reply:
            reply.read(MAX_REPLY_BYTES)
            return int(reply.status)
    except urllib.error.HTTPError as exc:
        raise WebhookError(f"HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise WebhookError(f"{type(exc).__name__}: {' '.join(str(reason).split())[:160]}") from None


@contextmanager
def _locked(home: Any, name: str, wait: bool) -> Iterator[bool]:
    """One deliverer per webhook (CLI, job worker and MCP may run at once): True when held."""
    fd = os.open(
        ensure_private_dir(home.state_dir / "webhooks") / f".{name}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
    )
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            yield False
            return
        yield True
    finally:
        os.close(fd)


def _deliver_one(
    ctx: Any, webhook: Any, entries: tuple, tenant: str, deadline: float | None, force: bool
) -> dict[str, Any]:
    cursor = _load_cursor(ctx.home, webhook.name)
    if cursor is None:
        cursor = _start(entries)
        _save_cursor(ctx.home, webhook.name, cursor)
    problem = _cursor_problem(cursor, entries)
    if problem:
        return {"name": webhook.name, "sent": 0, "pending": None, "error": problem}
    if not force and cursor.get("next_at") and ctx.now() < datetime.fromisoformat(cursor["next_at"]):
        return {"name": webhook.name, "sent": 0, "error": cursor.get("last_error"), "retry_at": cursor["next_at"]}
    sent, start, moved = 0, int(cursor["index"]), False
    for index in range(start, len(entries)):
        entry = entries[index]
        group = _subscribed(entry["action"], webhook.events)
        if group is not None:
            if sent >= MAX_PER_DELIVERY or (deadline is not None and time.monotonic() > deadline):
                break
            body = json.dumps(payload(ctx.home, webhook, entry, group, tenant), sort_keys=True).encode()
            now = ctx.now()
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
        moved = True
        if group is not None:  # a sent event is saved at once; skipped entries once at the end
            _save_cursor(ctx.home, webhook.name, cursor)
            moved = False
    if moved:
        _save_cursor(ctx.home, webhook.name, cursor)
    return {"name": webhook.name, "sent": sent, "error": None}


def deliver(ctx: Any, only: str | None = None, *, force: bool = False, quiet: bool = False) -> dict[str, Any]:
    """Send what each webhook (or `only`) has not received yet. `force`: retry now, ignoring the
    wait after a failure. `quiet` (after a command or job): skip a webhook another delivery holds,
    and stop after QUIET_DEADLINE_SECONDS."""
    from src.posture.config.loader import load_posture_config

    config = load_posture_config(ctx.home).config
    hooks = [w for w in config.webhooks if only is None or w.name == only]
    if only is not None and not hooks:
        raise WebhookError(f"no webhook named {only!r} in posture.yaml")
    entries = read_entries(ctx.home.ledger_file) if hooks else ()
    deadline = time.monotonic() + QUIET_DEADLINE_SECONDS if quiet else None
    results = []
    for webhook in hooks:
        with _locked(ctx.home, webhook.name, wait=not quiet) as held:
            if held:
                results.append(_deliver_one(ctx, webhook, entries, config.tenant, deadline, force))
            else:
                results.append({"name": webhook.name, "sent": 0, "error": None, "busy": True})
    return {"webhooks": results, "sent": sum(r["sent"] for r in results), "ok": not any(r["error"] for r in results)}


def skip(ctx: Any, name: str, actor: str) -> dict[str, Any]:
    """Skip the one event `name` is stuck on (a receiver that always refuses it), recorded."""
    from src.posture.config.loader import load_posture_config

    webhook = next((w for w in load_posture_config(ctx.home).config.webhooks if w.name == name), None)
    if webhook is None:
        raise WebhookError(f"no webhook named {name!r} in posture.yaml")
    with _locked(ctx.home, name, wait=True):
        entries = read_entries(ctx.home.ledger_file)
        cursor = _load_cursor(ctx.home, name) or _start(entries)
        problem = _cursor_problem(cursor, entries)
        if problem:
            raise WebhookError(f"webhook {name}: {problem}; `posture webhooks reset {name}`")
        index = next((i for i in range(int(cursor["index"]), len(entries))
                      if _subscribed(entries[i]["action"], webhook.events)), None)  # fmt: skip
        if index is None:
            raise WebhookError(f"webhook {name} has nothing waiting")
        skipped = entries[index]
        _save_cursor(ctx.home, name, {**cursor, "index": index + 1, "sha256": skipped["sha256"], "attempts": 0,
                                      "next_at": None, "last_error": None})  # fmt: skip
    append_entry(ctx.home.ledger_file, actor=actor, action="webhook_skip", subject=name,
                 detail={"skipped_action": skipped["action"], "skipped_sha256": skipped["sha256"]})  # fmt: skip
    return {"name": name, "skipped": skipped["action"], "delivery": skipped["sha256"]}


def deliver_quietly(ctx: Any) -> None:
    """After a command or a job: best-effort delivery that never fails the caller."""
    try:
        from src.posture.config.loader import load_posture_config

        if load_posture_config(ctx.home).config.webhooks:
            deliver(ctx, quiet=True)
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

"""Exceptions: risk acceptance, VEX `not_affected` and false positives.

An exception says that certain findings are accepted (or do not apply) until a date:
- why (`justification`), who owns the risk (`owner`), what compensates (`compensating`);
- which findings: exact fingerprints, or an issue (CVE, advisory or check id) on the hosts a
  selector names (every host when none), optionally only in one package;
- of which kind: `accepted` (risk acceptance), `not_affected` (VEX), `false_positive`;
- until when: mandatory, at most MAX_DAYS ahead.

A request changes nothing. A person approves it: at the controller's terminal (CLI), with their
approver key when `remediation.approver_keys` is set, or over MCP through the approval gate
(src/posture/gated.py). From then until it expires or is revoked, the findings it matches take
its kind as their state: out of active views, remediation plans, SLA and webhooks' active counts.
Then they reopen. Every step is a record written once under `state/exceptions/<id>/` and a
ledger entry; a record that does not match its ledger entry makes the exception `tampered`,
which applies nothing.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError
from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry, read_entries
from src.posture.remediation.plans import canonical

KINDS = ("accepted", "not_affected", "false_positive")
EXCEPTION_ID = re.compile(r"exc-\d{8}T\d{6}Z-[0-9a-f]{8}")
FINGERPRINT = re.compile(r"[0-9a-f]{64}")
ISSUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:~@/-]{0,127}")
MAX_DAYS = 365
MAX_RULES = 2000
MAX_TEXT = 2000
MAX_RECORD = 4 << 20


class ExceptionError(PostureError):
    pass


def _folder(home: Any) -> Path:
    return home.state_dir / "exceptions"


def _dir(home: Any, exception_id: str, create: bool = False) -> Path:
    if not EXCEPTION_ID.fullmatch(exception_id or ""):
        raise ExceptionError(f"not an exception id: {str(exception_id)[:40]!r} (exc-<time>-<8 hex>)")
    folder = _folder(home) / exception_id
    if create:
        ensure_private_dir(_folder(home))
        folder.mkdir(mode=0o700)
    elif not folder.is_dir() or folder.is_symlink():
        raise ExceptionError(f"no exception {exception_id}")
    return folder


def _write_once(path: Path, content: bytes) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise ExceptionError(f"{path.parent.name}: {path.name} is already recorded (written once)") from None
    with os.fdopen(fd, "wb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


def _record(home: Any, exception_id: str, name: str) -> dict[str, Any] | None:
    try:
        fd = os.open(_dir(home, exception_id) / name, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ExceptionError(f"{exception_id}/{name}: cannot be read safely ({exc.strerror})") from None
    with os.fdopen(fd, "rb") as handle:
        raw = handle.read(MAX_RECORD + 1)
    try:
        value = json.loads(raw) if len(raw) <= MAX_RECORD else None
    except ValueError:
        value = None
    if not isinstance(value, dict) or value.get("exception_id") != exception_id:
        raise ExceptionError(f"{exception_id}/{name} is not a record of this exception")
    return value


_LEDGER_INDEX: dict[str, Any] = {}  # (path, size, mtime) -> {exception id: {action: detail}}


def _ledger(home: Any, exception_id: str) -> dict[str, dict[str, Any]]:
    """The latest ledger detail per exception_* action for this exception. The ledger is read (and
    its chain verified) once per change to it, not once per exception."""
    path = home.ledger_file
    try:
        info = path.stat()
        key = (str(path), info.st_size, info.st_mtime_ns)
    except FileNotFoundError:
        key = (str(path), 0, 0)
    if _LEDGER_INDEX.get("key") != key:
        index: dict[str, dict[str, dict[str, Any]]] = {}
        for entry in read_entries(path):
            if str(entry.get("action", "")).startswith("exception_"):
                index.setdefault(str(entry.get("subject")), {})[entry["action"]] = dict(entry.get("detail") or {})
        _LEDGER_INDEX.clear()
        _LEDGER_INDEX.update({"key": key, "index": index})
    return dict(_LEDGER_INDEX["index"].get(exception_id, {}))


def _text(value: Any, what: str, required: bool = True) -> str:
    text = " ".join("".join(ch for ch in str(value or "") if ch.isprintable()).split())
    if required and not text:
        raise ExceptionError(f"{what} is required")
    if len(text) > MAX_TEXT:
        raise ExceptionError(f"{what}: at most {MAX_TEXT} characters")
    return text


def parse_until(value: Any, now: datetime) -> datetime:
    """An ISO date (expires at the start of that day, UTC) or a datetime with a zone, ahead of
    now and at most MAX_DAYS ahead."""
    text = str(value or "").strip()
    try:
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ExceptionError("until: a date (2027-03-31) or a datetime with a zone") from None
    if len(text) == 10:
        when = when.replace(tzinfo=timezone.utc)
    if when.tzinfo is None:
        raise ExceptionError("until: give the zone (2027-03-31T00:00:00Z) or just a date")
    if when <= now:
        raise ExceptionError("until is in the past: an exception must end in the future")
    if when > now + timedelta(days=MAX_DAYS):
        raise ExceptionError(f"until is more than {MAX_DAYS} days ahead: exceptions are reviewed at least yearly")
    return when.astimezone(timezone.utc)


def _hosts(ctx: Any, selector: str | None) -> list[str | None]:
    """Host names a selector matches in the inventory (scope and holds decide scanning, not this)."""
    if not selector or selector.strip() == "all":
        return [None]
    from src.posture.service import _select

    resolution = _select(ctx, selector).result
    names = sorted({a.host.name for a in resolution.admitted} | {r.host.name for r in resolution.refused})
    if not names:
        raise ExceptionError(f"{selector} matches no host in the inventory")
    return [name.lower() for name in names]


def build_rules(ctx: Any, fingerprints: list[str], issue: str | None, selector: str | None,
                package: str | None) -> list[dict[str, Any]]:  # fmt: skip
    """The rules a request names: fingerprints, or an issue on the selector's hosts (+ package)."""
    if bool(fingerprints) == bool(issue):
        raise ExceptionError(
            "name the findings: --finding FINGERPRINT (repeatable), or --issue ID [--selector] [--package]"
        )
    if fingerprints:
        wrong = [fp for fp in fingerprints if not FINGERPRINT.fullmatch(fp)]
        if wrong:
            raise ExceptionError(f"not a finding fingerprint (64 hex): {wrong[0][:70]!r}")
        if selector or package:
            raise ExceptionError("--selector and --package narrow an --issue, not fingerprints")
        return [{"fingerprint": fp} for fp in sorted(set(fingerprints))]
    if not ISSUE.fullmatch(issue or ""):
        raise ExceptionError("issue: a CVE, advisory or check id")
    if package is not None and not PACKAGE.fullmatch(package):
        raise ExceptionError("package: a package name")
    return [{"issue_id": issue, "host": host, "package_name": package} for host in _hosts(ctx, selector)]


def _matching(ctx: Any, tenant: str, rules: list[dict[str, Any]], cap: int = 20) -> dict[str, Any]:
    """Which active or excepted findings the rules match now (a sample and the count)."""
    from src.posture.findings.models import ACTIVE_STATES, EXCEPTED_STATES
    from src.posture.findings.store import Filters, FindingsStore

    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        return {"findings": 0, "sample": []}
    states, seen = (*ACTIVE_STATES, *EXCEPTED_STATES), {}
    for rule in rules:
        if rule.get("fingerprint"):
            try:
                document = store.get(tenant, rule["fingerprint"])
            except PostureError:
                continue  # not (or no longer) in the store: the rule still applies if it comes back
            found = [document] if document["posture"]["state"] in states else []
        else:
            filters = Filters(issue=rule["issue_id"], hosts=(rule["host"],) if rule["host"] else (),
                              package=rule["package_name"], states=states)  # fmt: skip
            found = list(store.iter_matching(tenant, filters, 5000))
        for document in found:
            package = document.get("package") or {}
            if rule.get("package_type") and package.get("type") != rule["package_type"]:
                continue
            if rule.get("package_version") and package.get("version") != rule["package_version"]:
                continue
            seen[document["posture"]["fingerprint"]] = document
    sample = [{"fingerprint": fp, "host": d["host"].get("name"), "issue": (d.get("vulnerability") or d.get("rule") or {}).get("id"),
               "package": (d.get("package") or {}).get("name"), "state": d["posture"]["state"]}
              for fp, d in sorted(seen.items())[:cap]]  # fmt: skip
    return {"findings": len(seen), "sample": sample}


def _tenant(ctx: Any) -> str:
    from src.posture.config.loader import load_posture_config

    return load_posture_config(ctx.home).config.tenant


def request(ctx: Any, actor: str, *, kind: str, justification: str, owner: str, until: str, rules: list[dict],  # noqa: PLR0913 - the CLI and MCP request options, by keyword
            compensating: str = "", source: dict[str, Any] | None = None, attachment: bytes | None = None) -> dict:  # fmt: skip
    """Record a request (nothing changes until a person approves it). `source` and `attachment`:
    where the request came from (a VEX document, kept verbatim with it)."""
    now = ctx.now()
    if kind not in KINDS:
        raise ExceptionError(f"kind: one of {', '.join(KINDS)}")
    if not rules or len(rules) > MAX_RULES:
        raise ExceptionError(f"an exception names 1 to {MAX_RULES} rules")
    tenant = _tenant(ctx)
    exception_id = f"exc-{now.astimezone(timezone.utc):%Y%m%dT%H%M%SZ}-{secrets.token_hex(4)}"
    record = {"exception_id": exception_id, "tenant": tenant, "kind": kind,
              "justification": _text(justification, "justification"), "owner": _text(owner, "owner")[:200],
              "compensating": _text(compensating, "compensating", required=False),
              "until": parse_until(until, now).isoformat(), "rules": rules, "requested_by": actor,
              "requested_at": now.isoformat(), **({"source": source} if source else {})}  # fmt: skip
    content = canonical(record)
    digest = hashlib.sha256(content).hexdigest()
    folder = _dir(ctx.home, exception_id, create=True)
    if attachment is not None:
        _write_once(folder / "source.bin", attachment)
    _write_once(folder / "request.json", content)
    append_entry(ctx.home.ledger_file, actor=actor, action="exception_requested", subject=exception_id,
                 detail={"sha256": digest, "kind": kind, "until": record["until"], "rules": len(rules)})  # fmt: skip
    return {**_summary(record, digest), "state": "requested", "matches_now": _matching(ctx, tenant, rules)}


def scope(rules: list[dict[str, Any]]) -> dict[str, Any]:
    """What the rules cover, in words a person approving them reads: never just "1 rule"."""
    issues = sorted({str(r["issue_id"]) for r in rules if r.get("issue_id")})
    hosts = {r.get("host") for r in rules if r.get("issue_id")}
    packages = {
        (r.get("package_type"), r.get("package_name"), r.get("package_version")) for r in rules if r.get("issue_id")
    }
    return {"fingerprints": sum(1 for r in rules if r.get("fingerprint")), "issues": issues[:50],
            "issue_count": len(issues),
            "host_count": None if None in hosts else len(hosts),
            "hosts": "every host" if None in hosts else sorted(h for h in hosts if h)[:50],
            "package_count": len(packages),
            "packages": "every package" if any(p[1] is None for p in packages) else
                        sorted(f"{t + ':' if t else ''}{n}{'@' + v if v else ''}" for t, n, v in packages)[:50]}  # fmt: skip


def _summary(record: dict[str, Any], digest: str) -> dict[str, Any]:
    return {"exception_id": record["exception_id"], "sha256": digest, "kind": record["kind"],
            "until": record["until"], "owner": record["owner"], "justification": record["justification"],
            "compensating": record["compensating"], "rules": record["rules"][:50], "rule_count": len(record["rules"]),
            "scope": scope(record["rules"]),
            "requested_by": record["requested_by"], "source": record.get("source")}  # fmt: skip


def _load(ctx: Any, exception_id: str) -> tuple[dict[str, Any], str]:
    record = _record(ctx.home, exception_id, "request.json")
    if record is None:
        raise ExceptionError(f"no exception {exception_id}")
    return record, hashlib.sha256(canonical(record)).hexdigest()


def status(ctx: Any, exception_id: str) -> dict[str, Any]:
    """{state, sha256, approval, revocation, problem}: requested | approved | expired | revoked | tampered."""
    record, digest = _load(ctx, exception_id)
    ledger = _ledger(ctx.home, exception_id)
    approval, revocation = (_record(ctx.home, exception_id, n) for n in ("approval.json", "revocation.json"))
    problem = None
    if (ledger.get("exception_requested") or {}).get("sha256") != digest:
        problem = "the request does not match the hash the ledger recorded"
    elif approval is not None and (approval.get("sha256") != digest or
                                   (ledger.get("exception_approved") or {}).get("sha256") != digest):  # fmt: skip
        problem = "the approval does not match the request or the ledger"
    if problem:
        state = "tampered"
    elif revocation is not None:
        state = "revoked"
    elif ctx.now() >= datetime.fromisoformat(record["until"]):
        state = "expired"
    else:
        state = "approved" if approval is not None else "requested"
    return {"state": state, "sha256": digest, "record": record, "approval": approval, "revocation": revocation,
            "problem": problem}  # fmt: skip


def approval_core(ctx: Any, exception_id: str, sha256: str, actor: str, method: str) -> dict[str, Any]:
    """The approval record for exactly this request, if it may be approved now."""
    current = status(ctx, exception_id)
    if current["state"] != "requested":
        raise ExceptionError(f"exception {exception_id} is {current['state']}: only a requested one can be approved")
    if (sha256 or "").strip().lower() != current["sha256"]:
        raise ExceptionError(f"exception {exception_id} is not the one with that SHA-256: nothing approved")
    return {"exception_id": exception_id, "sha256": current["sha256"], "approver": actor,
            "approved_at": ctx.now().isoformat(), "method": method}  # fmt: skip


def _approver_keys(ctx: Any) -> tuple[Any, ...]:
    from src.posture.config.loader import load_posture_config

    return tuple(load_posture_config(ctx.home).config.remediation.approver_keys)


def approve(ctx: Any, exception_id: str, sha256: str, actor: str, key_file: Path | None = None) -> dict:
    """On the CLI: with approver keys, `key_file` signs; without, the caller confirmed at a terminal."""
    from src.posture.remediation import approvals

    keys = _approver_keys(ctx)
    if keys and key_file is None:
        approval_core(ctx, exception_id, sha256, actor, "signature")  # the request's own refusals first
        raise ExceptionError("remediation.approver_keys is set: approve with --key <your approver key>")
    core = approval_core(ctx, exception_id, sha256, actor, "signature" if keys else "terminal")
    if keys and key_file is not None:
        signature = approvals.sign(key_file, canonical(core))
        signer = approvals.signer_of(keys, signature, canonical(core))
        if signer is None:
            raise ExceptionError("the key that signed is not one of remediation.approver_keys: nothing approved")
        return store_approval(ctx, {**core, "signer": signer}, actor, signature)
    return store_approval(ctx, core, actor)


def store_approval(ctx: Any, core: dict[str, Any], actor: str, signature: bytes | None = None) -> dict[str, Any]:
    folder = _dir(ctx.home, core["exception_id"])
    if signature is not None:
        _write_once(folder / "approval.sig", signature)
    _write_once(folder / "approval.json", canonical(core))
    append_entry(ctx.home.ledger_file, actor=actor, action="exception_approved", subject=core["exception_id"],
                 detail={"sha256": core["sha256"], "method": core["method"], "signer": core.get("signer")})  # fmt: skip
    return {**core, "applied": enforce(ctx, actor)}


def revoke(ctx: Any, exception_id: str, reason: str, actor: str) -> dict[str, Any]:
    """End an exception now: its findings reopen. Narrows what is hidden, so no approval is needed."""
    current = status(ctx, exception_id)
    if current["state"] in ("revoked", "expired"):
        raise ExceptionError(f"exception {exception_id} is already {current['state']}")
    record = {"exception_id": exception_id, "sha256": current["sha256"], "by": actor, "at": ctx.now().isoformat(),
              "reason": _text(reason, "reason")}  # fmt: skip
    _write_once(_dir(ctx.home, exception_id) / "revocation.json", canonical(record))
    append_entry(ctx.home.ledger_file, actor=actor, action="exception_revoked", subject=exception_id,
                 detail={"sha256": current["sha256"], "reason": record["reason"]})  # fmt: skip
    return {**record, "applied": enforce(ctx, actor)}


def exception_ids(home: Any) -> list[str]:
    folder = _folder(home)
    if not folder.is_dir():
        return []
    return sorted((p.name for p in folder.iterdir() if EXCEPTION_ID.fullmatch(p.name)), reverse=True)


def in_force(ctx: Any) -> list[dict[str, Any]]:
    """The store rules of every approved exception that is neither expired, revoked nor tampered."""
    from src.posture.findings.store import ts

    rules, tenant = [], _tenant(ctx)
    for exception_id in exception_ids(ctx.home):
        try:
            current = status(ctx, exception_id)
        except PostureError:
            continue  # unreadable: applies nothing
        record = current["record"]
        if current["state"] != "approved" or record.get("tenant") != tenant:
            continue
        until = ts(datetime.fromisoformat(record["until"]))
        rules += [
            {**rule, "exception_id": exception_id, "kind": record["kind"], "until": until} for rule in record["rules"]
        ]
    return rules


def enforce(ctx: Any, actor: str = "posture", *, force: bool = True) -> dict[str, Any]:
    """Set every finding's state from the exceptions in force now; then record expiries once.
    Without `force`, nothing is done when the store already holds exactly the rules in force (an
    ended, revoked or deleted exception, or a store restored from a backup, makes them differ)."""
    from src.posture.findings.store import FindingsStore

    store = FindingsStore(ctx.home.findings_db)
    rules = in_force(ctx)
    if not store.exists():
        return {"rules": len(rules), "excepted": 0, "reopened": 0}
    tenant = _tenant(ctx)
    if not force and store.exception_rules(tenant) == rule_rows(rules):
        return {"rules": len(rules), "excepted": 0, "reopened": 0, "skipped": True}
    applied = store.apply_exceptions(tenant, rules, ctx.now())
    _record_expiries(ctx, actor)  # after the findings reopened: a ledger failure cannot keep them hidden
    return {k: applied[k] for k in ("rules", "excepted", "reopened")} | {
        "reopened_fingerprints": applied["reopened_fingerprints"][:100]}  # fmt: skip


def rule_rows(rules: list[dict[str, Any]]) -> list[tuple]:
    """Rules as the store keeps them, in a fixed order: what `enforce` compares."""
    rows = [(r["exception_id"], r["kind"], r["until"], r.get("fingerprint"), r.get("issue_id"),
             (r.get("host") or None) and str(r["host"]).lower(), r.get("package_name"), r.get("package_type"),
             r.get("package_version")) for r in rules]  # fmt: skip
    return sorted(rows, key=none_safe)


def none_safe(row: tuple) -> tuple:
    """A sort key for rows mixing None and text in a column: None sorts first, never compared to text."""
    return tuple((value is not None, "" if value is None else str(value)) for value in row)


def _record_expiries(ctx: Any, actor: str) -> None:
    for exception_id in exception_ids(ctx.home):
        try:
            current = status(ctx, exception_id)
            ledger = _ledger(ctx.home, exception_id)
            if current["state"] == "expired" and "exception_approved" in ledger and "exception_expired" not in ledger:
                append_entry(ctx.home.ledger_file, actor=actor, action="exception_expired", subject=exception_id,
                             detail={"sha256": current["sha256"], "until": current["record"]["until"]})  # fmt: skip
        except (PostureError, OSError):
            continue


def enforce_quietly(ctx: Any) -> None:
    """Before and after commands, tool calls and jobs: expiries take effect without anyone asking.
    When nothing changed this reads the ledger (once per change to it) and the store's rules;
    never fails."""
    try:
        enforce(ctx, force=False)
    except Exception:  # noqa: BLE001, S110 - best effort; the next command, call or job tries again
        pass


def listing(ctx: Any) -> dict[str, Any]:
    from src.posture.findings.store import FindingsStore

    store = FindingsStore(ctx.home.findings_db)
    counts = store.exception_counts(_tenant(ctx)) if store.exists() else {}
    rows: list[dict[str, Any]] = []
    for exception_id in exception_ids(ctx.home):
        try:
            current = status(ctx, exception_id)
        except PostureError as exc:
            rows.append({"exception_id": exception_id, "state": "unreadable", "problem": str(exc)})
            continue
        record = current["record"]
        rows.append({"exception_id": exception_id, "state": current["state"], "kind": record["kind"],
                     "until": record["until"], "owner": record["owner"], "requested_by": record["requested_by"],
                     "approver": (current["approval"] or {}).get("signer") or (current["approval"] or {}).get("approver"),
                     "rules": len(record["rules"]), "findings": counts.get(exception_id, 0),
                     **({"problem": current["problem"]} if current["problem"] else {})})  # fmt: skip
    return {"exceptions": rows}


def show(ctx: Any, exception_id: str) -> dict[str, Any]:
    current = status(ctx, exception_id)
    record = current["record"]
    return {**_summary(record, current["sha256"]), "state": current["state"], "approval": current["approval"],
            "revocation": current["revocation"], "problem": current["problem"],
            "matches_now": _matching(ctx, record["tenant"], record["rules"])}  # fmt: skip

"""Append-only, hash-chained activity ledger (plan §15.3). A local file in P1; the ES index comes later.

Each line is canonical JSON carrying `prev_sha256` and its own `sha256`, so edits and reordering
break the chain. A head anchor (`<ledger>.head`: entry count + last hash) is rewritten on every
append, so truncating the tail or deleting the ledger is detected too.

Limit (documented): anyone who can write the posture home can rewrite the ledger *and* its anchor.
Off-host anchoring (the activity index) is what makes it tamper-evident against such a writer.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

from src.posture.errors import LedgerError
from src.posture.home import ensure_private_dir

GENESIS = "0" * 64
PRIVATE_FILE_MODE = 0o600
SCOPE_IMPORTED = "scope_imported"  # action recorded for every scope installation


@dataclass(frozen=True)
class LedgerEntry:
    ts: str
    actor: str
    action: str
    subject: str
    detail: Mapping[str, Any]
    prev_sha256: str
    sha256: str


@dataclass(frozen=True)
class LedgerVerification:
    ok: bool
    entries: int
    first_bad_line: int | None = None
    error: str | None = None


def _canonical(body: Mapping[str, Any]) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def _digest(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical(body)).hexdigest()


def head_path(path: Path) -> Path:
    return path.with_name(path.name + ".head")


def _parse(raw: bytes) -> tuple[dict[str, Any], ...]:
    """Parse and verify the hash chain; raise LedgerError naming the first bad line."""
    previous, records = GENESIS, []
    for number, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)  # ValueError covers both bad JSON and bad UTF-8
            claimed = record["sha256"]
            body = {key: value for key, value in record.items() if key != "sha256"}
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise LedgerError(f"ledger damaged at line {number}: unparseable entry", line=number) from exc
        if body.get("prev_sha256") != previous or _digest(body) != claimed:
            raise LedgerError(f"ledger damaged at line {number}: hash chain broken", line=number)
        previous = claimed
        records.append(record)
    return tuple(records)


def _split(raw: bytes) -> tuple[bytes, bytes]:
    """(complete lines, torn tail). Every entry ends with a newline, so bytes after the last one
    are an append that was killed mid-write."""
    cut = raw.rfind(b"\n") + 1
    return raw[:cut], raw[cut:]


def _check_head(path: Path, records: tuple[dict[str, Any], ...], torn: bytes = b"") -> bool:
    """Verify the head anchor; True if it lags the chain by one entry (an append killed between
    writing its entry and the anchor), which the next locked append repairs.

    The anchor is written before the first entry and after every other, so a missing anchor or
    one more than one entry behind is never a crash: it is reported as damage."""
    head = head_path(path)
    if not head.exists():
        if records or torn:
            raise LedgerError("ledger head anchor missing: the ledger may have been replaced")
        return False
    try:
        anchor = json.loads(head.read_bytes())
        count, last = int(anchor["entries"]), str(anchor["sha256"])
    except (ValueError, KeyError, TypeError, OSError) as exc:
        raise LedgerError("ledger head anchor unreadable") from exc
    if count > len(records):
        raise LedgerError(f"ledger has {len(records)} entries but its head anchor records {count}: truncated")
    if count < len(records) - 1 or (count == len(records) - 1 and torn):
        raise LedgerError(f"ledger has {len(records)} entries, {len(records) - count} more than its head anchor")
    if last != (records[count - 1]["sha256"] if count else GENESIS):
        raise LedgerError("ledger head anchor does not match the chain: rewritten")
    return count == len(records) - 1


def read_entries(path: Path) -> tuple[dict[str, Any], ...]:
    """All entries, after verifying the chain and the head anchor (LedgerError if damaged). An
    append killed mid-way (a torn last line, or an entry the anchor does not count yet) is not
    damage; the next locked append repairs it."""
    complete, torn = _split(path.read_bytes()) if path.exists() else (b"", b"")
    records = _parse(complete)
    _check_head(path, records, torn)
    return records


def last_detail(records: tuple[dict[str, Any], ...], action: str) -> Mapping[str, Any] | None:
    """Detail of the most recent entry with `action`, if any."""
    return next((r.get("detail") or {} for r in reversed(records) if r.get("action") == action), None)


def recorded_scope_sha(records: tuple[dict[str, Any], ...]) -> str | None:
    """sha256 of the most recently recorded scope import, if any."""
    detail = last_detail(records, SCOPE_IMPORTED)
    return None if detail is None else detail.get("sha256")


def verify_ledger(path: Path) -> LedgerVerification:
    try:
        records = read_entries(path)
    except LedgerError as exc:
        return LedgerVerification(ok=False, entries=0, first_bad_line=exc.line, error=str(exc))
    except OSError as exc:
        return LedgerVerification(ok=False, entries=0, error=f"cannot read ledger ({exc.strerror})")
    return LedgerVerification(ok=True, entries=len(records))


def _write_head(path: Path, count: int, last: str) -> None:
    target = head_path(path)
    fd, temp_name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), PRIVATE_FILE_MODE)
            handle.write(json.dumps({"entries": count, "sha256": last}).encode())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise


class LockedLedger:
    """The ledger under an exclusive lock: read, decide and append without a race."""

    def __init__(self, path: Path, handle: BinaryIO) -> None:
        self._path = path
        self._handle = handle

    def entries(self) -> tuple[dict[str, Any], ...]:
        """Verified entries. Under the lock, an interrupted append is repaired: a torn last line
        is cut off and a lagging anchor is brought up to date."""
        self._handle.seek(0)
        complete, torn = _split(self._handle.read())
        records = _parse(complete)
        lagging = _check_head(self._path, records, torn)
        if torn:
            os.ftruncate(self._handle.fileno(), len(complete))
            os.fsync(self._handle.fileno())
        if lagging:
            _write_head(self._path, len(records), records[-1]["sha256"])
        return records

    def append(self, *, actor: str, action: str, subject: str, detail: Mapping[str, Any]) -> LedgerEntry:
        records = self.entries()  # never extend a damaged chain
        if not records and not head_path(self._path).exists():
            _write_head(self._path, 0, GENESIS)  # anchor first: a crash mid-way through is recognisable
        body = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "action": action,
            "subject": subject,
            "detail": dict(detail),
            "prev_sha256": records[-1]["sha256"] if records else GENESIS,
        }
        digest = _digest(body)
        self._handle.write(_canonical({**body, "sha256": digest}) + b"\n")
        self._handle.flush()
        os.fsync(self._handle.fileno())
        _write_head(self._path, len(records) + 1, digest)
        return LedgerEntry(**body, sha256=digest)


@contextmanager
def locked_ledger(path: Path) -> Iterator[LockedLedger]:
    ensure_private_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, PRIVATE_FILE_MODE)
    with os.fdopen(fd, "r+b") as handle:
        os.fchmod(handle.fileno(), PRIVATE_FILE_MODE)
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield LockedLedger(path, handle)
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def append_entry(path: Path, *, actor: str, action: str, subject: str, detail: Mapping[str, Any]) -> LedgerEntry:
    with locked_ledger(path) as ledger:
        return ledger.append(actor=actor, action=action, subject=subject, detail=detail)

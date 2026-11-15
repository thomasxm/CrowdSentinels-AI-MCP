"""Findings to Elasticsearch. The local store stays the source of truth.

What lands in Elasticsearch: the data stream `<prefix>-findings-<tenant>` is an append-only
history of finding states. Each sync adds one document for every finding whose state document
changed since it was last sent (state, last_seen, fixed_at, sources, ...); its ID is derived
from its content, so the same document sent twice is a 409 conflict, which counts as sent. A
finding's state at time T is its newest document by `@timestamp` (the time it entered that state),
then `posture.last_seen`. A new document is sent when anything but the "seen again" timestamps
changed (state, conflict, fix, severity, which scanners still report it, ...); a finding that is
only seen again is re-sent at most every `resend_unchanged_days`, so its `last_seen` in
Elasticsearch lags by at most that much and daily re-matching does not grow the stream daily.

What has been sent is recorded per fingerprint, per cluster and stream, in
`state/store-sync.db`, so a failed or partial send is retried by the next sync. Syncs are
serialised by a lock beside it. `findings sync --full` forgets that record and re-sends every
finding, for a cluster restored from a snapshot or a stream that was deleted. Re-sent documents
already in the current backing index conflict; ones in an older backing index (after a rollover)
are indexed again, which only duplicates history.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
from typing import Any

from src.posture.config.models import ElasticsearchStoreConfig
from src.posture.errors import StoreError
from src.posture.findings.store import FindingsStore
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.store.assets import findings_stream
from src.posture.store.client import EsClient, printable, read_api_key
from src.posture.store.probe import cluster_info

CHUNK = 500
MAX_REPORTED_ERRORS = 5
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS sent (target TEXT NOT NULL, fingerprint TEXT NOT NULL, "
    "doc_id TEXT NOT NULL, PRIMARY KEY (target, fingerprint))"
)
_ADDED_COLUMNS = (("stable", "TEXT"), ("last_seen", "TEXT"))  # slice P2.2; NULL in older records


def _digest(document: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:40]


def document_id(document: dict[str, Any]) -> str:
    return _digest(document)


def stable_digest(document: dict[str, Any]) -> str:
    """The document without what changes when a finding is merely seen again."""
    posture = {key: value for key, value in document["posture"].items() if key != "last_seen"}
    posture["sources"] = [
        {key: value for key, value in source.items() if key not in {"last_seen", "run_id"}}
        for source in posture.get("sources", [])
    ]
    timestamp = document["@timestamp"] if document["posture"].get("fixed_at") else None
    return _digest({**document, "@timestamp": timestamp, "posture": posture})


def _due(record: tuple[str | None, str | None, str | None] | None, document: dict[str, Any], every: timedelta) -> bool:
    if record is None:
        return True
    doc_id, stable, last_seen = record
    if doc_id == document_id(document):
        return False
    if stable != stable_digest(document) or not last_seen:
        return True
    try:
        seen = datetime.fromisoformat(document["posture"]["last_seen"].replace("Z", "+00:00"))
        return seen - datetime.fromisoformat(last_seen.replace("Z", "+00:00")) >= every
    except (ValueError, AttributeError, TypeError):  # unparsable or naive: send rather than guess
        return True


@contextmanager
def _sent_db(home: PostureHome) -> Iterator[sqlite3.Connection]:
    """The sent record, held under an exclusive lock for the whole sync."""
    state = ensure_private_dir(home.state_dir)
    lock = os.open(state / "store-sync.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = state / "store-sync.db"
        os.close(os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600))
        with closing(sqlite3.connect(path, timeout=30)) as db:
            db.execute(_SCHEMA)
            present = {row[1] for row in db.execute("PRAGMA table_info(sent)")}
            for name, kind in _ADDED_COLUMNS:
                if name not in present:
                    # the names are constants above
                    db.execute(f"ALTER TABLE sent ADD COLUMN {name} {kind}")  # nosemgrep
            yield db
    except sqlite3.Error as exc:
        raise StoreError(f"{state / 'store-sync.db'}: {exc}") from exc
    finally:
        os.close(lock)


def _item_outcome(item: Any, expected_id: str) -> str | None:
    """None if the item says the document is in Elasticsearch, else why not."""
    result = item.get("create") if isinstance(item, dict) else None
    if not isinstance(result, dict):
        return "malformed bulk item"
    if result.get("_id") not in (None, expected_id):
        return "bulk item does not match the request"
    status = result.get("status")
    if status in (200, 201, 409):  # 409: this exact document is already there
        return None
    error = result.get("error")
    error = error if isinstance(error, dict) else {}
    return printable(f"{error.get('type', 'error')}: {str(error.get('reason', status))[:160]}")


def _bulk(client: EsClient, stream: str, batch: list[tuple[str, str, dict[str, Any]]]) -> tuple[list[str], list[str]]:
    """(fingerprints now in Elasticsearch, error reasons) for one bulk request."""
    lines = []
    for _fingerprint, doc_id, document in batch:
        lines.append(json.dumps({"create": {"_index": stream, "_id": doc_id}}))
        lines.append(json.dumps(document, sort_keys=True))
    reply = client.request("POST", "/_bulk", ndjson=("\n".join(lines) + "\n").encode())
    if not reply.ok:
        return [], [reply.reason()]
    items = reply.body.get("items") if isinstance(reply.body, dict) else None
    if not isinstance(items, list) or len(items) != len(batch):
        return [], ["bulk reply does not match the request"]
    done, errors = [], []
    for (fingerprint, doc_id, _document), item in zip(batch, items, strict=True):
        problem = _item_outcome(item, doc_id)
        if problem is None:
            done.append(fingerprint)
        else:
            errors.append(problem)
    return done, errors


def sync_findings(
    home: PostureHome,
    config: ElasticsearchStoreConfig,
    tenant: str,
    now: datetime,
    *,
    full: bool = False,
    enrich: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Send changed findings; {status: synced|partial|failed, stream, cluster, sent, unchanged, failed, errors}."""
    client = EsClient.from_config(config, read_api_key(config.api_key_file or ""))
    stream = findings_stream(config, tenant)
    _, cluster = cluster_info(client)
    target = f"{cluster}/{stream}"
    with _sent_db(home) as db:
        if full:
            db.execute("DELETE FROM sent WHERE target = ?", (target,))
            db.commit()
        documents = FindingsStore(home.findings_db).documents(tenant) if home.findings_db.exists() else []
        documents = [enrich(doc) for doc in documents] if enrich else documents  # posture.risk (KEV, SSVC, due)
        rows = db.execute("SELECT fingerprint, doc_id, stable, last_seen FROM sent WHERE target = ?", (target,))
        known = {row[0]: (row[1], row[2], row[3]) for row in rows.fetchall()}
        every = timedelta(days=config.resend_unchanged_days)
        pending = [
            (doc["posture"]["fingerprint"], document_id(doc), doc)
            for doc in documents
            if _due(known.get(doc["posture"]["fingerprint"]), doc, every)
        ]
        sent, errors = 0, []
        for start in range(0, len(pending), CHUNK):
            batch = pending[start : start + CHUNK]
            done, failed = _bulk(client, stream, batch)
            by_fingerprint = {fingerprint: (doc_id, doc) for fingerprint, doc_id, doc in batch}
            db.executemany(
                "INSERT OR REPLACE INTO sent (target, fingerprint, doc_id, stable, last_seen) VALUES (?, ?, ?, ?, ?)",
                [
                    (
                        target,
                        fp,
                        by_fingerprint[fp][0],
                        stable_digest(by_fingerprint[fp][1]),
                        by_fingerprint[fp][1]["posture"]["last_seen"],
                    )
                    for fp in done
                ],
            )
            db.commit()
            sent += len(done)
            errors += failed
    status = "synced" if not errors else ("partial" if sent else "failed")
    return {
        "status": status,
        "stream": stream,
        "cluster": cluster,
        "sent": sent,
        "unchanged": len(documents) - len(pending),
        "failed": len(pending) - sent,
        "errors": errors[:MAX_REPORTED_ERRORS],
        "at": now.isoformat(),
    }

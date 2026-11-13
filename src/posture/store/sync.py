"""Findings to Elasticsearch (plan §8.5). The local store stays the source of truth.

What lands in Elasticsearch: the data stream `<prefix>-findings-<tenant>` is an append-only
history of finding states. Each sync adds one document for every finding whose state document
changed since it was last sent (state, last_seen, fixed_at, sources, ...); its ID is derived
from its content, so the same document sent twice is a 409 conflict, which counts as sent. A
finding's state at time T is its newest document by `@timestamp` (the time it entered that state),
then `posture.last_seen`. One document per finding per scan that re-observes it: ILM retention
bounds the growth.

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
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime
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


def document_id(document: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:40]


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
    home: PostureHome, config: ElasticsearchStoreConfig, tenant: str, now: datetime, *, full: bool = False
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
        known = dict(db.execute("SELECT fingerprint, doc_id FROM sent WHERE target = ?", (target,)).fetchall())
        current = [(doc["posture"]["fingerprint"], document_id(doc), doc) for doc in documents]
        pending = [entry for entry in current if known.get(entry[0]) != entry[1]]
        sent, errors = 0, []
        for start in range(0, len(pending), CHUNK):
            batch = pending[start : start + CHUNK]
            done, failed = _bulk(client, stream, batch)
            ids = {fingerprint: doc_id for fingerprint, doc_id, _ in batch}
            db.executemany(
                "INSERT OR REPLACE INTO sent (target, fingerprint, doc_id) VALUES (?, ?, ?)",
                [(target, fingerprint, ids[fingerprint]) for fingerprint in done],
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

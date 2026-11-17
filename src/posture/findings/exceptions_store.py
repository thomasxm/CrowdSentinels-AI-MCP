"""Exceptions in the findings store (plan §7.8, §8.3): the rules of the approved exceptions in
force, and the finding states they set.

A rule names a fingerprint, or an issue (on one host, or on every host) optionally narrowed to
one package. While a rule is in force (`until` later than now), each active finding it matches
takes its kind as its state (`accepted`, `not_affected`, `false_positive`) and records the
exception's id and end. When no rule in force matches an excepted finding any more (expired,
revoked), it is `reopened`. An excepted finding that a complete rescan no longer sees is `fixed`,
as any other (src/posture/findings/store.py `_settle`).

The rules are replaced as a whole by src/posture/exceptions.py (`replace_rules`), and re-applied
to the findings each batch touches when it is ingested.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from typing import Any

from src.posture.findings.models import ACTIVE_STATES, EXCEPTED_STATES

# schema version 2: applied on top of version 1, for a new store and an existing one alike
MIGRATION_2 = (
    "ALTER TABLE findings ADD COLUMN exception_id TEXT",
    "ALTER TABLE findings ADD COLUMN exception_until TEXT",
    """CREATE TABLE exception_rules (
        exception_id TEXT NOT NULL,
        tenant       TEXT NOT NULL,
        kind         TEXT NOT NULL,
        until        TEXT NOT NULL,
        fingerprint  TEXT,
        issue_id     TEXT,
        host         TEXT,
        package_name TEXT
    )""",
    "CREATE INDEX exception_rules_tenant ON exception_rules (tenant, until)",
)
# the rule in force that covers finding f, latest end first, as "id|kind|until" (none of them holds "|")
_RULE = (
    "SELECT r.exception_id || '|' || r.kind || '|' || r.until FROM exception_rules r "
    "WHERE r.tenant = f.tenant AND r.until > ? AND (r.fingerprint = f.fingerprint OR (r.fingerprint IS NULL "
    "AND r.issue_id = f.issue_id COLLATE NOCASE AND (r.host IS NULL OR r.host = f.host_id OR r.host = lower(f.host_name)) "
    "AND (r.package_name IS NULL OR r.package_name = f.package_name))) ORDER BY r.until DESC, r.exception_id LIMIT 1"
)
_CHUNK = 500


def replace_rules(db: sqlite3.Connection, tenant: str, rules: Iterable[dict[str, Any]]) -> int:
    """The tenant's rules become exactly `rules` ({exception_id, kind, until (fixed-width UTC
    text), fingerprint | issue_id [+ host, package_name]})."""
    db.execute("DELETE FROM exception_rules WHERE tenant = ?", (tenant,))
    rows = [(r["exception_id"], tenant, r["kind"], r["until"], r.get("fingerprint"), r.get("issue_id"),
             (r.get("host") or None) and str(r["host"]).lower(), r.get("package_name")) for r in rules]  # fmt: skip
    db.executemany("INSERT INTO exception_rules VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
    return len(rows)


def materialise(db: sqlite3.Connection, tenant: str, now: str, fingerprints: Iterable[str] | None = None) -> dict:
    """Set each active or excepted finding's state from the rules in force at `now`; with
    `fingerprints`, only those. Returns how many were excepted and reopened, and which."""
    states = (*ACTIVE_STATES, *EXCEPTED_STATES)
    marks = ", ".join("?" * len(states))
    base = f"SELECT f.fingerprint, f.state, f.exception_id, f.exception_until, ({_RULE}) AS rule FROM findings f WHERE f.tenant = ? AND f.state IN ({marks})"  # noqa: S608 - fixed text, every value a parameter
    result: dict[str, Any] = {"excepted": 0, "reopened": 0, "excepted_fingerprints": [], "reopened_fingerprints": []}
    if fingerprints is None:
        batches: Iterable[list[str] | None] = [None]
    else:
        wanted = sorted(set(fingerprints))
        batches = [wanted[i : i + _CHUNK] for i in range(0, len(wanted), _CHUNK)]
    for batch in batches:
        sql, params = base, [now, tenant, *states]
        if batch is not None:
            sql += f" AND f.fingerprint IN ({', '.join('?' * len(batch))})"
            params += batch
        for row in db.execute(sql, params).fetchall():  # nosemgrep - fixed clauses, every value a parameter
            _settle_one(db, row, result)
    return result


def _settle_one(db: sqlite3.Connection, row: sqlite3.Row, result: dict[str, Any]) -> None:
    if row["rule"]:
        exception_id, kind, until = row["rule"].split("|")
        if (row["state"], row["exception_id"], row["exception_until"]) == (kind, exception_id, until):
            return
        db.execute("UPDATE findings SET state = ?, exception_id = ?, exception_until = ? WHERE fingerprint = ?",
                   (kind, exception_id, until, row["fingerprint"]))  # fmt: skip
        if row["state"] in ACTIVE_STATES:
            result["excepted"] += 1
            result["excepted_fingerprints"].append(row["fingerprint"])
    elif row["state"] in EXCEPTED_STATES:
        db.execute("UPDATE findings SET state = 'reopened', reopen_count = reopen_count + 1 WHERE fingerprint = ?",
                   (row["fingerprint"],))  # fmt: skip
        result["reopened"] += 1
        result["reopened_fingerprints"].append(row["fingerprint"])


def counts(db: sqlite3.Connection, tenant: str) -> dict[str, int]:
    """How many findings each exception keeps excepted now."""
    marks = ", ".join("?" * len(EXCEPTED_STATES))
    rows = db.execute(  # nosemgrep - fixed text, every value a parameter
        f"SELECT exception_id, count(*) AS n FROM findings WHERE tenant = ? AND state IN ({marks}) "  # noqa: S608
        "AND exception_id IS NOT NULL GROUP BY exception_id",
        (tenant, *EXCEPTED_STATES),
    ).fetchall()
    return {row["exception_id"]: row["n"] for row in rows}

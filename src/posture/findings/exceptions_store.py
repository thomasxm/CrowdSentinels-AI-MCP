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

import json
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
# schema version 3: a rule may name the package's ecosystem (purl type) and exact version (VEX)
MIGRATION_3 = (
    "ALTER TABLE exception_rules ADD COLUMN package_type TEXT",
    "ALTER TABLE exception_rules ADD COLUMN package_version TEXT",
)
_CHUNK = 500
_COLUMNS = "fingerprint, state, exception_id, exception_until, issue_id, host_id, host_name, package_name"


def replace_rules(db: sqlite3.Connection, tenant: str, rules: Iterable[dict[str, Any]]) -> int:
    """The tenant's rules become exactly `rules` ({exception_id, kind, until (fixed-width UTC
    text), fingerprint | issue_id [+ host, package_name, package_type, package_version]})."""
    db.execute("DELETE FROM exception_rules WHERE tenant = ?", (tenant,))
    rows = [(r["exception_id"], tenant, r["kind"], r["until"], r.get("fingerprint"), r.get("issue_id"),
             (r.get("host") or None) and str(r["host"]).lower(), r.get("package_name"), r.get("package_type"),
             r.get("package_version")) for r in rules]  # fmt: skip
    db.executemany(
        "INSERT INTO exception_rules (exception_id, tenant, kind, until, fingerprint, issue_id, host, package_name, "
        "package_type, package_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    return len(rows)


def _in_force(db: sqlite3.Connection, tenant: str, now: str) -> tuple[dict[str, list], dict[str, list]]:
    by_fingerprint: dict[str, list] = {}
    by_issue: dict[str, list] = {}
    for rule in db.execute("SELECT * FROM exception_rules WHERE tenant = ? AND until > ?", (tenant, now)):
        if rule["fingerprint"]:
            by_fingerprint.setdefault(rule["fingerprint"], []).append(rule)
        elif rule["issue_id"]:
            by_issue.setdefault(rule["issue_id"].lower(), []).append(rule)
    return by_fingerprint, by_issue


def _package(db: sqlite3.Connection, fingerprint: str) -> dict[str, Any]:
    row = db.execute("SELECT observation FROM findings WHERE fingerprint = ?", (fingerprint,)).fetchone()
    return (json.loads(row["observation"]).get("package") or {}) if row else {}


def _covers(db: sqlite3.Connection, rule: sqlite3.Row, finding: sqlite3.Row) -> bool:
    if rule["host"] and rule["host"] not in (finding["host_id"], str(finding["host_name"]).lower()):
        return False
    if rule["package_name"] and rule["package_name"] != finding["package_name"]:
        return False
    if rule["package_type"] or rule["package_version"]:  # read only when a rule needs it
        package = _package(db, finding["fingerprint"])
        if rule["package_type"] and rule["package_type"] != package.get("type"):
            return False
        if rule["package_version"] and rule["package_version"] != package.get("version"):
            return False
    return True


def _rule_for(db: sqlite3.Connection, finding: sqlite3.Row, rules: tuple[dict, dict]) -> sqlite3.Row | None:
    """The rule in force covering `finding`: the latest end, then the lowest id."""
    candidates = rules[0].get(finding["fingerprint"], []) + [
        r for r in rules[1].get(str(finding["issue_id"]).lower(), []) if _covers(db, r, finding)]  # fmt: skip
    ordered = sorted(candidates, key=lambda r: r["exception_id"])  # max keeps the first: the lowest id on a tie
    return max(ordered, key=lambda r: r["until"], default=None)


def _candidates(db: sqlite3.Connection, tenant: str, rules: tuple[dict, dict], fingerprints: Iterable[str] | None):
    """The findings a sweep must look at: every excepted one, and the active ones a rule names."""
    active, excepted = ", ".join("?" * len(ACTIVE_STATES)), ", ".join("?" * len(EXCEPTED_STATES))
    if fingerprints is not None:
        wanted = sorted(set(fingerprints))
        for i in range(0, len(wanted), _CHUNK):
            chunk = wanted[i : i + _CHUNK]
            yield from db.execute(  # nosemgrep - fixed text, every value a parameter
                f"SELECT {_COLUMNS} FROM findings WHERE tenant = ? AND state IN ({active}, {excepted}) "  # noqa: S608
                f"AND fingerprint IN ({', '.join('?' * len(chunk))})",
                (tenant, *ACTIVE_STATES, *EXCEPTED_STATES, *chunk),
            ).fetchall()
        return
    yield from db.execute(  # nosemgrep - fixed text, every value a parameter
        f"SELECT {_COLUMNS} FROM findings WHERE tenant = ? AND state IN ({excepted})",
        (tenant, *EXCEPTED_STATES),  # noqa: S608
    ).fetchall()
    for keys, column in ((sorted(rules[1]), "issue_id COLLATE NOCASE"), (sorted(rules[0]), "fingerprint")):
        for i in range(0, len(keys), _CHUNK):
            chunk = keys[i : i + _CHUNK]
            yield from db.execute(  # nosemgrep - fixed text, every value a parameter
                f"SELECT {_COLUMNS} FROM findings WHERE tenant = ? AND state IN ({active}) "  # noqa: S608
                f"AND {column} IN ({', '.join('?' * len(chunk))})",
                (tenant, *ACTIVE_STATES, *chunk),
            ).fetchall()


def materialise(db: sqlite3.Connection, tenant: str, now: str, fingerprints: Iterable[str] | None = None) -> dict:
    """Set each active or excepted finding's state from the rules in force at `now`; with
    `fingerprints`, only those. Returns how many were excepted and reopened, and which."""
    rules = _in_force(db, tenant, now)
    result: dict[str, Any] = {"excepted": 0, "reopened": 0, "excepted_fingerprints": [], "reopened_fingerprints": []}
    if fingerprints is not None and not (rules[0] or rules[1]) and not _any_excepted(db, tenant):
        return result  # nothing in force and nothing excepted: an ingest has nothing to do here
    seen: set[str] = set()
    for finding in _candidates(db, tenant, rules, fingerprints):
        if finding["fingerprint"] not in seen:
            seen.add(finding["fingerprint"])
            _settle_one(db, finding, _rule_for(db, finding, rules), result)
    return result


def _any_excepted(db: sqlite3.Connection, tenant: str) -> bool:
    marks = ", ".join("?" * len(EXCEPTED_STATES))
    return db.execute(f"SELECT 1 FROM findings WHERE tenant = ? AND state IN ({marks}) LIMIT 1",  # noqa: S608 # nosemgrep
                      (tenant, *EXCEPTED_STATES)).fetchone() is not None  # fmt: skip


def _settle_one(db: sqlite3.Connection, row: sqlite3.Row, rule: sqlite3.Row | None, result: dict[str, Any]) -> None:
    if rule is not None:
        exception_id, kind, until = rule["exception_id"], rule["kind"], rule["until"]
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

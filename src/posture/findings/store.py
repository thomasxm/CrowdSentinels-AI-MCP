"""Local findings store (SQLite, `<home>/state/findings.db`, 0600) and the findings lifecycle (new, open, fixed, reopened).

Lifecycle, per finding (one fingerprint):
- first observation -> `new`; seen again in a later run -> `open`.
- Each scanner that reported it is a *source*. A complete rescan of the same host and layer by
  that scanner that no longer reports it marks that source absent. When no source is present any
  more, the finding is `fixed`. Partial scans never retire anything.
- Seen again after `fixed` -> `reopened`.
- Sources that disagree (one still reports it, another's complete rescan no longer does) set
  `conflict`; the disagreement is kept for review, never resolved silently.

Batches are idempotent: the same run and scanner with the same content is a no-op; different
content under a used run id is an error. A batch older than one already ingested for the same
host, layer and scanner is refused, so late imports cannot rewind state.
Every query uses bound parameters; column names are fixed in code.
"""

from __future__ import annotations

import errno
import heapq
import json
import os
import sqlite3
import stat
from collections.abc import Iterator, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from src.posture.errors import FindingsError
from src.posture.findings.exceptions_store import MIGRATION_2, MIGRATION_3, materialise, replace_rules
from src.posture.findings.exceptions_store import counts as exception_counts
from src.posture.findings.models import (
    ACTIVE_STATES,
    EXCEPTED_STATES,
    SEVERITY_RANK,
    Batch,
    Observation,
    fingerprint,
)
from src.posture.home import ensure_private_dir

SCHEMA_VERSION = 3  # 2: exceptions; 3: their rules name a package type and version (exceptions_store.py)
BUSY_TIMEOUT_SECONDS = 30
MAX_CLOCK_SKEW = timedelta(minutes=5)  # a batch "observed" later than now + this is refused
MAX_PAGE = 500
_SCHEMA = """
CREATE TABLE findings (
    fingerprint   TEXT PRIMARY KEY,
    tenant        TEXT NOT NULL,
    host_id       TEXT NOT NULL,
    host_name     TEXT NOT NULL,
    layer         TEXT NOT NULL,
    kind          TEXT NOT NULL,
    issue_id      TEXT NOT NULL,
    package_name  TEXT,
    severity      TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    state         TEXT NOT NULL,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    fixed_at      TEXT,
    reopen_count  INTEGER NOT NULL DEFAULT 0,
    conflict      INTEGER NOT NULL DEFAULT 0,
    observation   TEXT NOT NULL
);
CREATE INDEX findings_host ON findings (tenant, host_id, layer);
CREATE INDEX findings_state ON findings (tenant, state, severity_rank);
CREATE INDEX findings_issue ON findings (tenant, issue_id COLLATE NOCASE);
CREATE TABLE sources (
    fingerprint     TEXT NOT NULL REFERENCES findings (fingerprint) ON DELETE CASCADE,
    scanner         TEXT NOT NULL,
    scanner_version TEXT NOT NULL,
    confidence      TEXT NOT NULL,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    last_run_id     TEXT NOT NULL,
    present         INTEGER NOT NULL,
    PRIMARY KEY (fingerprint, scanner)
);
CREATE TABLE coverage (
    tenant      TEXT NOT NULL,
    host_id     TEXT NOT NULL,
    layer       TEXT NOT NULL,
    scanner     TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    run_id      TEXT NOT NULL,
    complete    INTEGER NOT NULL,
    PRIMARY KEY (tenant, host_id, layer, scanner)
);
CREATE TABLE batches (
    tenant       TEXT NOT NULL,
    run_id       TEXT NOT NULL,
    scanner      TEXT NOT NULL,
    batch_sha256 TEXT NOT NULL,
    observed_at  TEXT NOT NULL,
    ingested_at  TEXT NOT NULL,
    counts       TEXT NOT NULL,
    PRIMARY KEY (tenant, run_id, scanner)
);
"""


def ts(moment: datetime) -> str:
    """Fixed-width UTC timestamps, so text order is time order."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True)
class Filters:
    hosts: tuple[str, ...] = ()
    layers: tuple[str, ...] = ()
    states: tuple[str, ...] = ACTIVE_STATES
    severities: tuple[str, ...] = ()
    issue: str | None = None
    scanner: str | None = None
    package: str | None = None
    conflict_only: bool = False
    limit: int = 50
    offset: int = 0

    def where(self, tenant: str) -> tuple[str, list[Any]]:
        clauses, params = ["f.tenant = ?"], [tenant]

        def any_of(column: str, values: Sequence[str]) -> None:
            clauses.append(f"{column} IN ({', '.join('?' * len(values))})")
            params.extend(values)

        if self.hosts:
            lowered = [h.lower() for h in self.hosts]
            clauses.append(
                f"(f.host_id IN ({', '.join('?' * len(lowered))}) OR lower(f.host_name) IN ({', '.join('?' * len(lowered))}))"
            )
            params.extend(lowered * 2)
        if self.layers:
            any_of("f.layer", self.layers)
        if self.states:
            any_of("f.state", self.states)
        if self.severities:
            any_of("f.severity", self.severities)
        if self.issue:
            clauses.append("f.issue_id = ? COLLATE NOCASE")
            params.append(self.issue)
        if self.package:
            clauses.append("f.package_name = ?")
            params.append(self.package)
        if self.scanner:
            clauses.append("EXISTS (SELECT 1 FROM sources s WHERE s.fingerprint = f.fingerprint AND s.scanner = ?)")
            params.append(self.scanner)
        if self.conflict_only:
            clauses.append("f.conflict = 1")
        return " AND ".join(clauses), params


@dataclass(frozen=True)
class _Arrival:
    """What every finding of one batch shares: its tenant, the batch, when it was observed, and
    the host names its coverage gives."""

    tenant: str
    batch: Batch
    observed: str
    names: dict[str, str]


MAX_CHANGED = 100  # fingerprints per transition a batch reports (webhooks, the ledger); counts stay exact


@dataclass
class _Counts:
    observed: int = 0
    new: int = 0
    reopened: int = 0
    fixed: int = 0
    conflicts: int = 0
    touched: set[str] = field(default_factory=set)
    _changed: dict[str, list[tuple[int, str]]] = field(default_factory=lambda: {"new": [], "reopened": [], "fixed": []})

    def change(self, state: str, fp: str, rank: int) -> None:
        """Note `fp` (severity `rank`) as changed to `state`; the MAX_CHANGED most severe of each
        are kept (the counts are exact)."""
        kept = self._changed[state]
        if len(kept) < MAX_CHANGED:
            heapq.heappush(kept, (rank, fp))
        elif (rank, fp) > kept[0]:
            heapq.heapreplace(kept, (rank, fp))

    @property
    def changed(self) -> dict[str, list[str]]:
        """Most severe first."""
        return {state: [fp for _, fp in sorted(kept, reverse=True)] for state, kept in self._changed.items()}

    def to_dict(self) -> dict[str, int]:
        return {
            "observed": self.observed,
            "new": self.new,
            "reopened": self.reopened,
            "fixed": self.fixed,
            "conflicts": self.conflicts,
        }


def _check_private(path: Path) -> None:
    """Reads trust only a regular file owned by the posture user (not a symlink)."""
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise FindingsError(f"{path} is a symlink: refusing to read it")
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        raise FindingsError(f"{path} is not a regular file owned by the posture user")


def _create_private(path: Path) -> None:
    ensure_private_dir(path.parent)
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FindingsError(f"{path} is a symlink: refusing to use it as the findings store") from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise FindingsError(f"{path} is not a regular file owned by the posture user")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _initialise(db: sqlite3.Connection) -> None:
    """Create the schema, or bring an older one up to date, once, under a write lock
    (executescript would commit early)."""
    db.execute("PRAGMA journal_mode = WAL")
    db.execute("BEGIN IMMEDIATE")
    try:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            for statement in filter(str.strip, _SCHEMA.split(";")):
                db.execute(statement)
        if version < 2:
            for statement in MIGRATION_2:
                db.execute(statement)
        if version < 3:
            for statement in MIGRATION_3:
                db.execute(statement)
        # an int constant: PRAGMA takes no parameter
        db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")  # nosemgrep
    except BaseException:
        db.execute("ROLLBACK")
        raise
    db.execute("COMMIT")


REPORTED_BY = "reported_by"  # which scanner's view the stored observation is (not part of the batch model)
# Whose view of a finding (severity, fix state, text) is kept when several scanners report it:
# the first of these still reporting it; any other scanner (imports) ranks after them. Without a
# rule, the last batch ingested would win and a finding's severity would flip with ingest order.
SCANNER_PRECEDENCE = ("trivy", "grype")


def _parse_ts(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def _rank(scanner: str | None) -> int:
    return SCANNER_PRECEDENCE.index(scanner) if scanner in SCANNER_PRECEDENCE else len(SCANNER_PRECEDENCE)


PRECEDENCE_WINDOW = timedelta(days=14)  # a scanner not heard from for this long no longer outranks


def _outranked(db: sqlite3.Connection, fp: str, stored: str, scanner: str, observed: str) -> bool:
    """Whether the stored observation comes from a scanner that ranks above `scanner` and still
    reports the finding, recently (then it stays; `scanner`'s sighting still counts). A scanner
    that was removed or stopped running stops outranking after PRECEDENCE_WINDOW."""
    try:
        reporter = json.loads(stored).get(REPORTED_BY)
    except ValueError:
        return False
    if reporter is None or reporter == scanner or _rank(reporter) >= _rank(scanner):
        return False
    row = db.execute(
        "SELECT present, last_seen FROM sources WHERE fingerprint = ? AND scanner = ?", (fp, reporter)
    ).fetchone()
    if not (row and row["present"]):
        return False
    try:
        age = _parse_ts(observed) - _parse_ts(row["last_seen"])
    except ValueError:
        return False
    return age <= PRECEDENCE_WINDOW


class FindingsStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    # -- connections -------------------------------------------------------------------------

    def _connect(self, *, read_only: bool) -> sqlite3.Connection:
        if read_only:
            _check_private(self.path)
            db = sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True, timeout=BUSY_TIMEOUT_SECONDS)
        else:
            _create_private(self.path)
            db = sqlite3.connect(self.path, timeout=BUSY_TIMEOUT_SECONDS, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            db.close()
            raise FindingsError(f"{self.path}: schema {version} is newer than this posture ({SCHEMA_VERSION}); upgrade")
        if version == 0 and read_only:
            db.close()
            raise FindingsError(f"{self.path}: not initialised")
        if version < SCHEMA_VERSION and not read_only:
            _initialise(db)
        return db

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        try:
            with closing(self._connect(read_only=False)) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    yield db
                except BaseException:
                    if db.in_transaction:
                        db.execute("ROLLBACK")
                    raise
                db.execute("COMMIT")
        except sqlite3.Error as exc:
            raise FindingsError(f"{self.path}: findings store error ({exc})") from exc

    def exists(self) -> bool:
        return self.path.exists() or self.path.is_symlink()

    # -- ingest ------------------------------------------------------------------------------

    def ingest(self, tenant: str, batch: Batch, batch_sha256: str, now: datetime) -> dict[str, Any]:
        with self._transaction() as db:
            prior = db.execute(
                "SELECT batch_sha256, counts FROM batches WHERE tenant = ? AND run_id = ? AND scanner = ?",
                (tenant, batch.run_id, batch.scanner.name),
            ).fetchone()
            if prior is not None:
                if prior["batch_sha256"] != batch_sha256:
                    raise FindingsError(
                        f"run {batch.run_id} from {batch.scanner.name} was already imported with different content"
                    )
                return {"status": "already_ingested", "counts": json.loads(prior["counts"])}
            if batch.observed_at > now + MAX_CLOCK_SKEW:
                raise FindingsError(
                    f"batch observed_at {ts(batch.observed_at)} is in the future (now {ts(now)}): check the scanner "
                    "host's clock; a future time would block every later batch"
                )
            observed = ts(batch.observed_at)
            self._refuse_stale(db, tenant, batch, observed)
            counts = _Counts()
            unique = {fingerprint(tenant, o): o for o in reversed(batch.findings)}  # first report wins
            arrival = _Arrival(tenant, batch, observed, {c.host_id.lower(): c.host_name for c in batch.coverage})
            for fp, observation in unique.items():
                self._observe(db, arrival, fp, observation, counts)
            counts.observed = len(unique)
            self._retire_absent(db, tenant, batch, observed, set(unique), counts)
            self._settle(db, observed, counts)
            excepted = materialise(db, tenant, ts(now), counts.touched)  # rules in force cover new findings too
            for c in batch.coverage:
                db.execute(
                    "INSERT INTO coverage VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (tenant, host_id, layer, scanner) "
                    "DO UPDATE SET observed_at = excluded.observed_at, run_id = excluded.run_id, "
                    "complete = excluded.complete",
                    (tenant, c.host_id.lower(), c.layer, batch.scanner.name, observed, batch.run_id, int(c.complete)),
                )
            summary = counts.to_dict()
            db.execute(
                "INSERT INTO batches VALUES (?, ?, ?, ?, ?, ?, ?)",
                (tenant, batch.run_id, batch.scanner.name, batch_sha256, observed, ts(now), json.dumps(summary)),
            )
        return {"status": "ingested", "counts": summary, "changed": counts.changed,
                "excepted": excepted["excepted"]}  # fmt: skip

    @staticmethod
    def _refuse_stale(db: sqlite3.Connection, tenant: str, batch: Batch, observed: str) -> None:
        stale = []
        for c in batch.coverage:
            row = db.execute(
                "SELECT observed_at, run_id FROM coverage WHERE tenant = ? AND host_id = ? AND layer = ? AND scanner = ?",
                (tenant, c.host_id.lower(), c.layer, batch.scanner.name),
            ).fetchone()
            if row is not None and row["observed_at"] > observed:
                stale.append(f"{c.host_id}/{c.layer} (run {row['run_id']} at {row['observed_at']})")
        if stale:
            raise FindingsError(
                f"batch observed at {observed} is older than data already imported from {batch.scanner.name} for "
                f"{', '.join(stale[:5])}{' ...' if len(stale) > 5 else ''}: refusing to rewind"
            )

    @staticmethod
    def _observe(db: sqlite3.Connection, arrival: _Arrival, fp: str, observation: Observation, counts: _Counts) -> None:
        tenant, batch, observed, names = arrival.tenant, arrival.batch, arrival.observed, arrival.names
        host_id = observation.host_id.lower()
        document = json.dumps(
            {**observation.model_dump(mode="json", exclude_none=True), REPORTED_BY: batch.scanner.name}
        )
        row = db.execute(
            "SELECT state, last_seen, fixed_at, observation FROM findings WHERE fingerprint = ?", (fp,)
        ).fetchone()
        present = 1
        if row is None:
            db.execute(
                "INSERT INTO findings (fingerprint, tenant, host_id, host_name, layer, kind, issue_id, package_name, "
                "severity, severity_rank, state, first_seen, last_seen, observation) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?)",
                (
                    fp,
                    tenant,
                    host_id,
                    names.get(host_id) or observation.host_id,
                    observation.layer,
                    observation.kind,
                    observation.issue_id,
                    observation.package.name if observation.package else None,
                    observation.severity,
                    SEVERITY_RANK[observation.severity],
                    observed,
                    observed,
                    document,
                ),
            )
            counts.new += 1
            counts.change("new", fp, SEVERITY_RANK[observation.severity])
        elif row["state"] == "fixed" and observed < (row["fixed_at"] or ""):
            present = 0  # seen before a later complete rescan found it gone: history, not a reopen
            db.execute("UPDATE findings SET first_seen = min(first_seen, ?) WHERE fingerprint = ?", (observed, fp))
        else:
            state = row["state"]
            if state == "fixed":
                state = "reopened"
                counts.reopened += 1
                counts.change("reopened", fp, SEVERITY_RANK[observation.severity])
            elif state == "new" and observed > row["last_seen"]:
                state = "open"
            if observed >= row["last_seen"] and _outranked(db, fp, row["observation"], batch.scanner.name, observed):
                db.execute(
                    "UPDATE findings SET state = ?, last_seen = ?, host_name = ?, fixed_at = NULL, "
                    "reopen_count = reopen_count + ? WHERE fingerprint = ?",
                    (state, observed, names.get(host_id) or observation.host_id, int(row["state"] == "fixed"), fp),
                )
            elif observed >= row["last_seen"]:
                db.execute(
                    "UPDATE findings SET state = ?, last_seen = ?, host_name = ?, severity = ?, severity_rank = ?, "
                    "observation = ?, fixed_at = NULL, reopen_count = reopen_count + ? WHERE fingerprint = ?",
                    (
                        state,
                        observed,
                        names.get(host_id) or observation.host_id,
                        observation.severity,
                        SEVERITY_RANK[observation.severity],
                        document,
                        int(row["state"] == "fixed"),
                        fp,
                    ),
                )
            else:
                db.execute(
                    "UPDATE findings SET state = ?, fixed_at = NULL, reopen_count = reopen_count + ?, "
                    "first_seen = min(first_seen, ?) WHERE fingerprint = ?",
                    (state, int(row["state"] == "fixed"), observed, fp),
                )
        db.execute(
            "INSERT INTO sources VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (fingerprint, scanner) DO UPDATE SET "
            "scanner_version = excluded.scanner_version, confidence = excluded.confidence, "
            "last_seen = max(sources.last_seen, excluded.last_seen), "
            "first_seen = min(sources.first_seen, excluded.first_seen), "
            "last_run_id = excluded.last_run_id, present = excluded.present",
            (
                fp,
                batch.scanner.name,
                batch.scanner.version,
                observation.confidence,
                observed,
                observed,
                batch.run_id,
                present,
            ),
        )
        counts.touched.add(fp)

    @staticmethod
    def _retire_absent(
        db: sqlite3.Connection, tenant: str, batch: Batch, observed: str, reported: set[str], counts: _Counts
    ) -> None:
        for c in batch.coverage:
            if not c.complete:
                continue
            rows = db.execute(
                "SELECT s.fingerprint FROM sources s JOIN findings f ON f.fingerprint = s.fingerprint "
                "WHERE f.tenant = ? AND f.host_id = ? AND f.layer = ? AND s.scanner = ? AND s.present = 1 "
                "AND s.last_seen <= ?",
                (tenant, c.host_id.lower(), c.layer, batch.scanner.name, observed),
            ).fetchall()
            for row in rows:
                if row["fingerprint"] in reported:
                    continue
                db.execute(
                    "UPDATE sources SET present = 0, last_run_id = ? WHERE fingerprint = ? AND scanner = ?",
                    (batch.run_id, row["fingerprint"], batch.scanner.name),
                )
                counts.touched.add(row["fingerprint"])

    @staticmethod
    def _settle(db: sqlite3.Connection, observed: str, counts: _Counts) -> None:
        """Derive fixed and conflict from the sources of every finding this batch touched."""
        for fp in counts.touched:
            row = db.execute(
                "SELECT f.state, f.severity_rank, sum(s.present) AS present, count(*) - sum(s.present) AS absent "
                "FROM findings f JOIN sources s ON s.fingerprint = f.fingerprint WHERE f.fingerprint = ?",
                (fp,),
            ).fetchone()
            conflict = int(bool(row["present"]) and bool(row["absent"]))
            if not row["present"] and row["state"] in (*ACTIVE_STATES, *EXCEPTED_STATES):
                db.execute(
                    "UPDATE findings SET state = 'fixed', fixed_at = ?, conflict = 0 WHERE fingerprint = ?",
                    (observed, fp),
                )
                counts.fixed += 1
                counts.change("fixed", fp, int(row["severity_rank"]))
                continue
            db.execute("UPDATE findings SET conflict = ? WHERE fingerprint = ?", (conflict, fp))
            counts.conflicts += conflict

    # -- read --------------------------------------------------------------------------------

    @contextmanager
    def _reader(self) -> Iterator[sqlite3.Connection]:
        try:
            with closing(self._connect(read_only=True)) as db:
                yield db
        except sqlite3.Error as exc:
            raise FindingsError(f"{self.path}: findings store error ({exc})") from exc

    def query(self, tenant: str, filters: Filters) -> dict[str, Any]:
        where, params = filters.where(tenant)
        limit = max(1, min(filters.limit, MAX_PAGE))
        offset = max(0, filters.offset)
        with self._reader() as db:
            # Filters.where builds fixed column clauses with ? placeholders: every value is a parameter
            # nosemgrep
            total = db.execute(f"SELECT count(*) FROM findings f WHERE {where}", params).fetchone()[0]  # noqa: S608
            grouped = db.execute(  # nosemgrep
                f"SELECT f.state, f.severity, count(*) AS n FROM findings f WHERE {where} GROUP BY f.state, f.severity",  # noqa: S608
                params,
            ).fetchall()
            rows = db.execute(
                f"SELECT f.* FROM findings f WHERE {where} "  # noqa: S608
                "ORDER BY f.severity_rank DESC, f.last_seen DESC, f.fingerprint LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            findings = [to_ecs(row, self._sources(db, row["fingerprint"])) for row in rows]
        by_state: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        for row in grouped:
            by_state[row["state"]] = by_state.get(row["state"], 0) + row["n"]
            by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + row["n"]
        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "returned": len(findings),
            "counts": {"by_state": by_state, "by_severity": by_severity},
            "findings": findings,
        }

    def get(self, tenant: str, prefix: str) -> dict[str, Any]:
        with self._reader() as db:
            rows = db.execute(
                "SELECT * FROM findings WHERE tenant = ? AND fingerprint >= ? AND fingerprint < ? LIMIT 2",
                (tenant, prefix, prefix + "g"),  # hex prefixes only: 'g' sorts after every hex digit
            ).fetchall()
            if not rows:
                raise FindingsError(f"no finding with fingerprint {prefix}")
            if len(rows) > 1:
                raise FindingsError(f"fingerprint prefix {prefix} is ambiguous; give more characters")
            return to_ecs(rows[0], self._sources(db, rows[0]["fingerprint"]))

    def coverage(self, tenant: str, host: str) -> list[dict[str, Any]]:
        """When each layer of `host` (id or name) was last scanned, by which scanner, and whether
        that scan could claim complete coverage."""
        with self._reader() as db:
            rows = db.execute(
                "SELECT layer, scanner, observed_at, complete FROM coverage WHERE tenant = ? AND (host_id = ? OR "
                "host_id IN (SELECT DISTINCT host_id FROM findings WHERE tenant = ? AND host_name = ? COLLATE NOCASE)) "
                "ORDER BY layer, scanner",
                (tenant, host.lower(), tenant, host),
            ).fetchall()
            return [{"layer": r["layer"], "scanner": r["scanner"], "observed_at": r["observed_at"],
                     "complete": bool(r["complete"])} for r in rows]  # fmt: skip

    def count_matching(self, tenant: str, filters: Filters) -> int:
        where, params = filters.where(tenant)
        with self._reader() as db:  # Filters.where: fixed clauses and columns, every value a parameter
            return int(db.execute(f"SELECT count(*) FROM findings f WHERE {where}", params).fetchone()[0])  # noqa: S608 # nosemgrep

    def iter_matching(self, tenant: str, filters: Filters, cap: int, batch: int = 500) -> Iterator[dict[str, Any]]:
        """Every finding `filters` select (no paging), most severe first, at most `cap`, read a
        batch at a time: an export of many findings never holds them all."""
        where, params = filters.where(tenant)
        with self._reader() as db:
            cursor = db.execute(  # nosemgrep - Filters.where: fixed clauses, every value a parameter
                f"SELECT f.* FROM findings f WHERE {where} "  # noqa: S608
                "ORDER BY f.severity_rank DESC, f.last_seen DESC, f.fingerprint LIMIT ?",
                [*params, cap],
            )
            while rows := cursor.fetchmany(batch):
                yield from (to_ecs(row, self._sources(db, row["fingerprint"])) for row in rows)

    def documents(self, tenant: str) -> list[dict[str, Any]]:
        """Every finding of `tenant` as its ECS document, in fingerprint order (the store export)."""
        with self._reader() as db:
            rows = db.execute("SELECT * FROM findings WHERE tenant = ? ORDER BY fingerprint", (tenant,)).fetchall()
            return [to_ecs(row, self._sources(db, row["fingerprint"])) for row in rows]

    @staticmethod
    def _sources(db: sqlite3.Connection, fp: str) -> list[dict[str, Any]]:
        rows = db.execute("SELECT * FROM sources WHERE fingerprint = ? ORDER BY scanner", (fp,)).fetchall()
        return [
            {
                "scanner": r["scanner"],
                "version": r["scanner_version"],
                "run_id": r["last_run_id"],
                "confidence": r["confidence"],
                "present": bool(r["present"]),
                "first_seen": r["first_seen"],
                "last_seen": r["last_seen"],
            }
            for r in rows
        ]

    def apply_exceptions(self, tenant: str, rules: list[dict[str, Any]], now: datetime) -> dict[str, Any]:
        """Replace the tenant's exception rules and set every finding's state from them."""
        with self._transaction() as db:
            replace_rules(db, tenant, rules)
            result = materialise(db, tenant, ts(now))
            return {**result, "rules": len(rules), "by_exception": exception_counts(db, tenant)}

    def exception_rules(self, tenant: str) -> list[tuple]:
        """The tenant's exception rules as stored, sorted (src/posture/exceptions.py compares them)."""
        with self._reader() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
                return [("not upgraded",)]  # never equal to real rules: the writer upgrades and applies
            rows = db.execute(
                "SELECT exception_id, kind, until, fingerprint, issue_id, host, package_name, package_type, "
                "package_version FROM exception_rules WHERE tenant = ?",
                (tenant,),
            ).fetchall()
            from src.posture.exceptions import none_safe

            return sorted((tuple(row) for row in rows), key=none_safe)

    def exception_counts(self, tenant: str) -> dict[str, int]:
        with self._reader() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] < 2:
                return {}
            return exception_counts(db, tenant)

    def stats(self) -> dict[str, Any]:
        with self._reader() as db:
            check = db.execute("PRAGMA quick_check").fetchone()[0]
            total = db.execute("SELECT count(*) FROM findings").fetchone()[0]
            # only ? placeholders are joined in: the states are parameters
            active = db.execute(  # nosemgrep
                f"SELECT count(*) FROM findings WHERE state IN ({', '.join('?' * len(ACTIVE_STATES))})",  # noqa: S608
                ACTIVE_STATES,
            ).fetchone()[0]
            batches = db.execute("SELECT count(*) FROM batches").fetchone()[0]
        return {"integrity": check, "findings": total, "active": active, "batches": batches}


def _exception(row: sqlite3.Row) -> dict[str, Any]:
    """posture.exception_id / exception_until / vex_status for an excepted finding (schema 2)."""
    if "exception_id" not in row.keys() or row["state"] not in EXCEPTED_STATES or not row["exception_id"]:
        return {}
    found = {"exception_id": row["exception_id"], "exception_until": row["exception_until"]}
    return found | ({"vex_status": "not_affected"} if row["state"] == "not_affected" else {})


def to_ecs(row: sqlite3.Row, sources: list[dict[str, Any]]) -> dict[str, Any]:
    """ECS-first document. Free text goes under `posture.untrusted`."""
    observation = json.loads(row["observation"])
    vulnerability, rule = observation.get("vulnerability"), observation.get("rule")
    untrusted = {
        key: value
        for key, value in (
            ("title", observation.get("title")),
            ("description", (vulnerability or {}).get("description")),
            ("advice", observation.get("advice")),
        )
        if value
    }
    posture: dict[str, Any] = {
        "fingerprint": row["fingerprint"],
        "layer": row["layer"],
        "state": row["state"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "fixed_at": row["fixed_at"],
        "reopen_count": row["reopen_count"],
        "conflict": bool(row["conflict"]),
        **_exception(row),
        "control_refs": observation.get("control_refs", []),
        "sources": sources,
        **({"check_id": rule["id"]} if rule else {}),
        **({"fix": observation["fix"]} if observation.get("fix") else {}),
        **({"untrusted": untrusted} if untrusted else {}),
    }
    document: dict[str, Any] = {
        "@timestamp": row["fixed_at"] or row["last_seen"],  # when the finding entered its current state
        "event": {"kind": "state", "category": [row["kind"]], "type": ["info"]},
        "host": {"id": row["host_id"], "name": row["host_name"]},
        "labels": {"tenant": row["tenant"]},
        "posture": posture,
    }
    if observation.get("package"):
        document["package"] = observation["package"]
    if vulnerability:
        score = {
            k: v
            for k, v in (("base", vulnerability.get("score_base")), ("version", vulnerability.get("score_version")))
            if v is not None
        }
        document["vulnerability"] = {
            "id": vulnerability["id"],
            "severity": vulnerability.get("severity", "unknown"),
            **({"score": score} if score else {}),
            **{k: vulnerability[k] for k in ("classification", "reference") if vulnerability.get(k)},
        }
    if rule:
        document["rule"] = {k: rule[k] for k in ("id", "name", "ruleset", "reference") if rule.get(k)}
        document["rule"]["severity"] = rule.get("severity", "unknown")
    return document

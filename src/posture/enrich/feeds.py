"""Prioritisation feeds: CISA KEV, FIRST EPSS, CISA Vulnrichment (SSVC points).

Each feed is downloaded (from `data_sources.feeds.<feed>.url`, a mirror when set) with the
hardened downloader (size and time capped), validated, and compiled into its own SQLite file
`cache/feeds/<feed>.db`, replaced atomically: a failed refresh leaves the previous one, and one
feed failing never touches another. Vulnrichment is read as a stream from its tarball (never
extracted): only the CISA ADP container's SSVC decision points are kept.

The data is external and untrusted: identifiers must look like CVE ids, numbers must be in range,
text is truncated, and a feed that parses to nothing is refused rather than installed.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import os
import re
import sqlite3
import tarfile
import tempfile
import zlib
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from src.posture.config.models import FeedsConfig
from src.posture.enrich import msrc, vuxml
from src.posture.errors import PostureError
from src.posture.home import PostureHome, ensure_private_dir
from src.shared.download import DownloadError, download

FEEDS = ("kev", "epss", "vulnrichment", "endoflife", "msrc", "vuxml")
OPT_IN = ("msrc", "vuxml")  # fetched once on purpose (`data refresh --feed`), then kept fresh
MAX_BYTES = {
    "kev": 64 << 20,
    "epss": 128 << 20,
    "vulnrichment": 1 << 30,
    "endoflife": 4 << 20,
    "msrc": msrc.DOCUMENT_MAX_BYTES,
    "vuxml": vuxml.COMPRESSED_MAX_BYTES,
}  # endoflife: per product; msrc: per monthly document
TIMEOUTS = {"kev": 300, "epss": 600, "vulnrichment": 1800, "endoflife": 60, "msrc": 600, "vuxml": 300}
# endoflife.date products posture maps host OSes to (src/posture/lifecycle.py)
EOL_PRODUCTS = (
    "debian",
    "ubuntu",
    "rocky-linux",
    "almalinux",
    "rhel",
    "centos",
    "centos-stream",
    "oracle-linux",
    "alpine-linux",
    "amazon-linux",
    "fedora",
    "sles",
    "opensuse",
    "freebsd",
)
_CYCLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")
MAX_MEMBER_BYTES = 4 << 20  # one Vulnrichment record
# The downloader caps what is fetched (compressed); these cap what it expands to, so a hostile
# mirror's decompression bomb fails the refresh instead of exhausting memory. Real sizes
# (2026-11): KEV 1.8k entries, EPSS 406k rows / 12 MB, Vulnrichment 220k records / ~1.5 GB.
MAX_ROWS = {"kev": 100_000, "epss": 3_000_000, "vulnrichment": 3_000_000, "endoflife": 20_000, "msrc": 5_000_000,
            "vuxml": 1_000_000}  # fmt: skip
MAX_CYCLES = 1_000  # per endoflife product: Ubuntu, the longest, has fewer than 50
MAX_EXPANDED_BYTES = {"epss": 512 << 20, "vulnrichment": 16 << 30}
CLOCK_SKEW = timedelta(minutes=10)
_CVE = re.compile(r"CVE-\d{4}-\d{4,9}")
_SSVC_VALUES = {
    "exploitation": {"none", "poc", "active"},
    "automatable": {"yes", "no"},
    "technical_impact": {"partial", "total"},
}
_SCHEMAS = {
    "msrc": msrc.SCHEMA,
    "vuxml": vuxml.SCHEMA,
    "endoflife": "CREATE TABLE data (product TEXT, cycle TEXT, support TEXT, eol TEXT, extended TEXT, latest TEXT, "
    "PRIMARY KEY (product, cycle))",
    "kev": "CREATE TABLE data (cve TEXT PRIMARY KEY, date_added TEXT, due_date TEXT, ransomware INTEGER, "
    "vendor TEXT, product TEXT)",
    "epss": "CREATE TABLE data (cve TEXT PRIMARY KEY, score REAL, percentile REAL)",
    "vulnrichment": "CREATE TABLE data (cve TEXT PRIMARY KEY, exploitation TEXT, automatable TEXT, "
    "technical_impact TEXT, assessed_at TEXT)",
}


SHRINK_LIMIT = 0.9  # a feed that lost more than a tenth of its records is refused (KEV rarely loses any)
UPSTREAM_GRACE = timedelta(days=21)  # fetched-recently keeps a feed fresh at most this long past its max_age
# (since 2023 CISA went up to 18 days without a KEV addition: KEV allows 23 days)


class FeedError(PostureError, RuntimeError):
    """A feed could not be downloaded or is not what it should be (`refreshed`: the ones that were)."""

    def __init__(self, message: str, refreshed: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.refreshed = refreshed


@dataclass(frozen=True)
class FeedStatus:
    feed: str
    built: datetime | None  # when the data itself was published (KEV release, EPSS score date)
    max_age: timedelta
    records: int = 0
    sha256: str = ""
    detail: str = ""
    fetched: datetime | None = None  # when posture last downloaded it (the newest the publisher offered)

    def fresh(self, now: datetime) -> bool:
        """Fresh when the data is recent, or when posture fetched the publisher's newest within
        max_age: CISA can go days without a new KEV release, and holding its latest catalog is
        current. Bounded: a mirror that stopped syncing (re-serving the same data) goes stale
        UPSTREAM_GRACE past max_age, whatever the feed (KEV 23 days, vuxml 28, msrc 56)."""
        if self.built is None or self.built > now + CLOCK_SKEW:
            return False
        if now - self.built <= self.max_age:
            return True
        checked_recently = (
            self.fetched is not None and self.fetched <= now + CLOCK_SKEW and now - self.fetched <= self.max_age
        )
        return checked_recently and now - self.built <= self.max_age + UPSTREAM_GRACE

    def to_dict(self, now: datetime) -> dict[str, Any]:
        age = (now - self.built).total_seconds() / 3600 if self.built else None
        detail = self.detail
        if self.built is not None and self.built > now + CLOCK_SKEW:
            detail = "published in the future: the controller clock or the feed is wrong"
        return {
            "db": self.feed,
            "built": self.built.isoformat() if self.built else None,
            "age_hours": round(age, 1) if age is not None else None,
            "max_age_hours": self.max_age.total_seconds() / 3600,
            "fresh": self.fresh(now),
            "records": self.records,
            "detail": detail,
        }


def feed_dir(home: PostureHome) -> Path:
    return home.root / "cache" / "feeds"


def db_path(home: PostureHome, feed: str) -> Path:
    return feed_dir(home) / f"{feed}.db"


def _text(value: Any, limit: int = 128) -> str:
    return " ".join(str(value or "").split())[:limit]


def _date(value: Any) -> str | None:
    text = str(value or "")
    try:
        return datetime.strptime(text, "%Y-%m-%d").date().isoformat()
    except ValueError:
        return None


def _utc(value: Any) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _check_rows(rows: list, feed: str) -> None:
    if len(rows) > MAX_ROWS[feed]:
        raise FeedError(f"{feed}: more than {MAX_ROWS[feed]} records; not the real feed")


MAX_LINE = 1 << 16  # an EPSS row is ~40 characters


def _capped_lines(handle: Any, limit: int, feed: str) -> Iterator[str]:
    """Lines of at most MAX_LINE characters, at most `limit` in all (never one unbounded read)."""
    seen = 0
    while line := handle.readline(MAX_LINE + 1):
        seen += len(line)
        if seen > limit:
            raise FeedError(f"{feed}: expands beyond {limit} bytes")
        if len(line) > MAX_LINE:
            raise FeedError(f"{feed}: a line longer than {MAX_LINE} characters")
        yield line


def parse_kev(path: Path) -> tuple[datetime | None, list[tuple]]:
    document = json.loads(path.read_bytes())
    entries = document.get("vulnerabilities") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise FeedError("kev: no vulnerabilities list")
    rows = []
    for entry in entries:
        cve = str(entry.get("cveID", "")) if isinstance(entry, dict) else ""
        if not _CVE.fullmatch(cve):
            continue
        ransomware = str(entry.get("knownRansomwareCampaignUse", "")).strip().lower() == "known"
        product = (_text(entry.get("vendorProject")), _text(entry.get("product")))
        rows.append((cve, _date(entry.get("dateAdded")), _date(entry.get("dueDate")), int(ransomware), *product))
        _check_rows(rows, "kev")
    return _utc(document.get("dateReleased")), rows


def parse_epss(path: Path) -> tuple[datetime | None, list[tuple]]:
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
        header = handle.readline()
        built = None
        for part in header.lstrip("#").strip().split(","):
            key, _, value = part.partition(":")
            if key.strip() == "score_date":
                built = _utc(value.strip())
        rows = []
        for record in csv.DictReader(_capped_lines(handle, MAX_EXPANDED_BYTES["epss"], "epss")):
            cve = str(record.get("cve", ""))
            try:
                score, percentile = float(record["epss"]), float(record["percentile"])
            except (KeyError, TypeError, ValueError):
                continue
            if _CVE.fullmatch(cve) and 0 <= score <= 1 and 0 <= percentile <= 1:
                rows.append((cve, score, percentile))
                _check_rows(rows, "epss")
    return built, rows


def _ssvc(record: Any) -> tuple | None:
    containers = record.get("containers") if isinstance(record, dict) else None
    cve = str((record.get("cveMetadata") or {}).get("cveId", "")) if isinstance(record, dict) else ""
    if not isinstance(containers, dict) or not _CVE.fullmatch(cve):
        return None
    for adp in containers.get("adp") or []:
        if not isinstance(adp, dict) or (adp.get("providerMetadata") or {}).get("shortName") != "CISA-ADP":
            continue
        for metric in adp.get("metrics") or []:
            other = (metric or {}).get("other") or {} if isinstance(metric, dict) else {}
            if other.get("type") != "ssvc" or not isinstance(other.get("content"), dict):
                continue
            options = {
                k.lower().replace(" ", "_"): str(v).lower()
                for o in other["content"].get("options") or []
                if isinstance(o, dict)
                for k, v in o.items()
            }
            points = tuple(options.get(name) for name in _SSVC_VALUES)
            if all(value in _SSVC_VALUES[name] for name, value in zip(_SSVC_VALUES, points, strict=True)):
                return (cve, *points, _text(other["content"].get("timestamp"), 40) or None)
    return None


def parse_vulnrichment(path: Path) -> tuple[datetime | None, list[tuple]]:
    rows, newest, expanded = [], None, 0
    with tarfile.open(path, "r|gz") as archive:
        for member in archive:
            expanded += max(member.size, 0) + tarfile.BLOCKSIZE
            if expanded > MAX_EXPANDED_BYTES["vulnrichment"]:
                raise FeedError(f"vulnrichment: expands beyond {MAX_EXPANDED_BYTES['vulnrichment']} bytes")
            if not member.isfile() or not member.name.endswith(".json") or member.size > MAX_MEMBER_BYTES:
                continue
            handle = archive.extractfile(member)
            try:
                row = _ssvc(json.loads(handle.read())) if handle else None
            except (ValueError, UnicodeDecodeError, RecursionError):
                continue  # one malformed or absurdly nested record is skipped, not trusted
            if row:
                rows.append(row)
                _check_rows(rows, "vulnrichment")
                assessed = _utc(row[-1]) if row[-1] else None
                newest = max(filter(None, (newest, assessed)), default=None)
    now = datetime.now(timezone.utc)
    return (min(newest, now) if newest else None), rows  # one future-dated record cannot date the feed


def _lifecycle(value: Any) -> str | None:
    """endoflife.date's support/eol fields: a date, or true/false (no date known)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return _date(value)


def parse_endoflife(product: str, path: Path) -> tuple[datetime | None, list[tuple]]:
    """(the newest release date in the file: the data is at least that recent, rows)."""
    cycles = json.loads(path.read_bytes())
    if not isinstance(cycles, list):
        raise FeedError(f"endoflife {product}: not a list of release cycles")
    if len(cycles) > MAX_CYCLES:
        raise FeedError(f"endoflife {product}: more than {MAX_CYCLES} release cycles; not the real data")
    rows, newest = [], None
    for cycle in cycles:
        name = str(cycle.get("cycle", "")) if isinstance(cycle, dict) else ""
        if not _CYCLE.fullmatch(name):
            continue
        support, eol = _lifecycle(cycle.get("support")), _lifecycle(cycle.get("eol"))
        rows.append(
            (product, name, support, eol, _lifecycle(cycle.get("extendedSupport")), _text(cycle.get("latest"), 32))
        )
        for key in ("latestReleaseDate", "releaseDate"):
            released = _date(cycle.get(key))
            newest = max(newest, released) if newest and released else (newest or released)
    if not rows:
        raise FeedError(f"endoflife {product}: no release cycles (a renamed product or a broken mirror?)")
    built = datetime.fromisoformat(newest).replace(tzinfo=timezone.utc) if newest else None
    return built, rows


PARSERS = {"kev": parse_kev, "epss": parse_epss, "vulnrichment": parse_vulnrichment, "vuxml": vuxml.parse_feed}
_REFRESH_ERRORS = (
    msrc.MsrcError,
    FeedError,
    DownloadError,
    OSError,
    ValueError,
    RecursionError,
    csv.Error,
    zlib.error,
    sqlite3.Error,
    tarfile.TarError,
    EOFError,
)


def _install(
    home: PostureHome, feed: str, built: datetime | None, rows: list[tuple], sha256: str, now: datetime
) -> None:
    directory = ensure_private_dir(feed_dir(home))
    fd, temp = tempfile.mkstemp(dir=directory, prefix=f".{feed}.", suffix=".part")
    os.close(fd)
    try:
        with closing(sqlite3.connect(temp)) as db:
            db.executescript(_SCHEMAS[feed])  # vuxml: its table and a name index
            db.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
            placeholders = ", ".join("?" * len(rows[0]))
            db.executemany(f"INSERT OR REPLACE INTO data VALUES ({placeholders})", rows)  # noqa: S608 - fixed tables
            meta = {
                "built": (built or now).isoformat(),
                "fetched_at": now.isoformat(),
                "sha256": sha256,
                "records": str(len(rows)),
            }
            db.executemany("INSERT INTO meta VALUES (?, ?)", sorted(meta.items()))
            db.commit()
        os.chmod(temp, 0o600)
        os.replace(temp, db_path(home, feed))
    finally:
        Path(temp).unlink(missing_ok=True)


@contextmanager
def _reading(path: Path) -> Iterator[sqlite3.Connection]:
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
        yield db


class Feeds:
    def __init__(self, home: PostureHome, config: FeedsConfig) -> None:
        self.home, self.config = home, config

    def _settings(self, feed: str) -> Any:
        return getattr(self.config, feed)

    def status(self) -> list[FeedStatus]:
        found = []
        for feed in FEEDS:
            max_age = timedelta(hours=self._settings(feed).max_age_hours)
            path = db_path(self.home, feed)
            if not path.is_file():
                found.append(FeedStatus(feed, None, max_age, detail="not downloaded"))
                continue
            try:
                with _reading(path) as db:
                    meta = dict(db.execute("SELECT key, value FROM meta").fetchall())
                found.append(
                    FeedStatus(
                        feed,
                        _utc(meta.get("built")),
                        max_age,
                        int(meta.get("records", 0)),
                        meta.get("sha256", ""),
                        fetched=_utc(meta.get("fetched_at")),
                    )
                )
            except (sqlite3.Error, ValueError, TypeError) as exc:  # TypeError: a NULL where a value belongs
                found.append(FeedStatus(feed, None, max_age, detail=f"unreadable ({type(exc).__name__}): refresh it"))
        return found

    def default_feeds(self) -> tuple[str, ...]:
        """The feeds a plain refresh covers: all but the opt-in ones a fleet without that OS never
        needs (msrc: Windows, ~360 MB; vuxml: FreeBSD), until fetched once on purpose (`data
        refresh --feed msrc|vuxml`); from then on they are kept fresh."""
        return tuple(f for f in FEEDS if f not in OPT_IN or db_path(self.home, f).is_file())

    def refresh(self, now: datetime, feeds: tuple[str, ...] | None = None) -> list[dict[str, Any]]:
        """Download, validate and install each feed; what was installed (raises FeedError after
        the first failure, naming the ones already installed)."""
        done: list[dict[str, Any]] = []
        for feed in feeds if feeds is not None else self.default_feeds():
            try:
                done.append(self._refresh_one(feed, now))
            except _REFRESH_ERRORS as exc:
                raise FeedError(f"{feed} feed refresh failed: {exc}", tuple(d["feed"] for d in done)) from exc
        return done

    def _accept(self, feed: str, built: datetime | None, records: int, now: datetime) -> None:
        """Refuse data dated in the future, older than what is installed, or much smaller."""
        current = next(s for s in self.status() if s.feed == feed)
        _refuse_replacement(current, feed, built, records, now)

    def _installed_cycles(self) -> dict[str, int]:
        path = db_path(self.home, "endoflife")
        if not path.is_file():
            return {}
        try:
            with _reading(path) as db:
                return dict(db.execute("SELECT product, count(*) FROM data GROUP BY product").fetchall())
        except sqlite3.Error:
            return {}  # unreadable: replaced like a missing feed

    def _refresh_endoflife(self, now: datetime) -> dict[str, Any]:
        """One small JSON per product from the endoflife.date API (or a mirror of its layout); all
        products or none, each checked on its own (a mirror that empties one product's file would
        otherwise pass the total-count check and silently stop that OS's verdicts)."""
        # the config refuses a query or fragment in the URL: products are appended to it
        base, installed = self._settings("endoflife").url.rstrip("/") + "/", self._installed_cycles()
        rows, digests, size, built = [], [], 0, None
        with tempfile.TemporaryDirectory(prefix="posture-endoflife-", dir=feed_dir(self.home)) as scratch:
            for product in EOL_PRODUCTS:
                fetched = download(
                    f"{base}{product}.json",
                    Path(scratch) / f"{product}.json",
                    max_bytes=MAX_BYTES["endoflife"],
                    timeout=TIMEOUTS["endoflife"],
                    ca_bundle=self.config.ca_bundle,
                )
                newest, cycles = parse_endoflife(product, fetched.path)
                if installed.get(product) and len(cycles) < installed[product] * SHRINK_LIMIT:
                    raise FeedError(
                        f"endoflife {product}: {len(cycles)} release cycles, down from {installed[product]}: refusing it"
                    )
                rows += cycles
                built = max(built, newest) if built and newest else (built or newest)
                digests.append(fetched.sha256)
                size += fetched.size
        _check_rows(rows, "endoflife")
        digest = hashlib.sha256("".join(digests).encode()).hexdigest()
        self._accept("endoflife", built, len(rows), now)
        _install(self.home, "endoflife", built, rows, digest, now)
        stamp = (built or now).isoformat()
        return {"feed": "endoflife", "sha256": digest, "bytes": size, "records": len(rows), "built": stamp}

    def _installed_months(self) -> int | None:
        """Monthly releases in the installed data; None when there is none in the current format
        (missing, unreadable, or an older schema: then nothing about it is comparable)."""
        path = db_path(self.home, "msrc")
        if not path.is_file():
            return None
        try:
            with _reading(path) as db:
                columns = {row[1] for row in db.execute("PRAGMA table_info(data)")}
                if "month_ord" not in columns:
                    return None
                return int(db.execute("SELECT count(DISTINCT month) FROM data").fetchone()[0])
        except sqlite3.Error:
            return None

    def _msrc_rows(self, base: str, scratch: Path) -> tuple[list[tuple], list[tuple[str, datetime, datetime]], int]:
        index = download(f"{base}updates", scratch / "updates.json", max_bytes=msrc.INDEX_MAX_BYTES,
                         timeout=TIMEOUTS["msrc"], ca_bundle=self.config.ca_bundle, accept="application/json")  # fmt: skip
        cache = ensure_private_dir(feed_dir(self.home) / "msrc-months")
        months = msrc.releases(index.path, self.config.msrc_months)
        rows: dict[tuple, tuple] = {}  # by primary key, as the database stores them
        for month, _initial, current in months:

            def fetch(month: str = month) -> Path:
                return download(f"{base}cvrf/{month}", scratch / f"{month}.json", max_bytes=MAX_BYTES["msrc"],
                                timeout=TIMEOUTS["msrc"], ca_bundle=self.config.ca_bundle,
                                accept="application/json").path  # fmt: skip

            for row in msrc.cached_rows(cache, month, current, fetch, scratch):
                rows[(row[0], row[2], row[3])] = row
        msrc.prune_cache(cache, [m for m, _, _ in months])
        return list(rows.values()), months, index.size

    def _refresh_msrc(self, now: datetime) -> dict[str, Any]:
        """The update index, then each of the last `msrc_months` monthly documents not already
        cached at its current revision (src/posture/enrich/msrc.py). "built" is the newest
        release's first publication, so a missed Patch Tuesday shows as stale data."""
        base = self._settings("msrc").url.rstrip("/") + "/"
        with tempfile.TemporaryDirectory(prefix="posture-msrc-", dir=feed_dir(self.home)) as scratch:
            rows, months, size = self._msrc_rows(base, Path(scratch))
        if not rows:
            raise FeedError("msrc: no usable records (refusing to replace the current data)")
        _check_rows(rows, "msrc")
        built = max(initial for _, initial, _ in months)
        digest = hashlib.sha256(json.dumps(sorted(rows, key=lambda r: (r[0], r[2], r[3]))).encode()).hexdigest()
        installed = self._installed_months()
        current = next(s for s in self.status() if s.feed == "msrc")
        if installed is None:  # nothing comparable installed: only the future-date check applies
            current = FeedStatus("msrc", None, current.max_age)
        # a changed msrc_months legitimately shrinks or grows the data: then only the replay and
        # future-date checks apply
        _refuse_replacement(
            current, "msrc", built, len(rows) if installed in (None, len(months)) else current.records, now
        )
        _install(self.home, "msrc", built, rows, digest, now)
        return {"feed": "msrc", "sha256": digest, "bytes": size, "records": len(rows), "built": built.isoformat(),
                "months": [m for m, _, _ in months]}  # fmt: skip

    def _refresh_one(self, feed: str, now: datetime) -> dict[str, Any]:
        ensure_private_dir(feed_dir(self.home))
        if feed == "endoflife":
            return self._refresh_endoflife(now)
        if feed == "msrc":
            return self._refresh_msrc(now)
        with tempfile.TemporaryDirectory(prefix=f"posture-{feed}-", dir=feed_dir(self.home)) as scratch:
            fetched = download(
                self._settings(feed).url,
                Path(scratch) / "download",
                max_bytes=MAX_BYTES[feed],
                timeout=TIMEOUTS[feed],
                ca_bundle=self.config.ca_bundle,
            )
            built, rows = PARSERS[feed](fetched.path)
        if not rows:
            raise FeedError(f"{feed}: no usable records (refusing to replace the current data)")
        self._accept(feed, built, len(rows), now)
        _install(self.home, feed, built, rows, fetched.sha256, now)
        return {
            "feed": feed,
            "sha256": fetched.sha256,
            "bytes": fetched.size,
            "records": len(rows),
            "built": (built or now).isoformat(),
        }


def check_replacement(current: FeedStatus, feed: str, built: datetime | None, records: int, now: datetime) -> None:
    """FeedError when data may not replace `current`: from the future, older, or much smaller."""
    _refuse_replacement(current, feed, built, records, now)


def _refuse_replacement(current: FeedStatus, feed: str, built: datetime | None, records: int, now: datetime) -> None:
    if built is not None and built > now + CLOCK_SKEW:
        raise FeedError(f"{feed}: published {built.isoformat()}, in the future: refusing it")
    if current.built is not None and built is not None and built < current.built:
        raise FeedError(
            f"{feed}: older ({built.isoformat()}) than the installed data ({current.built.isoformat()}): refusing a replay"
        )
    if current.records and records < current.records * SHRINK_LIMIT:
        raise FeedError(
            f"{feed}: {records} records, down from {current.records}: refusing it (a truncated or forged feed?)"
        )


class FeedReader:
    """Read-only lookups by CVE id in whichever feeds are installed."""

    def __init__(self, home: PostureHome) -> None:
        self._dbs: dict[str, sqlite3.Connection] = {}
        for feed in FEEDS:
            path = db_path(home, feed)
            if path.is_file():
                try:
                    db = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
                    db.row_factory = sqlite3.Row
                    db.execute("SELECT 1 FROM data LIMIT 1")
                    self._dbs[feed] = db
                except sqlite3.Error:
                    continue  # unreadable: as if absent; doctor and data status report it

    def close(self) -> None:
        for db in self._dbs.values():
            db.close()
        self._dbs.clear()

    def __enter__(self) -> FeedReader:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def available(self) -> frozenset[str]:
        return frozenset(self._dbs)

    def lifecycle(self, product: str, cycle: str) -> dict[str, Any] | None:
        db = self._dbs.get("endoflife")
        if db is None:
            return None
        row = db.execute("SELECT * FROM data WHERE product = ? AND cycle = ?", (product, cycle)).fetchone()
        return dict(row) if row else None

    def lookup(self, feed: str, cve: str) -> dict[str, Any] | None:
        db = self._dbs.get(feed)
        if db is None or not _CVE.fullmatch(cve):
            return None
        row = db.execute("SELECT * FROM data WHERE cve = ?", (cve,)).fetchone()
        return dict(row) if row else None

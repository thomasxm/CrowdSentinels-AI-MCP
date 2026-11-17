"""Vulnerability data in an offline bundle (plan §17.9, P9): the scanners' databases (Trivy,
Grype) and the prioritisation feeds, fetched on the connected host exactly as
`posture data refresh` fetches them, and imported on the offline controller by setup's data step
with the refresh's own refusals: nothing dated in the future, older than what is installed (a
replay), or a feed much smaller than the installed one.

    <bundle>/data/trivy.tar.gz       the Trivy cache's db/ (trivy.db, metadata.json)
    <bundle>/data/grype.tar.gz       the Grype cache's schema directory (vulnerability.db, import.json)
    <bundle>/data/feeds/<feed>.db    each feed as posture installs it (SQLite, with its meta table)

The bundle's signature covers all of it; an import still unpacks only the file names a scanner's
cache holds, regular files of bounded size, into a private staging directory, checks what it
unpacked, and only then swaps it in. What each item holds (its build time) is in manifest.json, so
setup can plan an import without unpacking anything.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import tarfile
import tempfile
import zlib
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any

from src.posture.bundle import BundleError
from src.posture.errors import PostureError

DATA = "data"
SCANNERS = ("trivy", "grype")
MAX_MEMBER_BYTES = 16 << 30
MAX_TOTAL_BYTES = 32 << 30  # all of one scanner's archive, unpacked
SPARE_BYTES = 1 << 30  # left free on the cache's file system after an unpack
# what a scanner's archive may hold, relative to that scanner's cache directory
MEMBERS = {
    "trivy": re.compile(r"db/(trivy\.db|metadata\.json)"),
    "grype": re.compile(r"[0-9]{1,3}/(vulnerability\.db|import\.json)"),
}
REQUIRED = {"trivy": "db/trivy.db", "grype": "vulnerability.db"}  # packed only with this
COMPLETE = {"trivy": ("db/trivy.db", "db/metadata.json"), "grype": ("vulnerability.db",)}  # imported only with these


class DataImportError(BundleError):
    """An import stopped; `imported` names what was already put in place (for the ledger)."""

    def __init__(self, message: str, imported: tuple[dict[str, Any], ...] = ()) -> None:
        super().__init__(message)
        self.imported = imported


def _pack(cache: Path, archive: Path, members: re.Pattern[str], required: str) -> None:
    """The cache's files named by `members` into a gzip tar, owner and times normalised."""
    names = sorted(p.relative_to(cache).as_posix() for p in cache.rglob("*") if p.is_file() and not p.is_symlink())
    kept = [name for name in names if members.fullmatch(name)]
    if not any(name.endswith(required) for name in kept):
        raise BundleError(f"{cache.name}: the refreshed database has no {required}")

    def normalised(info: tarfile.TarInfo) -> tarfile.TarInfo:
        return info.replace(uid=0, gid=0, uname="", gname="", mtime=0, mode=0o600, deep=False)

    with tarfile.open(archive, "w:gz", compresslevel=6) as tar:
        for name in kept:
            tar.add(cache / name, arcname=name, recursive=False, filter=normalised)


def collect(ctx: Any, root: Path, opt_in: tuple[str, ...] = ()) -> dict[str, Any]:
    """Fresh databases and feeds into `<root>/data`, fetched by this host's installed scanners and
    posture's own feed code (from the configured mirrors when set); what went in, for the manifest."""
    from src.posture.config.loader import load_posture_config
    from src.posture.data.vulndb import DataError, VulnDb, cache_dir
    from src.posture.enrich.feeds import FEEDS, OPT_IN, FeedError, Feeds, db_path
    from src.posture.home import PostureHome, ensure_private_dir
    from src.posture.service import active_lock
    from src.posture.setup.engine import run_command
    from src.posture.toolstore.store import ToolStore

    config, lock = load_posture_config(ctx.home).config, active_lock(ctx)
    wanted = tuple(feed for feed in FEEDS if feed not in OPT_IN or feed in opt_in)
    with tempfile.TemporaryDirectory(prefix=".bundle-data-", dir=root.parent) as scratch:
        home = PostureHome(ensure_private_dir(Path(scratch) / "home"))
        scanners = ToolStore(ctx.home, lock, config.tool_store)  # this host's installed scanners do the fetching
        db = VulnDb(home, config.data_sources, lock, config.tool_store, store=scanners)
        try:
            db.refresh(run_command)
            installed = Feeds(home, config.data_sources.feeds).refresh(ctx.now(), wanted)
        except (DataError, FeedError, PostureError) as exc:  # PostureError: a scanner not installed here
            raise BundleError(f"vulnerability data: {exc} (this host's scanners fetch it: `crowdsentinel posture "
                              "tools install trivy grype`; or build with --no-data)") from exc  # fmt: skip
        out = root / DATA
        (out / "feeds").mkdir(parents=True)
        for tool in SCANNERS:
            _pack(cache_dir(home, tool), out / f"{tool}.tar.gz", MEMBERS[tool], REQUIRED[tool])
        for feed in installed:
            shutil.copyfile(db_path(home, feed["feed"]), out / "feeds" / f"{feed['feed']}.db")
        built = {s.tool: s.built.isoformat() if s.built else None for s in db.status(run_command)}
    return {"databases": built, "feeds": {f["feed"]: {"built": f["built"], "records": f["records"],
                                                     "sha256": f["sha256"]} for f in installed}}  # fmt: skip


def _when(value: Any) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return moment if moment.tzinfo else None


def offered(bundle: Path, manifest: dict[str, Any]) -> list[tuple[str, datetime | None]]:
    """(item, build time) the bundle carries: `trivy`, `grype`, `feed:<name>`."""
    from src.posture.enrich.feeds import FEEDS

    data = manifest.get("data") if isinstance(manifest.get("data"), dict) else {}
    found = [(tool, _when((data.get("databases") or {}).get(tool))) for tool in SCANNERS
             if (bundle / DATA / f"{tool}.tar.gz").is_file()]  # fmt: skip
    feeds = data.get("feeds") if isinstance(data.get("feeds"), dict) else {}
    found += [(f"feed:{feed}", _when((feeds.get(feed) or {}).get("built"))) for feed in FEEDS
              if (bundle / DATA / "feeds" / f"{feed}.db").is_file()]  # fmt: skip
    return found


def _unpack(archive: Path, staging: Path, members: re.Pattern[str]) -> list[str]:
    """Only the names a scanner's cache holds, regular files of bounded size, each once, while the
    file system keeps SPARE_BYTES free; nothing else. Any failure is a BundleError."""
    try:
        return _unpack_members(archive, staging, members)
    except BundleError:
        raise
    except (OSError, EOFError, tarfile.TarError, ValueError, zlib.error) as exc:  # truncated, damaged, full disk
        raise BundleError(f"{archive.name}: cannot be unpacked ({type(exc).__name__}: {exc})") from None


def _unpack_members(archive: Path, staging: Path, members: re.Pattern[str]) -> list[str]:
    names: list[str] = []
    total = 0
    with tarfile.open(archive, "r:gz") as tar:
        for info in tar:
            if not info.isreg() or not members.fullmatch(info.name) or info.size > MAX_MEMBER_BYTES:
                raise BundleError(f"{archive.name}: {info.name[:80]!r} is not a file a scanner database holds")
            total += info.size
            if total > MAX_TOTAL_BYTES or info.size + SPARE_BYTES > shutil.disk_usage(staging).free:
                raise BundleError(f"{archive.name}: unpacking it would leave too little disk space")
            target = staging / info.name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            source = tar.extractfile(info)
            if source is None:
                raise BundleError(f"{archive.name}: {info.name} cannot be read")
            with source, open(target, "xb") as out:  # noqa: PTH123 - exclusive create, never over a link
                shutil.copyfileobj(source, out, 1 << 20)
            names.append(info.name)
    return names


def _refuse(item: str, built: datetime | None, current: datetime | None, now: datetime) -> bool:
    """True when `built` is newer than `current`; False when the same; BundleError when refused."""
    from src.posture.data.vulndb import CLOCK_SKEW

    if built is None:
        raise BundleError(f"{item}: the bundle's data has no build time")
    if built > now + CLOCK_SKEW:
        raise BundleError(f"{item}: built {built.isoformat()}, in the future: refusing it")
    if current is not None and built < current:
        raise BundleError(f"{item}: older ({built.isoformat()}) than the installed data ({current.isoformat()}): "
                          "refusing a replay")  # fmt: skip
    return current is None or built > current


def _present(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def _remove(path: Path) -> None:
    """A link or file is unlinked (a link is never followed); a directory removed with its contents."""
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.is_dir():
        shutil.rmtree(path)


def _swap(staging: Path, cache: Path) -> None:
    """Each top-level entry of `staging` replaces its namesake in `cache`, the installed one moved
    aside first and put back if the new one cannot go in."""
    from src.posture.home import ensure_private_dir

    ensure_private_dir(cache)
    for entry in staging.iterdir():
        target, old = cache / entry.name, cache / f".old-{entry.name}"
        if _present(old) and not _present(target):  # an earlier run stopped between its two moves
            try:
                os.replace(old, target)
            except OSError as exc:
                raise BundleError(f"{target} could not be put back: the installed data is at {old}") from exc
        _remove(old)
        moved = _present(target)
        if moved:
            os.replace(target, old)
        try:
            os.replace(entry, target)
        except OSError:
            if moved:
                try:
                    os.replace(old, target)
                except OSError as again:
                    raise BundleError(f"{target} could not be put back: the installed data is at {old}") from again
            raise
        try:
            _remove(old)
        except OSError:
            pass  # left aside for the next import to clear; the new data is in place


def _import_scanner(home: Any, db: Any, bundle: Path, tool: str, run: Any, now: datetime) -> dict[str, Any] | None:
    from src.posture.data.vulndb import cache_dir

    current = next(s.built for s in db.status(run) if s.tool == tool)
    cache = cache_dir(home, tool)
    cache.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f".import-{tool}-", dir=cache.parent) as scratch:
        staging = Path(scratch) / tool
        staging.mkdir(mode=0o700)
        names = _unpack(bundle / DATA / f"{tool}.tar.gz", staging, MEMBERS[tool])
        missing = [part for part in COMPLETE[tool] if not any(n.endswith(part) for n in names)]
        if missing:
            raise BundleError(f"{tool}.tar.gz: no {', '.join(missing)}: an incomplete database is never put in place")
        built = db.built_in(tool, staging, run)
        if not _refuse(tool, built, current, now):
            return None
        try:
            _swap(staging, cache)
        except OSError as exc:
            raise BundleError(f"{tool}: could not put the database in place ({exc.strerror or exc})") from None
    return {"item": tool, "built": built.isoformat() if built else None}


def _feed_meta(path: Path) -> tuple[datetime | None, int, str]:
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
            if db.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise BundleError(f"{path.name}: the database is damaged")
            meta = dict(db.execute("SELECT key, value FROM meta").fetchall())
            rows = db.execute("SELECT count(*) FROM data").fetchone()[0]
    except sqlite3.Error as exc:
        raise BundleError(f"{path.name}: not a posture feed database ({exc})") from None
    if not rows or str(rows) != str(meta.get("records")):
        raise BundleError(f"{path.name}: its records do not match its meta table")
    return _when(meta.get("built")), rows, str(meta.get("sha256", ""))


def _fetched_at(path: Path) -> datetime | None:
    """When a feed database was fetched (its meta table), None when it cannot be read."""
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
            row = db.execute("SELECT value FROM meta WHERE key = 'fetched_at'").fetchone()
    except sqlite3.Error:
        return None
    return _when(row[0]) if row else None


def _import_feed(home: Any, feeds: Any, bundle: Path, feed: str, now: datetime) -> dict[str, Any] | None:
    from src.posture.enrich.feeds import check_replacement, db_path, feed_dir
    from src.posture.home import ensure_private_dir

    directory = ensure_private_dir(feed_dir(home))
    fd, temp = tempfile.mkstemp(dir=directory, prefix=f".{feed}.", suffix=".import")
    os.close(fd)
    try:
        shutil.copyfile(bundle / DATA / "feeds" / f"{feed}.db", temp)
        built, records, sha256 = _feed_meta(Path(temp))
        current = next(s for s in feeds.status() if s.feed == feed)
        newer = _refuse(f"feed:{feed}", built, current.built, now)  # no time, the future, a replay: refused
        if not newer and sha256 == current.sha256:  # the same data
            return None
        if not newer:  # the same build time, other content (amended endoflife data): only a later fetch of it
            offered, installed = _fetched_at(Path(temp)), _fetched_at(db_path(home, feed))
            from src.posture.data.vulndb import CLOCK_SKEW

            if offered is None or offered > now + CLOCK_SKEW or (installed is not None and offered <= installed):
                raise BundleError(f"feed:{feed}: the same build time, fetched no later than the installed data: "
                                  "refusing a replay")  # fmt: skip
        check_replacement(current, feed, built, records, now)  # and a much smaller feed
        os.chmod(temp, 0o600)
        os.replace(temp, db_path(home, feed))
    except BundleError:
        raise
    except Exception as exc:  # FeedError and the like: the refusal's own message
        raise BundleError(str(exc)) from exc
    finally:
        Path(temp).unlink(missing_ok=True)
    return {"item": f"feed:{feed}", "built": built.isoformat() if built else None, "records": records}


def import_items(home: Any, bundle: Path, items: tuple[str, ...], db: Any, feeds: Any, run: Any,
                 now: datetime) -> list[dict[str, Any]]:  # fmt: skip
    """Import `items` (from offered()) from a verified bundle; what was replaced (an item the
    same as the installed one is left as it is)."""
    done: list[dict[str, Any]] = []
    for item in items:
        try:
            if item in SCANNERS:
                result = _import_scanner(home, db, bundle, item, run, now)
            elif item.startswith("feed:"):
                result = _import_feed(home, feeds, bundle, item.removeprefix("feed:"), now)
            else:
                raise BundleError(f"{item}: not something a bundle carries")
        except (PostureError, OSError, zlib.error) as exc:  # whatever stopped it, what went in is reported
            raise DataImportError(str(exc) or type(exc).__name__, tuple(done)) from exc
        done = [*done, result] if result else done
    return done


def manifest_of(bundle: Path) -> dict[str, Any]:
    """manifest.json of a bundle setup already verified."""
    try:
        document = json.loads((bundle / "manifest.json").read_text())
    except (OSError, ValueError) as exc:
        raise BundleError(f"{bundle}: manifest.json cannot be read ({exc})") from None
    return document if isinstance(document, dict) else {}

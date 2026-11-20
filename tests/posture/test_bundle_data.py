"""Vulnerability data in an offline bundle (src/posture/bundle_data.py): packing a scanner cache,
unpacking only what a scanner's cache holds, and importing databases and feeds with the refresh's
own refusals (future, replay, shrink, damage). Fetching is network work, checked by hand; the
real feed install code builds the feed databases here."""

from __future__ import annotations

import io
import json
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.posture import bundle_data
from src.posture.bundle import BundleError
from src.posture.enrich import feeds as feeds_module
from src.posture.home import PostureHome

NOW = datetime(2026, 11, 17, 12, 0, tzinfo=timezone.utc)


def _kev_db(home: PostureHome, built: datetime, records: int = 3) -> Path:
    rows = [(f"CVE-2026-{1000 + i}", "2026-01-01", "2026-02-01", 0, "v", "p") for i in range(records)]
    feeds_module._install(home, "kev", built, rows, "0" * 64, built)
    return feeds_module.db_path(home, "kev")


def _bundle_with_kev(tmp_path: Path, built: datetime, records: int = 3) -> Path:
    source = PostureHome(tmp_path / "source-home")
    bundle = tmp_path / "bundle"
    (bundle / "data" / "feeds").mkdir(parents=True)
    (bundle / "data" / "feeds" / "kev.db").write_bytes(_kev_db(source, built, records).read_bytes())
    return bundle


def _trivy_archive(path: Path, updated: str, extra: dict[str, bytes] | None = None) -> None:
    members = {"db/metadata.json": json.dumps({"UpdatedAt": updated}).encode(), "db/trivy.db": b"sqlite-ish"}
    with tarfile.open(path, "w:gz") as tar:
        for name, data in {**members, **(extra or {})}.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


class _Feeds:
    def __init__(self, home):
        self.inner = feeds_module.Feeds(home, _feeds_config())

    def status(self):
        return self.inner.status()


def _feeds_config():
    from src.posture.config.models import PostureConfig

    return PostureConfig().data_sources.feeds


class _Db:
    """VulnDb's two calls import uses: the installed build time, and a staging copy's."""

    def __init__(self, home):
        from src.posture.config.models import PostureConfig
        from src.posture.data.vulndb import VulnDb
        from src.posture.toolstore.lockfile import load_lockfile

        config = PostureConfig()
        self.real = VulnDb(home, config.data_sources, load_lockfile(), config.tool_store)

    def status(self, run):
        trivy = self.real.status(run)[0]  # trivy reads metadata.json; grype would run the scanner
        return [trivy, type(trivy)("grype", None, trivy.max_age, "not downloaded")]

    def built_in(self, tool, cache, run):
        return self.real.built_in(tool, cache, run)


class TestPackAndUnpack:
    def test_only_a_scanner_s_own_files_go_in_and_come_out(self, tmp_path):
        cache = tmp_path / "trivy"
        (cache / "db").mkdir(parents=True)
        (cache / "db" / "trivy.db").write_bytes(b"db")
        (cache / "db" / "metadata.json").write_text("{}")
        (cache / "fanal").mkdir()
        (cache / "fanal" / "fanal.db").write_bytes(b"scan cache, not carried")
        archive = tmp_path / "trivy.tar.gz"
        bundle_data._pack(cache, archive, bundle_data.MEMBERS["trivy"], bundle_data.REQUIRED["trivy"])
        with tarfile.open(archive) as tar:
            assert sorted(tar.getnames()) == ["db/metadata.json", "db/trivy.db"]
            assert all(m.uid == 0 and m.mtime == 0 for m in tar.getmembers())
        (tmp_path / "out").mkdir()
        assert sorted(bundle_data._unpack(archive, tmp_path / "out", bundle_data.MEMBERS["trivy"])) == [
            "db/metadata.json", "db/trivy.db"]  # fmt: skip

    def test_a_cache_without_its_database_is_refused(self, tmp_path):
        (tmp_path / "grype" / "6").mkdir(parents=True)
        with pytest.raises(BundleError, match="no vulnerability.db"):
            bundle_data._pack(
                tmp_path / "grype", tmp_path / "g.tar.gz", bundle_data.MEMBERS["grype"], "vulnerability.db"
            )

    @pytest.mark.parametrize("name", ["../escape", "db/../../x", "db/other.db", "/etc/passwd", "db/trivy.db/x"])
    def test_an_archive_holding_anything_else_is_refused(self, tmp_path, name):
        archive = tmp_path / "trivy.tar.gz"
        _trivy_archive(archive, "2026-11-17T00:00:00Z", {name: b"x"})
        (tmp_path / "out").mkdir()
        with pytest.raises(BundleError, match="not a file a scanner database holds"):
            bundle_data._unpack(archive, tmp_path / "out", bundle_data.MEMBERS["trivy"])
        assert not (tmp_path / "escape").exists()

    def test_a_link_in_the_archive_is_refused(self, tmp_path):
        archive = tmp_path / "trivy.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            link = tarfile.TarInfo("db/trivy.db")
            link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tar.addfile(link)
        (tmp_path / "out").mkdir()
        with pytest.raises(BundleError):
            bundle_data._unpack(archive, tmp_path / "out", bundle_data.MEMBERS["trivy"])


class TestImport:
    def test_a_feed_is_imported_then_left_alone_when_the_same(self, tmp_path):
        bundle = _bundle_with_kev(tmp_path, NOW - timedelta(hours=2))
        home = PostureHome(tmp_path / "home")
        done = bundle_data.import_items(home, bundle, ("feed:kev",), None, _Feeds(home), None, NOW)
        assert done == [{"item": "feed:kev", "built": (NOW - timedelta(hours=2)).isoformat(), "records": 3}]
        status = next(s for s in _Feeds(home).status() if s.feed == "kev")
        assert status.records == 3 and status.built == NOW - timedelta(hours=2)
        assert bundle_data.import_items(home, bundle, ("feed:kev",), None, _Feeds(home), None, NOW) == []

    @pytest.mark.parametrize(("installed", "offered", "records", "reason"), [
        (NOW - timedelta(hours=1), NOW - timedelta(hours=5), 3, "replay"),
        (None, NOW + timedelta(days=1), 3, "in the future"),
        (NOW - timedelta(hours=9), NOW - timedelta(hours=1), 1, "down from"),
    ])  # fmt: skip
    def test_a_feed_the_refresh_would_refuse_is_refused(self, tmp_path, installed, offered, records, reason):
        home = PostureHome(tmp_path / "home")
        if installed is not None:
            _kev_db(home, installed, records=10)
        bundle = _bundle_with_kev(tmp_path, offered, records)
        before = feeds_module.db_path(home, "kev").read_bytes() if installed else None
        with pytest.raises(BundleError, match=reason):
            bundle_data.import_items(home, bundle, ("feed:kev",), None, _Feeds(home), None, NOW)
        if before is not None:
            assert feeds_module.db_path(home, "kev").read_bytes() == before
        assert not list(feeds_module.feed_dir(home).glob(".kev.*"))

    @pytest.mark.parametrize("damage", ["garbage", "records"])
    def test_a_damaged_feed_database_is_refused(self, tmp_path, damage):
        import sqlite3

        bundle = _bundle_with_kev(tmp_path, NOW - timedelta(hours=1))
        path = bundle / "data" / "feeds" / "kev.db"
        if damage == "garbage":
            path.write_bytes(b"not a database at all" * 100)
        else:
            with sqlite3.connect(path) as db:
                db.execute("UPDATE meta SET value = '99' WHERE key = 'records'")
        home = PostureHome(tmp_path / "home")
        with pytest.raises(BundleError):
            bundle_data.import_items(home, bundle, ("feed:kev",), None, _Feeds(home), None, NOW)
        assert not feeds_module.db_path(home, "kev").exists()

    def test_the_trivy_database_is_imported_and_swapped_in(self, tmp_path):
        home = PostureHome(tmp_path / "home")
        bundle = tmp_path / "bundle"
        (bundle / "data").mkdir(parents=True)
        _trivy_archive(bundle / "data" / "trivy.tar.gz", "2026-11-17T06:00:00Z")
        done = bundle_data.import_items(home, bundle, ("trivy",), _Db(home), None, None, NOW)
        assert done == [{"item": "trivy", "built": "2026-11-17T06:00:00+00:00"}]
        cache = home.root / "cache" / "trivy" / "db"
        assert (cache / "trivy.db").read_bytes() == b"sqlite-ish"
        assert not [p for p in cache.parent.parent.iterdir() if p.name.startswith(".import-")]
        assert bundle_data.import_items(home, bundle, ("trivy",), _Db(home), None, None, NOW) == []  # the same
        _trivy_archive(bundle / "data" / "trivy.tar.gz", "2026-11-16T06:00:00Z")
        with pytest.raises(BundleError, match="replay"):
            bundle_data.import_items(home, bundle, ("trivy",), _Db(home), None, None, NOW)
        assert json.loads((cache / "metadata.json").read_text())["UpdatedAt"] == "2026-11-17T06:00:00Z"

    def test_a_scanner_database_from_the_future_is_refused(self, tmp_path):
        home = PostureHome(tmp_path / "home")
        bundle = tmp_path / "bundle"
        (bundle / "data").mkdir(parents=True)
        _trivy_archive(bundle / "data" / "trivy.tar.gz", "2026-11-19T00:00:00Z")  # two days after NOW
        with pytest.raises(BundleError, match="in the future"):
            bundle_data.import_items(home, bundle, ("trivy",), _Db(home), None, None, NOW)
        assert not (home.root / "cache" / "trivy" / "db").exists()

    def test_an_item_a_bundle_does_not_carry_is_refused(self, tmp_path):
        with pytest.raises(BundleError, match="not something a bundle carries"):
            bundle_data.import_items(PostureHome(tmp_path), tmp_path, ("../x",), None, None, None, NOW)


def test_what_a_bundle_offers_comes_from_its_manifest(tmp_path):
    bundle = _bundle_with_kev(tmp_path, NOW)
    _trivy_archive(bundle / "data" / "trivy.tar.gz", "2026-11-17T06:00:00Z")
    manifest = {"data": {"databases": {"trivy": "2026-11-17T06:00:00+00:00", "grype": None},
                         "feeds": {"kev": {"built": NOW.isoformat(), "records": 3}}}}  # fmt: skip
    assert bundle_data.offered(bundle, manifest) == [
        ("trivy", datetime(2026, 11, 17, 6, 0, tzinfo=timezone.utc)), ("feed:kev", NOW)]  # fmt: skip
    assert bundle_data.offered(bundle, {}) == [("trivy", None), ("feed:kev", None)]


def test_a_build_carries_the_data_it_collected(configured_home, tmp_path, monkeypatch):
    from tests.posture.test_bundle import HOST_PYTHON, WHEEL

    from src.posture import bundle
    from src.posture.service import ServiceContext

    def fake_collect(ctx, root, opt_in):
        (root / "data" / "feeds").mkdir(parents=True)
        (root / "data" / "feeds" / "kev.db").write_bytes(b"kev")
        (root / "data" / "trivy.tar.gz").write_bytes(b"trivy")
        return {"databases": {"trivy": "2026-11-17T06:00:00+00:00"}, "feeds": {"kev": {"built": "x", "records": 1}},
                "opt_in": list(opt_in)}  # fmt: skip

    monkeypatch.setattr(bundle_data, "collect", fake_collect)
    monkeypatch.setattr(bundle, "_fetch", lambda relative, upstream, target, sha256, settings: (
        target.parent.mkdir(parents=True, exist_ok=True), target.write_bytes(b"x")))  # fmt: skip
    monkeypatch.setattr(bundle, "_wheels", lambda root, *a: ((root / "wheels").mkdir(), (root / "wheels" / WHEEL)
                        .write_bytes(b"p"), WHEEL)[-1])  # fmt: skip
    target = tmp_path / "b"
    bundle.build(ServiceContext.from_env(), target, "linux-x86_64", HOST_PYTHON, feeds=("msrc",), ee=False)
    manifest = json.loads((target / "manifest.json").read_text())
    assert manifest["data"]["databases"]["trivy"] and manifest["data"]["opt_in"] == ["msrc"]
    listed = bundle._parse_sums((target / "SHA256SUMS").read_bytes())
    assert {"data/trivy.tar.gz", "data/feeds/kev.db"} <= set(listed)


def test_the_build_job_takes_data_and_opt_in_feeds():
    from src.posture.operations import OperationError, validate

    checked = validate("bundle_build", {"name": "b", "platform": "linux-x86_64", "python": "3.13", "data": False,
                                        "feeds": ["vuxml", "msrc", "msrc"]})  # fmt: skip
    assert checked["data"] is False and checked["feeds"] == ["msrc", "vuxml"]
    with pytest.raises(OperationError, match="feeds"):
        validate("bundle_build", {"name": "b", "platform": "linux-x86_64", "python": "3.13", "feeds": ["kev"]})


class TestReviewOfA9fe89a:
    """Defence in depth behind the signature: complete, well-formed, dated data only."""

    @pytest.mark.parametrize("built", ["2020-01-01T00:00:00", ""])  # naive, or no time at all
    def test_a_feed_without_a_usable_build_time_is_refused(self, tmp_path, built):
        import sqlite3

        home = PostureHome(tmp_path / "home")
        _kev_db(home, NOW - timedelta(hours=1))
        bundle = _bundle_with_kev(tmp_path, NOW - timedelta(hours=1))
        with sqlite3.connect(bundle / "data" / "feeds" / "kev.db") as db:
            db.execute("UPDATE meta SET value = ? WHERE key = 'built'", (built,))
        before = feeds_module.db_path(home, "kev").read_bytes()
        with pytest.raises(BundleError, match="no build time"):
            bundle_data.import_items(home, bundle, ("feed:kev",), None, _Feeds(home), None, NOW)
        assert feeds_module.db_path(home, "kev").read_bytes() == before

    def test_an_incomplete_scanner_archive_never_replaces_a_working_database(self, tmp_path):
        home = PostureHome(tmp_path / "home")
        bundle = tmp_path / "bundle"
        (bundle / "data").mkdir(parents=True)
        _trivy_archive(bundle / "data" / "trivy.tar.gz", "2026-11-17T06:00:00Z")
        bundle_data.import_items(home, bundle, ("trivy",), _Db(home), None, None, NOW)
        with tarfile.open(bundle / "data" / "trivy.tar.gz", "w:gz") as tar:  # a newer one, without trivy.db
            data = json.dumps({"UpdatedAt": "2026-11-17T09:00:00Z"}).encode()
            info = tarfile.TarInfo("db/metadata.json")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        with pytest.raises(BundleError, match="no db/trivy.db"):
            bundle_data.import_items(home, bundle, ("trivy",), _Db(home), None, None, NOW)
        assert (home.root / "cache" / "trivy" / "db" / "trivy.db").read_bytes() == b"sqlite-ish"

    @pytest.mark.parametrize("damage", ["truncated", "duplicate", "not-gzip"])
    def test_a_damaged_archive_is_a_clear_refusal(self, tmp_path, damage):
        archive = tmp_path / "trivy.tar.gz"
        if damage == "duplicate":
            _trivy_archive(archive, "2026-11-17T06:00:00Z", {"db/trivy.db": b"again"})
            with tarfile.open(archive, "w:gz") as tar:  # the same name twice
                for _ in range(2):
                    info = tarfile.TarInfo("db/trivy.db")
                    info.size = 1
                    tar.addfile(info, io.BytesIO(b"x"))
        else:
            _trivy_archive(archive, "2026-11-17T06:00:00Z")
            raw = archive.read_bytes()
            archive.write_bytes(raw[: len(raw) // 2] if damage == "truncated" else b"plain bytes" * 50)
        (tmp_path / "out").mkdir()
        with pytest.raises(BundleError, match="cannot be unpacked"):
            bundle_data._unpack(archive, tmp_path / "out", bundle_data.MEMBERS["trivy"])

    def test_too_little_disk_space_is_refused(self, tmp_path, monkeypatch):
        archive = tmp_path / "trivy.tar.gz"
        _trivy_archive(archive, "2026-11-17T06:00:00Z")
        monkeypatch.setattr(bundle_data.shutil, "disk_usage", lambda p: type("U", (), {"free": 1 << 20})())
        (tmp_path / "out").mkdir()
        with pytest.raises(BundleError, match="too little disk space"):
            bundle_data._unpack(archive, tmp_path / "out", bundle_data.MEMBERS["trivy"])

    def test_what_was_imported_before_a_refusal_is_reported(self, tmp_path):
        home = PostureHome(tmp_path / "home")
        bundle = _bundle_with_kev(tmp_path, NOW - timedelta(hours=1))
        _trivy_archive(bundle / "data" / "trivy.tar.gz", "2026-11-19T00:00:00Z")  # from the future: refused
        with pytest.raises(bundle_data.DataImportError) as caught:
            bundle_data.import_items(home, bundle, ("feed:kev", "trivy"), _Db(home), _Feeds(home), None, NOW)
        assert [d["item"] for d in caught.value.imported] == ["feed:kev"]


class TestReviewOf6b29814:
    def test_a_broken_deflate_stream_is_a_clear_refusal(self, tmp_path, monkeypatch):
        import zlib

        class Broken:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def __iter__(self):
                raise zlib.error("invalid stored block lengths")

        monkeypatch.setattr(bundle_data.tarfile, "open", lambda *a, **k: Broken())
        (tmp_path / "out").mkdir()
        with pytest.raises(BundleError, match="cannot be unpacked"):
            bundle_data._unpack(tmp_path / "x.tar.gz", tmp_path / "out", bundle_data.MEMBERS["trivy"])

    def test_any_failure_after_an_import_still_reports_what_went_in(self, tmp_path, monkeypatch):
        home = PostureHome(tmp_path / "home")
        bundle = _bundle_with_kev(tmp_path, NOW - timedelta(hours=1))

        def fails(*args):
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(bundle_data, "_import_scanner", fails)
        with pytest.raises(bundle_data.DataImportError) as caught:
            bundle_data.import_items(home, bundle, ("feed:kev", "trivy"), _Db(home), _Feeds(home), None, NOW)
        assert [d["item"] for d in caught.value.imported] == ["feed:kev"]

    def test_the_same_build_time_with_other_content_is_imported(self, tmp_path):
        """endoflife's build time is its newest release date: an amended table keeps it."""
        import sqlite3

        home = PostureHome(tmp_path / "home")
        _kev_db(home, NOW - timedelta(hours=1))
        bundle = _bundle_with_kev(tmp_path, NOW - timedelta(hours=1))
        assert bundle_data.import_items(home, bundle, ("feed:kev",), None, _Feeds(home), None, NOW) == []
        with sqlite3.connect(bundle / "data" / "feeds" / "kev.db") as db:  # amended, and fetched later
            db.execute("UPDATE meta SET value = ? WHERE key = 'sha256'", ("1" * 64,))
            db.execute("UPDATE meta SET value = ? WHERE key = 'fetched_at'", (NOW.isoformat(),))
        done = bundle_data.import_items(home, bundle, ("feed:kev",), None, _Feeds(home), None, NOW)
        assert [d["item"] for d in done] == ["feed:kev"]
        assert next(s for s in _Feeds(home).status() if s.feed == "kev").sha256 == "1" * 64

    def test_a_swap_that_fails_puts_the_installed_database_back(self, tmp_path, monkeypatch):
        cache, staging = tmp_path / "cache", tmp_path / "staging"
        (cache / "db").mkdir(parents=True)
        (cache / "db" / "trivy.db").write_text("installed")
        (staging / "db").mkdir(parents=True)
        (staging / "db" / "trivy.db").write_text("new")
        real = bundle_data.os.replace

        def replace(source, target):
            if Path(source).parent == staging:
                raise OSError(28, "No space left on device")
            return real(source, target)

        monkeypatch.setattr(bundle_data.os, "replace", replace)
        with pytest.raises(OSError):
            bundle_data._swap(staging, cache)
        assert (cache / "db" / "trivy.db").read_text() == "installed"


def test_the_data_step_plans_what_is_newer_missing_or_amended(tmp_path, monkeypatch):
    from src.posture.data.vulndb import DbStatus
    from src.posture.setup.steps.data import DataStep

    bundle = _bundle_with_kev(tmp_path, NOW)
    _trivy_archive(bundle / "data" / "trivy.tar.gz", "2026-11-17T06:00:00Z")
    trivy_built = datetime(2026, 11, 17, 6, 0, tzinfo=timezone.utc)
    manifest = {"data": {"databases": {"trivy": trivy_built.isoformat()},
                         "feeds": {"kev": {"built": NOW.isoformat(), "records": 3, "sha256": "new"}}}}  # fmt: skip
    (bundle / "manifest.json").write_text(json.dumps(manifest))
    age = timedelta(hours=24)
    dbs = [DbStatus("trivy", trivy_built, age), DbStatus("grype", None, age, "not downloaded")]
    feeds = [feeds_module.FeedStatus("kev", NOW, age, 3, "old")]  # same time, other content
    monkeypatch.setattr(DataStep, "_db", lambda self, ctx: type("D", (), {"status": lambda s, run: dbs})())
    monkeypatch.setattr(DataStep, "_feeds", lambda self, ctx: type("F", (), {"status": lambda s: feeds})())
    ctx = type("C", (), {"settings": type("S", (), {"bundle": bundle})(), "run": None})()
    assert [c.target for c in DataStep().plan(ctx)] == ["feed:kev"]  # trivy is the same: left alone
    feeds[0] = feeds_module.FeedStatus("kev", NOW, age, 3, "new")
    assert [c.target for c in DataStep().plan(ctx)] == []


class TestReviewOf687e219:
    def _tree(self, root: Path, text: str) -> Path:
        (root / "db").mkdir(parents=True)
        (root / "db" / "trivy.db").write_text(text)
        return root

    def test_a_linked_cache_entry_is_replaced_again_and_again_and_never_followed(self, tmp_path):
        cache = tmp_path / "cache"
        cache.mkdir()
        elsewhere = self._tree(tmp_path / "bigger-disk", "theirs")
        (cache / "db").symlink_to(elsewhere / "db")
        for round_ in ("first", "second", "third"):
            bundle_data._swap(self._tree(tmp_path / f"staging-{round_}", round_), cache)
            assert (cache / "db" / "trivy.db").read_text() == round_ and not (cache / "db").is_symlink()
        assert (elsewhere / "db" / "trivy.db").read_text() == "theirs"  # the link was unlinked, not followed
        assert not list(cache.glob(".old-*"))

    def test_a_run_stopped_between_its_two_moves_is_recovered(self, tmp_path, monkeypatch):
        cache = tmp_path / "cache"
        cache.mkdir()
        (cache / ".old-db").mkdir()
        (cache / ".old-db" / "trivy.db").write_text("installed")  # moved aside, the new one never arrived
        staging = self._tree(tmp_path / "staging", "new")
        real = bundle_data.os.replace

        def replace(source, target):  # and this time too, the new one cannot go in
            if Path(source).parent == staging:
                raise OSError(28, "No space left on device")
            return real(source, target)

        monkeypatch.setattr(bundle_data.os, "replace", replace)
        with pytest.raises(OSError):
            bundle_data._swap(staging, cache)
        assert (cache / "db" / "trivy.db").read_text() == "installed"  # recovered, never deleted
        monkeypatch.setattr(bundle_data.os, "replace", real)
        bundle_data._swap(staging, cache)
        assert (cache / "db" / "trivy.db").read_text() == "new" and not (cache / ".old-db").exists()

    def test_a_failed_put_back_says_where_the_installed_data_is(self, tmp_path, monkeypatch):
        cache = self._tree(tmp_path / "cache", "installed")
        staging = self._tree(tmp_path / "staging", "new")
        real = bundle_data.os.replace

        def replace(source, target):
            if Path(target) == cache / "db":  # neither the new one nor the put-back can go in
                raise OSError(28, "No space left on device")
            return real(source, target)

        monkeypatch.setattr(bundle_data.os, "replace", replace)
        with pytest.raises(BundleError, match=r"installed data is at .*\.old-db"):
            bundle_data._swap(staging, cache)
        assert (cache / ".old-db" / "trivy.db").read_text() == "installed"

    def test_the_same_build_time_from_an_earlier_fetch_is_a_replay(self, tmp_path):
        import sqlite3

        home = PostureHome(tmp_path / "home")
        _kev_db(home, NOW - timedelta(hours=1))
        bundle = _bundle_with_kev(tmp_path, NOW - timedelta(hours=1))
        with sqlite3.connect(bundle / "data" / "feeds" / "kev.db") as db:
            db.execute("UPDATE meta SET value = ? WHERE key = 'sha256'", ("1" * 64,))
            db.execute("UPDATE meta SET value = ? WHERE key = 'fetched_at'", ((NOW - timedelta(days=3)).isoformat(),))
        with pytest.raises(BundleError, match="replay"):
            bundle_data.import_items(home, bundle, ("feed:kev",), None, _Feeds(home), None, NOW)

    def test_a_malformed_manifest_does_not_break_the_plan(self, tmp_path, monkeypatch):
        from src.posture.setup.steps.data import DataStep

        bundle = _bundle_with_kev(tmp_path, NOW)
        (bundle / "manifest.json").write_text(json.dumps({"data": {"feeds": ["kev"], "databases": "x"}}))
        monkeypatch.setattr(DataStep, "_db", lambda self, ctx: type("D", (), {"status": lambda s, run: []})())
        monkeypatch.setattr(DataStep, "_feeds", lambda self, ctx: type("F", (), {"status": lambda s: []})())
        ctx = type("C", (), {"settings": type("S", (), {"bundle": bundle})(), "run": None})()
        assert [c.target for c in DataStep().plan(ctx)] == [
            "feed:kev"
        ]  # no time known: offered for the import to judge

    def test_a_null_in_a_feed_s_meta_reads_as_unreadable(self, tmp_path):
        import sqlite3

        home = PostureHome(tmp_path / "home")
        path = _kev_db(home, NOW)
        with sqlite3.connect(path) as db:
            db.execute("UPDATE meta SET value = NULL WHERE key = 'records'")
        kev = next(s for s in _Feeds(home).status() if s.feed == "kev")
        assert kev.built is None and "unreadable" in kev.detail


class TestReviewOf91070cc:
    def test_an_amendment_fetched_in_the_future_is_refused(self, tmp_path):
        import sqlite3

        home = PostureHome(tmp_path / "home")
        _kev_db(home, NOW - timedelta(hours=1))
        bundle = _bundle_with_kev(tmp_path, NOW - timedelta(hours=1))
        with sqlite3.connect(bundle / "data" / "feeds" / "kev.db") as db:
            db.execute("UPDATE meta SET value = ? WHERE key = 'sha256'", ("1" * 64,))
            db.execute("UPDATE meta SET value = ? WHERE key = 'fetched_at'", ((NOW + timedelta(days=30)).isoformat(),))
        with pytest.raises(BundleError, match="replay"):
            bundle_data.import_items(home, bundle, ("feed:kev",), None, _Feeds(home), None, NOW)

    def test_a_stranded_copy_that_cannot_be_put_back_says_where_it_is(self, tmp_path, monkeypatch):
        cache = tmp_path / "cache"
        (cache / ".old-db").mkdir(parents=True)
        (cache / ".old-db" / "trivy.db").write_text("installed")
        (tmp_path / "staging" / "db").mkdir(parents=True)

        def replace(source, target):
            raise OSError(13, "Permission denied")

        monkeypatch.setattr(bundle_data.os, "replace", replace)
        with pytest.raises(BundleError, match=r"installed data is at .*\.old-db"):
            bundle_data._swap(tmp_path / "staging", cache)
        assert (cache / ".old-db" / "trivy.db").read_text() == "installed"


# ── direct tests (CI policy: every public function named by a test) ──


def test_manifest_of_reads_the_manifest_and_an_odd_one_offers_nothing(tmp_path):
    document = {"bundle_version": 1, "data": {"feed:kev": {"built": "2026-11-17T00:00:00+00:00"}}}
    (tmp_path / "manifest.json").write_text(json.dumps(document))
    assert bundle_data.manifest_of(tmp_path) == document
    (tmp_path / "manifest.json").write_text("[1, 2]")
    assert bundle_data.manifest_of(tmp_path) == {}, "valid JSON but not an object"


@pytest.mark.parametrize("problem", ["missing", "not-json"])
def test_manifest_of_refuses_a_manifest_it_cannot_read(tmp_path, problem):
    if problem == "not-json":
        (tmp_path / "manifest.json").write_text("{not json")
    with pytest.raises(BundleError, match="manifest.json cannot be read"):
        bundle_data.manifest_of(tmp_path)

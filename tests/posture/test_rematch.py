"""P2 slice 2: stored host inventories, `posture sbom list|rematch`, and the Elasticsearch sync
that no longer re-sends a finding only because it was seen again.

Re-match parity with real scanners (Trivy 627/234/65, Grype 920 = 920) and the live sync
behaviour are recorded in the slice's commit; here the scanners are stand-ins.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from tests.posture.test_scan import _fake_tool, _fixture, _sbom

from src.posture import sboms
from src.posture.home import PostureHome
from src.posture.toolstore.lockfile import load_lockfile

NOW = datetime.now(timezone.utc)
RUN_ID = "20261114T000000Z-0000abcd"


def _record(host_id: str = "rocky9", collected: datetime = NOW, complete: bool = True, exact: bool = True):
    return sboms.HostInventory(
        host_id,
        f"{host_id}.corp.example",
        collected,
        RUN_ID,
        "rocky 9.8",
        88,
        complete,
        exact={"trivy": exact, "grype": exact},
    )


def _store(home: PostureHome, record: sboms.HostInventory | None = None, scanners=("trivy", "grype")):
    contents = {"trivy": _sbom(88).encode(), "grype": b'{"bomFormat": "CycloneDX", "components": []}'}
    return sboms.save(home, record or _record(), {s: contents[s] for s in scanners})


class TestInventoryStore:
    def test_a_saved_inventory_round_trips_and_snapshots_verified_copies(self, tmp_path):
        home = PostureHome(tmp_path)
        saved = _store(home)
        loaded = sboms.load(home, "ROCKY9")
        assert loaded == saved and sorted(loaded.files) == ["grype", "trivy"] and loaded.retires("grype")
        record, copies = sboms.snapshot(home, "rocky9", ("trivy", "grype"), tmp_path)
        assert record == saved and Path(copies["trivy"]).read_text() == _sbom(88)
        assert Path(copies["trivy"]).parent == tmp_path, "the scanner reads a private copy"
        assert (sboms.host_dir(home, "rocky9") / sboms.RECORD).stat().st_mode & 0o777 == 0o600

    def test_retiring_needs_a_complete_scan_and_an_exact_sbom(self):
        assert _record().retires("trivy")
        assert not _record(complete=False).retires("trivy")
        assert not _record(exact=False).retires("grype")
        assert not sboms.HostInventory("h", "h", NOW, RUN_ID, "x", 1, True).retires("grype"), "unknown = no"

    def test_a_replaced_or_damaged_sbom_is_never_used(self, tmp_path):
        home = PostureHome(tmp_path)
        _store(home)
        sboms.sbom_file(home, "rocky9", "trivy").write_text(_sbom(3))
        _, copies = sboms.snapshot(home, "rocky9", ("trivy", "grype"), tmp_path)
        assert "does not match its inventory record" in copies["trivy"] and isinstance(copies["grype"], Path)

    def test_a_new_scan_removes_the_previous_scans_other_sboms(self, tmp_path):
        home = PostureHome(tmp_path)
        _store(home)
        _store(home, scanners=("trivy",))
        assert not sboms.sbom_file(home, "rocky9", "grype").exists()
        _, copies = sboms.snapshot(home, "rocky9", ("grype",), tmp_path)
        assert "no grype SBOM" in copies["grype"]

    def test_forget_drops_the_inventory(self, tmp_path):
        home = PostureHome(tmp_path)
        _store(home)
        sboms.forget(home, "rocky9")
        assert sboms.load(home, "rocky9") is None and sboms.all_records(home) == ([], [])

    @pytest.mark.parametrize("host_id", ["../x", "a/b", "..", ".hidden", ""])
    def test_host_ids_that_could_leave_the_store_are_refused(self, tmp_path, host_id):
        with pytest.raises(sboms.SbomError):
            sboms.host_dir(PostureHome(tmp_path), host_id)

    def test_links_in_the_store_are_never_followed(self, tmp_path):
        home = PostureHome(tmp_path)
        _store(home)
        elsewhere = tmp_path / "elsewhere"
        sboms.host_dir(home, "rocky9").rename(elsewhere)
        sboms.host_dir(home, "rocky9").symlink_to(elsewhere)
        with pytest.raises(sboms.SbomError, match="symlink"):
            sboms.load(home, "rocky9")
        records, problems = sboms.all_records(home)
        assert records == [] and problems

    def test_grype_matches_are_stripped_from_its_sbom(self):
        stripped = json.loads(
            sboms.strip_matches(b'{"components": [{"name": "x"}], "vulnerabilities": [{"id": "CVE-1"}]}')
        )
        assert stripped == {"components": [{"name": "x"}]}
        with pytest.raises(sboms.SbomError):
            sboms.strip_matches(b'{"vulnerabilities": []}')

    def test_unreadable_moved_and_foreign_records_are_reported_not_used(self, tmp_path):
        home = PostureHome(tmp_path)
        _store(home)
        _store(home, _record("deb12"))
        (sboms.host_dir(home, "deb12") / sboms.RECORD).write_text("{broken")
        copied = sboms.host_dir(home, "copy")
        copied.mkdir(parents=True)
        (copied / sboms.RECORD).write_text((sboms.host_dir(home, "rocky9") / sboms.RECORD).read_text())
        records, problems = sboms.all_records(home)
        assert [r.host_id for r in records] == ["rocky9"], "a copied record does not match the host twice"
        assert any("unreadable inventory record" in p for p in problems)
        assert any("not the record of 'copy'" in p for p in problems)
        with pytest.raises(sboms.SbomError, match="the record is for"):
            sboms.load(home, "copy")


@pytest.fixture
def rematch_setup(posture_home, tmp_path, monkeypatch):
    """A posture home with stand-in scanners that answer `sbom` re-matching."""
    from src.posture import rematch
    from src.posture.service import ServiceContext

    tools = tmp_path / "bin"
    tools.mkdir()
    binaries = {
        "trivy": _fake_tool(tools, "trivy", {"sbom": json.dumps(_fixture("trivy-rocky9.json"))}),
        "grype": _fake_tool(tools, "grype", {"": json.dumps(_fixture("grype-rocky9.json"))}),
    }

    class Store:
        def __init__(self, *args):
            pass

        def materialize(self, tool, destination):
            return binaries[tool]

    fresh = type("Fresh", (), {"require_fresh": lambda self, *a: None})()
    monkeypatch.setattr(rematch, "_vulndb", lambda ctx: fresh)
    monkeypatch.setattr(rematch, "ToolStore", Store)
    monkeypatch.setattr(rematch, "active_lock", lambda ctx: load_lockfile())
    monkeypatch.setattr("src.posture.scanning.active_lock", lambda ctx: load_lockfile())
    return ServiceContext.from_env(), tools


def _trivy_reports(tools: Path, report: dict) -> None:
    _fake_tool(tools, "trivy", {"sbom": json.dumps(report)})


def _open_ids(ctx) -> set[str]:
    from src.posture.findings.store import Filters, FindingsStore

    found = FindingsStore(ctx.home.findings_db).query("default", Filters(limit=500))["findings"]
    return {f["vulnerability"]["id"] for f in found}


class TestRematch:
    def test_stored_inventories_are_rematched_at_their_collection_time(self, rematch_setup):
        from src.posture import rematch
        from src.posture.findings.store import Filters, FindingsStore
        from src.posture.ledger import read_entries
        from src.posture.output import render

        ctx, tools = rematch_setup
        collected = NOW - timedelta(days=2)
        _store(ctx.home, _record(collected=collected))
        data = rematch.rematch(ctx, "tester")
        assert data["results"] == [
            {"host": "rocky9.corp.example", "status": "rematched", "detail": None, "findings": {"trivy": 3, "grype": 5}}
        ]
        assert (tools / "trivy.argv").read_text().startswith("sbom ") and "sbom:" in (tools / "grype.argv").read_text()
        assert data["ingested"]["trivy"]["counts"]["new"] == 3 and data["standing"]["active"] > 0
        seen = FindingsStore(ctx.home.findings_db).query("default", Filters(limit=1))["findings"][0]["posture"]
        assert seen["last_seen"].startswith(collected.strftime("%Y-%m-%dT%H:%M")), "never claims a new sighting"
        sources = [
            e["detail"].get("source", "")
            for e in read_entries(ctx.home.ledger_file)
            if e["action"] == "findings_ingested"
        ]
        assert len(sources) == 2 and all(s.startswith("posture sbom rematch ") for s in sources)
        for fmt in ("json", "table", "summary"):
            assert "rematch" in render("rematch", data, fmt).lower()

    def test_a_withdrawn_finding_retires_only_from_a_complete_exact_inventory(self, rematch_setup):
        from src.posture import rematch

        ctx, tools = rematch_setup
        report = _fixture("trivy-rocky9.json")
        withdrawn = report["Results"][0]["Vulnerabilities"][1]["VulnerabilityID"]
        _store(ctx.home, _record(collected=NOW - timedelta(days=3), complete=False))
        rematch.rematch(ctx, "tester", scanners=("trivy",))
        assert withdrawn in _open_ids(ctx)
        report["Results"][0]["Vulnerabilities"] = [
            v for v in report["Results"][0]["Vulnerabilities"] if v["VulnerabilityID"] != withdrawn
        ]
        _trivy_reports(tools, report)
        partial = rematch.rematch(ctx, "tester", scanners=("trivy",))
        assert partial["results"][0]["status"] == "partial" and "nothing is retired" in partial["results"][0]["detail"]
        assert withdrawn in _open_ids(ctx), "a partial stored scan retires nothing"
        _store(ctx.home, _record(collected=NOW - timedelta(days=3), exact=False))
        rematch.rematch(ctx, "tester", scanners=("trivy",))
        assert withdrawn in _open_ids(ctx), "an SBOM not proven exact retires nothing"
        _store(ctx.home, _record(collected=NOW - timedelta(days=3)))
        assert rematch.rematch(ctx, "tester", scanners=("trivy",))["ingested"]["trivy"]["counts"]["fixed"] == 1
        assert withdrawn not in _open_ids(ctx)

    def test_a_newer_scan_wins_over_an_older_rematch(self, rematch_setup):
        from src.posture import rematch
        from src.posture.scanners import os_packages

        ctx, tools = rematch_setup
        _store(ctx.home, _record(collected=NOW - timedelta(days=3)))
        observations = os_packages.trivy_observations(_fixture("trivy-rocky9.json"), "rocky9")[:1]
        from src.posture.service import ingest_batch

        newer = os_packages.batch(
            "20261114T010000Z-0000beef",
            "trivy",
            "0.76.2",
            NOW - timedelta(hours=1),
            [("rocky9", "r", True)],
            observations,
        )
        ingest_batch(ctx, newer, "a later scan", "tester", sync=False)
        before = _open_ids(ctx)
        data = rematch.rematch(ctx, "tester", scanners=("trivy",))
        assert (
            data["ingested"]["trivy"]["status"] == "failed"
            and "refusing to rewind" in data["ingested"]["trivy"]["warning"]
        )
        assert _open_ids(ctx) == before, "the older inventory changed nothing"

    def test_a_tampered_sbom_fails_that_scanner_only(self, rematch_setup):
        from src.posture import rematch

        ctx, _ = rematch_setup
        _store(ctx.home)
        sboms.sbom_file(ctx.home, "rocky9", "grype").write_text('{"components": []}')
        data = rematch.rematch(ctx, "tester")
        row = data["results"][0]
        assert row["status"] == "partial" and "does not match its inventory record" in row["detail"]
        assert row["findings"] == {"trivy": 3} and "grype" not in data["ingested"], "grype claims nothing"

    def test_an_old_inventory_is_not_rematched(self, rematch_setup):
        from src.posture import rematch

        ctx, _ = rematch_setup
        _store(ctx.home, _record(collected=NOW - timedelta(days=40)))
        data = rematch.rematch(ctx, "tester")
        assert data["results"][0]["status"] == "stale_inventory" and "40 days old" in data["results"][0]["detail"]
        assert data["ingested"] == {} and data["store"] == {"status": "nothing to send"}

    def test_unknown_hosts_and_host_filters(self, rematch_setup):
        from src.posture import rematch

        ctx, _ = rematch_setup
        _store(ctx.home)
        _store(ctx.home, _record("deb12"))
        data = rematch.rematch(ctx, "tester", hosts=("DEB12.corp.example", "nope"), scanners=("grype",))
        assert [(r["host"], r["status"]) for r in data["results"]] == [
            ("deb12.corp.example", "rematched"),
            ("nope", "not_found"),
        ]

    def test_sbom_list_reports_age_and_whether_it_is_used(self, rematch_setup):
        from src.posture import rematch
        from src.posture.output import render

        ctx, _ = rematch_setup
        _store(ctx.home)
        _store(ctx.home, _record("deb12", collected=NOW - timedelta(days=45)))
        data = rematch.sbom_list(ctx)
        assert [(i["host_id"], i["rematchable"]) for i in data["inventories"]] == [("deb12", False), ("rocky9", True)]
        assert "1 older than 30 days" in render("sbom_list", data, "summary")
        assert "STALE" in render("sbom_list", data, "table")


class TestSyncResendsOnlyChanges:
    def _doc(self, state="open", last_seen="2026-11-14T00:00:00.000000Z", run_id=RUN_ID, present=True) -> dict:
        source = {"scanner": "trivy", "present": present, "last_seen": last_seen, "run_id": run_id}
        posture = {
            "fingerprint": "f" * 64,
            "state": state,
            "last_seen": last_seen,
            "fixed_at": None,
            "sources": [source],
        }
        return {"@timestamp": last_seen, "posture": posture, "vulnerability": {"id": "CVE-2026-1"}}

    def test_seen_again_is_stable_and_state_changes_are_not(self):
        from src.posture.store.sync import document_id, stable_digest

        first, later = (
            self._doc(),
            self._doc(last_seen="2026-11-15T00:00:00.000000Z", run_id="20261115T000000Z-0000abcd"),
        )
        assert document_id(first) != document_id(later) and stable_digest(first) == stable_digest(later)
        assert stable_digest(first) != stable_digest(self._doc(state="fixed"))
        assert stable_digest(first) != stable_digest(self._doc(present=False))

    def test_unchanged_findings_are_resent_only_after_the_interval(self):
        from src.posture.store.sync import _due, document_id, stable_digest

        sent = self._doc()
        record = (document_id(sent), stable_digest(sent), sent["posture"]["last_seen"])
        week = timedelta(days=7)
        assert not _due(record, sent, week), "identical"
        assert not _due(record, self._doc(last_seen="2026-11-20T00:00:00.000000Z"), week), "seen again, 6 days"
        assert _due(record, self._doc(last_seen="2026-11-21T00:00:00.000000Z"), week), "heartbeat after 7 days"
        assert _due(record, self._doc(state="reopened", last_seen="2026-11-15T00:00:00.000000Z"), week)
        assert _due(None, sent, week) and _due((record[0][:-1] + "x", None, None), sent, week), "never/old record"

    def test_an_old_sent_record_gains_the_new_columns(self, tmp_path):
        from src.posture.store.sync import _sent_db

        home = PostureHome(tmp_path)
        home.state_dir.mkdir(parents=True)
        with sqlite3.connect(home.state_dir / "store-sync.db") as db:
            db.execute(
                "CREATE TABLE sent (target TEXT NOT NULL, fingerprint TEXT NOT NULL, doc_id TEXT NOT NULL, "
                "PRIMARY KEY (target, fingerprint))"
            )
            db.execute("INSERT INTO sent VALUES ('c/s', 'fp', 'id')")
        with _sent_db(home) as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(sent)")}
            assert {"stable", "last_seen"} <= columns
            assert db.execute("SELECT doc_id, stable FROM sent").fetchall() == [("id", None)]


class TestSyncRoundTrip:
    """sync_findings over a real findings store; only the Elasticsearch client is stood in."""

    def _sync(self, home, monkeypatch, sent: list):
        from src.posture.config.models import ElasticsearchStoreConfig
        from src.posture.store import sync

        def bulk(client, stream, batch):
            sent.append([doc["posture"]["state"] for _, _, doc in batch])
            return [fingerprint for fingerprint, _, _ in batch], []

        monkeypatch.setattr(sync, "_bulk", bulk)
        monkeypatch.setattr(sync, "read_api_key", lambda path: "key")
        monkeypatch.setattr(sync.EsClient, "from_config", classmethod(lambda cls, config, key: object()))
        monkeypatch.setattr(sync, "cluster_info", lambda client: ("9.2.2", "cluster-uuid"))
        config = ElasticsearchStoreConfig(enabled=True, hosts=("https://es.corp.example:9200",), api_key_file="/k")
        return sync.sync_findings(home, config, "default", NOW)

    def test_only_state_changes_are_sent(self, posture_home, monkeypatch):
        from src.posture.scanners import os_packages
        from src.posture.service import ServiceContext, ingest_batch

        ctx = ServiceContext.from_env()
        observations = os_packages.trivy_observations(_fixture("trivy-rocky9.json"), "rocky9")

        def scan(at: datetime, found: list, run: str) -> None:
            batch = os_packages.batch(run, "trivy", "0.76.2", at, [("rocky9", "r", True)], found)
            ingest_batch(ctx, batch, "test", "tester", sync=False)

        sent: list = []
        scan(NOW - timedelta(days=3), observations, "20261111T000000Z-00000001")
        assert self._sync(ctx.home, monkeypatch, sent)["sent"] == 3
        scan(NOW - timedelta(days=2), observations, "20261112T000000Z-00000002")
        assert self._sync(ctx.home, monkeypatch, sent)["sent"] == 3, "new -> open is a state change"
        scan(NOW - timedelta(days=1), observations, "20261113T000000Z-00000003")
        result = self._sync(ctx.home, monkeypatch, sent)
        assert (result["sent"], result["unchanged"]) == (0, 3), "only seen again"
        scan(NOW - timedelta(hours=1), observations[1:], "20261114T000000Z-00000004")
        assert self._sync(ctx.home, monkeypatch, sent)["sent"] == 1 and sent[-1] == ["fixed"]


def test_operators_may_list_and_rematch():
    from src.posture.setup.scripts import OPERATOR_COMMANDS

    assert {"sbom list", "sbom rematch"} <= set(OPERATOR_COMMANDS)


def test_rematch_exit_status():
    from src.posture.cli import _all_rematched

    ok = {"results": [{"status": "rematched"}], "problems": []}
    assert _all_rematched(ok)
    assert _all_rematched({**ok, "results": []}), "nothing stored yet is not a failure"
    assert not _all_rematched({**ok, "results": [{"status": "not_found"}]}), "a named host without an inventory is"
    assert not _all_rematched({**ok, "problems": ["damaged"]})
    assert not _all_rematched({**ok, "results": [{"status": "stale_inventory"}]})

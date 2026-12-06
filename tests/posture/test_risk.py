"""P2 slice 3: prioritisation. CISA's decision tables, the KEV/EPSS/Vulnrichment feeds (parsed
from small files in their real formats), risk on findings (SSVC decision, BOD 26-04 due date),
risk filters, scanner precedence for a finding's stored view, host attributes, and keeping
existing Elasticsearch streams on the current mapping.

The live run (real feeds, three distros, ES 9.2.2) is recorded in the slice's commit.
"""

from __future__ import annotations

import gzip
import io
import json
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.posture.config.models import FeedsConfig, PostureConfig, RiskConfig
from src.posture.enrich import feeds, ssvc
from src.posture.enrich.risk import Enricher
from src.posture.home import PostureHome
from src.posture.inventory.models import Host

NOW = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)
KEV_CVE, PLAIN_CVE, BARE_CVE = "CVE-2026-123158", "CVE-2026-5450", "CVE-2026-99999"
CVE_FEEDS = ("kev", "epss", "vulnrichment")  # the endoflife feed has its own tests (test_lifecycle.py)


class TestDecisionTables:
    def test_both_tables_are_complete(self):
        assert len(ssvc.CISA_COORDINATOR) == 36 and set(ssvc.CISA_COORDINATOR.values()) == {
            "track",
            "track*",
            "attend",
            "act",
        }
        assert len(ssvc.BOD_26_04) == 16 and set(ssvc.TIMELINE_DAYS) == set(ssvc.BOD_26_04.values())

    @pytest.mark.parametrize(
        ("kev", "exposed", "automatable", "impact", "expected"),
        [  # rows of Table 1 on cisa.gov (BOD 26-04), read 2026-11-14
            (True, True, "yes", "total", "3 days & forensic triage"),  # 1
            (True, True, "yes", "partial", "3 days"),  # 2
            (False, True, "yes", "total", "3 days"),  # 5
            (False, True, "no", "partial", "60 days"),  # 8
            (True, False, "yes", "total", "3 days & forensic triage"),  # 9
            (True, False, "no", "partial", "14 days"),  # 12
            (False, False, "no", "total", "fix on system upgrade"),  # 15
        ],
    )
    def test_bod_26_04_matches_cisas_table_1(self, kev, exposed, automatable, impact, expected):
        assert ssvc.timeline(kev, exposed, automatable, impact) == expected

    def test_decisions(self):
        assert ssvc.decision("active", "yes", "total", "high") == "act"
        assert ssvc.decision("none", "no", "partial", "low") == "track"
        assert ssvc.decision("bogus", "no", "partial", "low") is None


# -- feed files in their real formats --------------------------------------------------------


def _kev(path: Path, cves: dict[str, dict]) -> Path:
    entries = [
        {
            "cveID": cve,
            "dateAdded": "2026-11-09",
            "dueDate": "2026-11-12",
            "knownRansomwareCampaignUse": "Unknown",
            "vendorProject": "OpenBSD",
            "product": "OpenSSH",
            **extra,
        }
        for cve, extra in cves.items()
    ] + [{"cveID": "not-a-cve"}, "junk"]
    path.write_text(
        json.dumps(
            {"catalogVersion": "2026.11.13", "dateReleased": "2026-11-13T20:24:18.3008Z", "vulnerabilities": entries}
        )
    )
    return path


def _epss(path: Path, rows: list[str]) -> Path:
    text = "#model_version:v2026.06.15,score_date:2026-11-13T12:03:22Z\ncve,epss,percentile\n" + "\n".join(rows) + "\n"
    path.write_bytes(gzip.compress(text.encode()))
    return path


def _record(cve: str, exploitation="none", automatable="no", impact="partial", provider="CISA-ADP") -> dict:
    options = [{"Exploitation": exploitation}, {"Automatable": automatable}, {"Technical Impact": impact}]
    adp = {
        "providerMetadata": {"shortName": provider},
        "metrics": [{"other": {"type": "ssvc", "content": {"options": options, "timestamp": "2026-11-11T15:06:53Z"}}}],
    }
    return {"cveMetadata": {"cveId": cve}, "containers": {"cna": {}, "adp": [adp]}}


def _vulnrichment(path: Path, records: dict[str, object]) -> Path:
    with tarfile.open(path, "w:gz") as archive:
        for name, record in records.items():
            data = record if isinstance(record, bytes) else json.dumps(record).encode()
            info = tarfile.TarInfo(f"vulnrichment-develop/2026/{name}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


class TestFeedParsers:
    def test_kev(self, tmp_path):
        built, rows = feeds.parse_kev(_kev(tmp_path / "kev.json", {KEV_CVE: {"knownRansomwareCampaignUse": "Known"}}))
        assert built == datetime(2026, 11, 13, 20, 24, 18, 300800, tzinfo=timezone.utc)
        assert rows == [(KEV_CVE, "2026-11-09", "2026-11-12", 1, "OpenBSD", "OpenSSH")], "junk entries dropped"

    def test_epss(self, tmp_path):
        built, rows = feeds.parse_epss(
            _epss(tmp_path / "e.gz", [f"{KEV_CVE},0.189,0.973", "CVE-1,0.5,0.5", f"{PLAIN_CVE},7,0.1"])
        )
        assert built == datetime(2026, 11, 13, 12, 3, 22, tzinfo=timezone.utc) and rows == [(KEV_CVE, 0.189, 0.973)]

    def test_vulnrichment_keeps_only_cisa_ssvc_from_a_stream(self, tmp_path):
        archive = _vulnrichment(
            tmp_path / "v.tar.gz",
            {
                f"{KEV_CVE}.json": _record(KEV_CVE, "active", "no", "total"),
                "CVE-2026-1.json": _record("CVE-2026-1", provider="someone-else"),
                "CVE-2026-2.json": _record("CVE-2026-2", exploitation="maybe"),
                "CVE-2026-3.json": b"{not json",
                "README.md": b"x",
            },
        )
        built, rows = feeds.parse_vulnrichment(archive)
        assert rows == [(KEV_CVE, "active", "no", "total", "2026-11-11T15:06:53Z")] and built is not None


class TestHostileFeeds:
    def test_an_epss_decompression_bomb_fails_the_refresh(self, tmp_path, monkeypatch):
        monkeypatch.setitem(feeds.MAX_EXPANDED_BYTES, "epss", 4096)
        bomb = _epss(tmp_path / "e.gz", [f"CVE-2026-{1000 + i},0.1,0.1" for i in range(2000)])
        with pytest.raises(feeds.FeedError, match="expands beyond"):
            feeds.parse_epss(bomb)

    def test_too_many_records_is_not_the_real_feed(self, tmp_path, monkeypatch):
        monkeypatch.setitem(feeds.MAX_ROWS, "kev", 2)
        with pytest.raises(feeds.FeedError, match="more than 2 records"):
            feeds.parse_kev(_kev(tmp_path / "k.json", {f"CVE-2026-{1000 + i}": {} for i in range(5)}))

    def test_a_tarball_that_expands_too_far_fails(self, tmp_path, monkeypatch):
        monkeypatch.setitem(feeds.MAX_EXPANDED_BYTES, "vulnrichment", 2048)
        archive = _vulnrichment(
            tmp_path / "v.tar.gz", {f"CVE-2026-{1000 + i}.json": _record(f"CVE-2026-{1000 + i}") for i in range(10)}
        )
        with pytest.raises(feeds.FeedError, match="expands beyond"):
            feeds.parse_vulnrichment(archive)


@pytest.fixture
def installed(tmp_path, monkeypatch):
    """A posture home whose feeds were refreshed from local files through Feeds.refresh."""
    home = PostureHome(tmp_path / "ph")
    sources = {
        "kev": _kev(tmp_path / "kev.json", {KEV_CVE: {}}),
        "epss": _epss(tmp_path / "epss.gz", [f"{KEV_CVE},0.189,0.973", f"{PLAIN_CVE},0.02,0.81"]),
        "vulnrichment": _vulnrichment(
            tmp_path / "v.tar.gz",
            {
                f"{KEV_CVE}.json": _record(KEV_CVE, "active", "no", "total"),
                f"{PLAIN_CVE}.json": _record(PLAIN_CVE, "none", "yes", "total"),
            },
        ),
    }

    def fake_download(url, destination, *, max_bytes, timeout, ca_bundle=None):
        feed = next(name for name in sources if name in url)
        destination.write_bytes(sources[feed].read_bytes())
        return type("Downloaded", (), {"path": destination, "sha256": "ab" * 32, "size": destination.stat().st_size})()

    monkeypatch.setattr(feeds, "download", fake_download)
    config = FeedsConfig(
        **{f: {"url": f"https://mirror.corp.example/{f}", "max_age_hours": 24 * 7} for f in feeds.FEEDS}
    )
    done = feeds.Feeds(home, config).refresh(NOW, CVE_FEEDS)
    return home, config, done, sources


class TestRefreshGuards:
    def test_an_older_catalogue_is_refused_as_a_replay(self, installed):
        home, config, _, sources = installed
        document = json.loads(sources["kev"].read_text())
        sources["kev"].write_text(json.dumps({**document, "dateReleased": "2026-10-01T00:00:00Z"}))
        with pytest.raises(feeds.FeedError, match="refusing a replay"):
            feeds.Feeds(home, config).refresh(NOW, ("kev",))

    def test_a_shrunken_feed_is_refused(self, installed):
        home, config, _, sources = installed
        _epss(sources["epss"], [f"{KEV_CVE},0.189,0.973"])
        with pytest.raises(feeds.FeedError, match="down from 2"):
            feeds.Feeds(home, config).refresh(NOW, ("epss",))

    def test_a_future_dated_feed_is_refused(self, installed):
        home, config, _, sources = installed
        document = json.loads(sources["kev"].read_text())
        sources["kev"].write_text(json.dumps({**document, "dateReleased": "2027-01-01T00:00:00Z"}))
        with pytest.raises(feeds.FeedError, match="in the future"):
            feeds.Feeds(home, config).refresh(NOW, ("kev",))

    @pytest.mark.parametrize("content", [b"[" * 300_000, b"\x1f\x8b corrupt gzip"])
    def test_malformed_feeds_fail_as_feed_errors_not_tracebacks(self, installed, content):
        home, config, _, sources = installed
        target = sources["kev"] if content.startswith(b"[") else sources["epss"]
        target.write_bytes(content)
        with pytest.raises(feeds.FeedError):
            feeds.Feeds(home, config).refresh(NOW, ("kev",) if content.startswith(b"[") else ("epss",))

    def test_an_endless_epss_line_is_refused(self, tmp_path):
        path = tmp_path / "e.gz"
        path.write_bytes(
            gzip.compress(b"#score_date:2026-11-13T00:00:00Z\ncve,epss,percentile\n" + b"x" * (feeds.MAX_LINE + 10))
        )
        with pytest.raises(feeds.FeedError, match="longer than"):
            feeds.parse_epss(path)

    def test_a_deeply_nested_vulnrichment_record_is_skipped(self, tmp_path):
        archive = _vulnrichment(
            tmp_path / "v.tar.gz", {"CVE-2026-1.json": b"[" * 300_000, f"{KEV_CVE}.json": _record(KEV_CVE)}
        )
        assert [r[0] for r in feeds.parse_vulnrichment(archive)[1]] == [KEV_CVE]


class TestFeeds:
    def test_refresh_installs_each_feed_and_status_reports_it(self, installed):
        home, config, done, _ = installed
        assert [(d["feed"], d["records"]) for d in done] == [("kev", 1), ("epss", 2), ("vulnrichment", 2)]
        statuses = [s for s in feeds.Feeds(home, config).status() if s.feed in CVE_FEEDS]
        assert all(s.fresh(NOW) for s in statuses) and [s.records for s in statuses] == [1, 2, 2]
        assert (feeds.db_path(home, "kev").stat().st_mode & 0o777) == 0o600

    def test_an_empty_feed_never_replaces_the_current_one(self, installed, monkeypatch):
        home, config, _, sources = installed
        _kev(sources["kev"], {})
        with pytest.raises(feeds.FeedError, match="no usable records") as raised:
            feeds.Feeds(home, config).refresh(NOW, ("kev",))
        assert raised.value.refreshed == ()
        with feeds.FeedReader(home) as reader:
            assert reader.lookup("kev", KEV_CVE) is not None, "the previous KEV data is still there"

    def test_a_failure_names_the_feeds_already_refreshed(self, installed):
        home, config, _, sources = installed
        sources["vulnrichment"].write_bytes(b"not a tarball")
        with pytest.raises(feeds.FeedError, match="vulnrichment") as raised:
            feeds.Feeds(home, config).refresh(NOW, CVE_FEEDS)
        assert raised.value.refreshed == ("kev", "epss")

    def test_freshness(self, tmp_path):
        status = feeds.FeedStatus("kev", NOW - timedelta(hours=50), timedelta(hours=48))
        assert (
            not status.fresh(NOW) and feeds.FeedStatus("kev", None, timedelta(hours=1)).to_dict(NOW)["fresh"] is False
        )
        future = feeds.FeedStatus("kev", NOW + timedelta(days=2), timedelta(hours=48))
        assert not future.fresh(NOW) and "future" in future.to_dict(NOW)["detail"]
        missing = feeds.Feeds(PostureHome(tmp_path), FeedsConfig()).status()
        assert {s.detail for s in missing} == {"not downloaded"}

    def test_a_quiet_kev_just_fetched_stays_fresh(self):
        """CISA went 18 days without a KEV addition (2024-03-07 to 03-25): the newest catalog,
        fetched an hour ago, is current. A mirror re-serving month-old data is not."""
        day = timedelta(hours=48)
        quiet = feeds.FeedStatus("kev", NOW - timedelta(days=18), day, fetched=NOW - timedelta(hours=1))
        dead = feeds.FeedStatus("kev", NOW - timedelta(days=30), day, fetched=NOW - timedelta(hours=1))
        assert quiet.fresh(NOW) and not dead.fresh(NOW)

    def test_feed_urls_must_be_https_except_loopback(self):
        with pytest.raises(ValueError):
            FeedsConfig(kev={"url": "http://mirror.corp.example/kev.json"})
        assert FeedsConfig(kev={"url": "http://127.0.0.1:8899/kev.json"}).kev.url.startswith("http://127.0.0.1")


# -- risk on findings ---------------------------------------------------------------------------


def _finding(cve: str, host: str = "web01", first_seen: str = "2026-11-10T00:00:00.000000Z") -> dict:
    return {
        "host": {"id": host, "name": host},
        "vulnerability": {"id": cve},
        "posture": {"state": "open", "first_seen": first_seen},
    }


def _attributes(home: PostureHome, **hosts: dict) -> None:
    from src.posture import host_attributes

    records = [
        Host(
            name=n,
            host_id=n,
            fqdn=None,
            addresses=("192.0.2.1",),
            groups=(),
            asset_class=a.get("asset_class", "unknown"),
            connection=None,
            publicly_exposed=a.get("exposed"),
            mission_impact=a.get("impact"),
        )
        for n, a in hosts.items()
    ]
    host_attributes.record(home, records, NOW)


def _enricher(home: PostureHome, **risk) -> Enricher:
    return Enricher(home, PostureConfig(risk=RiskConfig(**risk)), NOW)


class TestRisk:
    def test_a_kev_finding_on_an_exposed_critical_host_is_act_due_in_three_days(self, installed):
        home = installed[0]
        _attributes(home, web01={"exposed": True, "impact": "high"})
        with _enricher(home) as enricher:
            risk = enricher.risk(_finding(KEV_CVE))
        assert risk["kev"] == {
            "listed": True,
            "date_added": "2026-11-09",
            "due_date": "2026-11-12",
            "ransomware": False,
            "as_of": "2026-11-13",
        }
        assert risk["epss"] == {"score": 0.189, "percentile": 0.973}
        assert (risk["ssvc"]["exploitation"], risk["ssvc"]["decision"], risk["ssvc"]["missing"]) == (
            "active",
            "act",
            [],
        )
        assert risk["sla"]["timeline"] == "3 days & forensic triage" and risk["sla"]["forensic_triage"]
        assert (risk["sla"]["start"], risk["sla"]["due"]) == ("2026-11-09", "2026-11-12"), "KEV listing came first"

    def test_the_clock_starts_at_the_first_sighting_when_that_came_first(self, installed):
        home = installed[0]
        _attributes(home, web01={"exposed": False})
        with _enricher(home) as enricher:
            sla = enricher.risk(_finding(PLAIN_CVE, first_seen="2026-11-01T08:00:00Z"))["sla"]
        assert (sla["timeline"], sla["start"], sla["due"]) == ("60 days", "2026-11-01", "2026-12-31")

    def test_unstated_exposure_takes_the_stricter_timeline_and_says_so(self, installed):
        home = installed[0]
        with _enricher(home) as enricher:
            sla = enricher.risk(_finding(PLAIN_CVE))["sla"]
        assert sla["exposure_assumed"] and sla["publicly_exposed"] and sla["timeline"] == "3 days"

    def test_mission_impact_comes_from_the_host_then_its_class_then_the_default(self, installed):
        home = installed[0]
        _attributes(home, a={"impact": "low"}, b={"asset_class": "server_critical"}, c={})
        with _enricher(
            home, mission_impact_by_asset_class={"server_critical": "high"}, mission_impact_default="medium"
        ) as e:
            got = [
                (
                    e.risk(_finding(KEV_CVE, h))["ssvc"]["mission_impact"],
                    e.risk(_finding(KEV_CVE, h))["ssvc"]["mission_impact_from"],
                )
                for h in "abc"
            ]
        assert got == [("low", "host"), ("high", "asset class server_critical"), ("medium", "default")]

    def test_unknown_points_give_no_decision_and_the_stricter_due_date(self, installed):
        home = installed[0]
        with _enricher(home) as enricher:
            risk = enricher.risk(_finding(BARE_CVE))
        assert risk["kev"]["listed"] is False and risk["epss"] is None
        assert risk["ssvc"]["decision"] is None
        assert set(risk["ssvc"]["missing"]) == {"exploitation", "automatable", "technical_impact"}
        sla = risk["sla"]
        assert sla["assumed"] == ["publicly_exposed", "automatable", "technical_impact"]
        assert (sla["timeline"], sla["due"]) == ("3 days", "2026-11-13"), "not exposed? unknown: exposed, yes, total"

    def test_a_kev_listing_without_vulnrichment_still_gets_a_due_date(self, installed):
        home = installed[0]
        _attributes(home, web01={"exposed": False})
        feeds.db_path(home, "vulnrichment").unlink()
        with _enricher(home) as enricher:
            sla = enricher.risk(_finding(KEV_CVE))["sla"]
        assert sla["timeline"] == "3 days & forensic triage" and sla["due"] == "2026-11-12"
        assert sla["assumed"] == ["automatable", "technical_impact"]

    def test_without_a_usable_kev_catalogue_nothing_claims_not_in_kev(self, installed):
        home = installed[0]
        _attributes(home, web01={"exposed": False, "impact": "high"})
        feeds.db_path(home, "kev").unlink()
        with _enricher(home) as enricher:
            risk = enricher.risk(_finding(PLAIN_CVE))
            listed_elsewhere = enricher.risk(_finding(KEV_CVE))
        assert risk["kev"]["listed"] is None
        assert risk["ssvc"]["exploitation"] is None and risk["ssvc"]["decision"] is None, (
            "Vulnrichment's none is not trusted"
        )
        assert listed_elsewhere["ssvc"]["exploitation"] == "active", "Vulnrichment may still raise it"
        assert "in_kev" in risk["sla"]["assumed"] and risk["sla"]["timeline"] == "3 days & forensic triage"

    def test_a_stale_kev_catalogue_is_unknown_but_its_listings_still_count(self, installed):
        home = installed[0]
        with Enricher(home, PostureConfig(), NOW + timedelta(days=30)) as enricher:
            unlisted, listed = enricher.risk(_finding(PLAIN_CVE)), enricher.risk(_finding(KEV_CVE))
        assert unlisted["kev"] == {"listed": None, "as_of": "2026-11-13"}
        assert listed["kev"]["listed"] is True

    def test_fixed_findings_have_no_due_date(self, installed):
        document = {**_finding(KEV_CVE), "posture": {"state": "fixed", "first_seen": "2026-11-10T00:00:00Z"}}
        with _enricher(installed[0]) as enricher:
            assert "sla" not in enricher.risk(document)

    def test_non_cve_findings_have_no_risk_and_documents_are_not_changed(self, installed):
        home = installed[0]
        document = _finding("RHSA-2026:1234")
        with _enricher(home) as enricher:
            assert enricher.risk(document) is None and enricher.enrich(document) is document
            enriched = enricher.enrich(_finding(KEV_CVE))
            stored = enricher.enrich(_finding(KEV_CVE), for_store=True)
        assert "risk" in enriched["posture"] and "risk" not in _finding(KEV_CVE)["posture"]
        assert stored["posture"]["risk"]["epss"] == {"percentile_floor": 0.95}, "Elasticsearch gets the band"

    def test_no_sla_when_the_policy_is_off(self, installed):
        with _enricher(installed[0], sla_policy="none") as enricher:
            assert "sla" not in enricher.risk(_finding(KEV_CVE))


class TestHostAttributes:
    def test_record_merges_and_load_ignores_junk(self, tmp_path):
        from src.posture import host_attributes

        home = PostureHome(tmp_path)
        _attributes(home, a={"exposed": True})
        _attributes(home, b={"impact": "high"})
        loaded = host_attributes.load(home)
        assert loaded["a"].publicly_exposed is True and loaded["b"].mission_impact == "high"
        (home.state_dir / host_attributes.FILE).write_text(
            '{"x": {"publicly_exposed": "yes", "mission_impact": "huge"}}'
        )
        assert (
            host_attributes.load(home)["x"].publicly_exposed is None
            and host_attributes.load(home)["x"].mission_impact is None
        )

    @pytest.mark.parametrize(
        ("value", "expected"),
        [(True, True), ("yes", True), ("False", False), ("0", False), ("maybe", None), (None, None)],
    )
    def test_inventory_flags_are_read_strictly(self, value, expected):
        from src.posture.inventory.ansible_source import _choice, _flag

        assert _flag(value) is expected
        assert _choice("HIGH", ("low", "medium", "high")) == "high" and _choice("critical", ("low",)) is None


# -- risk in queries -----------------------------------------------------------------------------


@pytest.fixture
def ingested(installed, posture_home, monkeypatch):
    """Findings for two hosts in the store, the feeds installed in the same home."""
    import shutil

    from src.posture.scanners import os_packages
    from src.posture.service import ServiceContext, ingest_batch

    # risk is computed at ingest, so ingest at NOW, the feeds' own clock: at the wall clock the KEV
    # fixture (released 2026-11-13T20:24Z) went stale 48 h later and every due date became the
    # strictest one. `now` is a per-instance field: set it here, patching the class does nothing.
    ctx = ServiceContext(home=ServiceContext.from_env().home, now=lambda: NOW)
    shutil.copytree(feeds.feed_dir(installed[0]), feeds.feed_dir(ctx.home))
    _attributes(ctx.home, web01={"exposed": True, "impact": "high"}, db01={"exposed": False, "impact": "low"})

    def observation(cve, host, package):
        return {
            "host_id": host,
            "layer": "os_packages",
            "vulnerability": {"id": cve, "severity": "low"},
            "package": {"name": package, "version": "1"},
        }

    found = [
        observation(KEV_CVE, "web01", "openssh"),
        observation(PLAIN_CVE, "web01", "libc6"),
        observation(PLAIN_CVE, "db01", "libc6"),
        observation(BARE_CVE, "db01", "zlib"),
    ]
    batch = os_packages.batch(
        "20261114T000000Z-0000abcd",
        "trivy",
        "1",
        NOW - timedelta(days=1),
        [("web01", "web01", True), ("db01", "db01", True)],
        found,
    )
    ingest_batch(ctx, batch, "test", "tester", sync=False)
    return ctx


class TestQueries:
    def _query(self, ctx, **wanted):
        from src.posture.enrich.views import risk_filters
        from src.posture.service import findings_query, make_filters

        return findings_query(ctx, make_filters(limit=wanted.pop("limit", 50)), risk_filters(**wanted))

    def test_every_listed_finding_carries_its_risk(self, ingested):
        result = self._query(ingested)
        assert result["total"] == 4 and all(
            "risk" in f["posture"] for f in result["findings"] if f["vulnerability"]["id"].startswith("CVE")
        )

    def test_risk_filters(self, ingested, monkeypatch):
        from src.posture.service import ServiceContext

        assert [f["vulnerability"]["id"] for f in self._query(ingested, kev_only=True)["findings"]] == [KEV_CVE]
        acts = self._query(ingested, decisions=("act",))
        assert acts["total"] == 1 and acts["filters"]["decisions"] == ["act"]
        monkeypatch.setattr(ServiceContext, "now", lambda self: NOW)
        due = self._query(ingested, due_within_days=7)
        assert {(f["host"]["id"], f["vulnerability"]["id"]) for f in due["findings"]} == {
            ("web01", KEV_CVE),
            ("web01", PLAIN_CVE),
        }
        page = self._query(ingested, decisions=("track", "attend", "act", "track*"), limit=1)
        assert page["total"] == 3 and page["returned"] == 1, "filtered, then paginated"

    def test_bad_risk_filters_are_refused(self):
        from src.posture.enrich.views import risk_filters
        from src.posture.errors import FindingsError

        with pytest.raises(FindingsError):
            risk_filters(decisions=("urgent",))
        with pytest.raises(FindingsError):
            risk_filters(due_within_days=-1)

    def test_show_and_renderers(self, ingested):
        from src.posture.output import render
        from src.posture.service import findings_show

        result = self._query(ingested, kev_only=True)
        fingerprint = result["findings"][0]["posture"]["fingerprint"]
        assert "KEV act due 2026-11-12" in render("findings", result, "table")
        shown = findings_show(ingested, fingerprint[:12])
        text = render("finding", shown, "table")
        assert "listed 2026-11-09" in text and "act (active/no/total/high from host)" in text
        assert "risk: KEV act due 2026-11-12" in render("finding", shown, "summary")


class TestScannerPrecedence:
    def test_trivys_view_is_kept_while_trivy_still_reports_the_finding(self, posture_home):
        from src.posture.findings.store import Filters, FindingsStore
        from src.posture.scanners import os_packages
        from src.posture.service import ServiceContext, ingest_batch

        ctx = ServiceContext.from_env()

        def ingest(scanner, severity, run, at, found=True):
            o = [
                {
                    "host_id": "h",
                    "layer": "os_packages",
                    "vulnerability": {"id": KEV_CVE, "severity": severity},
                    "package": {"name": "openssh", "version": "1"},
                }
            ]
            batch = os_packages.batch(
                run,
                scanner,
                "1",
                datetime.now(timezone.utc) - timedelta(hours=at),
                [("h", "h", True)],
                o if found else [],
            )
            ingest_batch(ctx, batch, "t", "t", sync=False)

        def severity():
            return FindingsStore(ctx.home.findings_db).query("default", Filters())["findings"][0]["vulnerability"][
                "severity"
            ]

        ingest("trivy", "high", "20261114T000000Z-00000001", 5)
        ingest("grype", "info", "20261114T000000Z-00000002", 5)
        assert severity() == "high", "grype ingested last, trivy ranks first"
        ingest("grype", "info", "20261114T000000Z-00000003", 4)
        assert severity() == "high"
        ingest("trivy", "high", "20261114T000000Z-00000004", 3, found=False)
        ingest("grype", "low", "20261114T000000Z-00000005", 2)
        assert severity() == "low", "trivy no longer reports it: grype's view"

    def test_a_scanner_not_heard_from_for_two_weeks_no_longer_outranks(self, posture_home):
        from src.posture.findings.store import Filters, FindingsStore
        from src.posture.scanners import os_packages
        from src.posture.service import ServiceContext, ingest_batch

        ctx = ServiceContext.from_env()
        now = datetime.now(timezone.utc)

        def ingest(scanner, severity, run, days_ago):
            o = [
                {
                    "host_id": "h",
                    "layer": "os_packages",
                    "vulnerability": {"id": KEV_CVE, "severity": severity},
                    "package": {"name": "x", "version": "1"},
                }
            ]
            batch = os_packages.batch(run, scanner, "1", now - timedelta(days=days_ago), [("h", "h", True)], o)
            ingest_batch(ctx, batch, "t", "t", sync=False)

        ingest("trivy", "high", "20261101T000000Z-00000001", 20)
        ingest("grype", "low", "20261114T000000Z-00000002", 1)
        found = FindingsStore(ctx.home.findings_db).query("default", Filters())["findings"][0]
        assert found["vulnerability"]["severity"] == "low", "trivy was last seen 19 days earlier"


class TestMappingGaps:
    def test_field_paths_and_gaps(self):
        from src.posture.store.assets import desired_fields, field_paths

        wanted = desired_fields()
        assert {"posture.risk.ssvc.decision", "posture.risk.sla.due", "posture.fix.state"} <= wanted
        assert field_paths({"a": {"properties": {"b": {"type": "keyword"}}}}) == {"a", "a.b"}


# ── direct tests (CI policy: every public function named by a test) ──


def test_check_replacement_accepts_newer_data_at_most_a_tenth_smaller():
    current = feeds.FeedStatus("kev", NOW - timedelta(days=1), timedelta(days=7), records=100)
    feeds.check_replacement(current, "kev", NOW, 90, NOW)
    feeds.check_replacement(current, "kev", NOW + timedelta(minutes=5), 100, NOW)  # within the clock skew
    feeds.check_replacement(current, "kev", current.built, 100, NOW)  # the same build time is no replay
    feeds.check_replacement(feeds.FeedStatus("kev", None, timedelta(days=7)), "kev", None, 1, NOW)  # nothing installed


@pytest.mark.parametrize(
    ("built", "records", "reason"),
    [(NOW + timedelta(hours=1), 100, "in the future"), (NOW - timedelta(days=2), 100, "refusing a replay"),
     (NOW, 89, "89 records, down from 100")],
)  # fmt: skip
def test_check_replacement_refuses_future_older_or_much_smaller_data(built, records, reason):
    current = feeds.FeedStatus("kev", NOW - timedelta(days=1), timedelta(days=7), records=100)
    with pytest.raises(feeds.FeedError, match=reason):
        feeds.check_replacement(current, "kev", built, records, NOW)

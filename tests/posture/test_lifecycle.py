"""P3: OS end-of-life status (src/posture/lifecycle.py) and the endoflife feed. The endoflife.date
rows below are as the API returned them on 2026-11-14 (Debian 12: regular support ended
2026-07-11, security support until 2028-06-30), trimmed to the fields posture reads; rows marked
synthetic exercise value forms the API uses for other products. The live run is in the commit."""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.posture import lifecycle, sboms
from src.posture.config.models import FeedsConfig
from src.posture.enrich import feeds
from src.posture.findings.store import Filters, FindingsStore
from src.posture.service import ServiceContext

NOW = datetime(2026, 11, 14, 12, tzinfo=timezone.utc)
TODAY = NOW.date()
DEBIAN = [
    {"cycle": "13", "support": "2028-08-09", "eol": "2030-06-30", "extendedSupport": "2035-06-30",
     "latest": "13.7", "latestReleaseDate": "2026-09-12", "releaseDate": "2025-08-09"},
    {"cycle": "12", "support": "2026-07-11", "eol": "2028-06-30", "extendedSupport": "2033-06-30",
     "latest": "12.15", "latestReleaseDate": "2026-07-11", "releaseDate": "2023-06-10"},
    {"cycle": "11", "support": "2024-08-14", "eol": "2026-08-31", "extendedSupport": "2031-06-30",
     "latest": "11.11", "latestReleaseDate": "2024-08-31", "releaseDate": "2021-08-14"},
    {"cycle": "../x", "eol": "2020-01-01"},  # synthetic: not a cycle name, dropped
]  # fmt: skip
UBUNTU = [
    {"cycle": "24.04", "support": "2029-05-31", "eol": "2029-05-31", "extendedSupport": "2036-04-25",
     "releaseDate": "2024-04-25"},
    {"cycle": "22.04", "support": "2024-09-30", "eol": "2027-06-01", "extendedSupport": "2032-04-21",
     "latest": "22.04.5", "latestReleaseDate": "2024-09-12", "releaseDate": "2022-04-21"},
    {"cycle": "16.04", "support": "2021-04-02", "eol": "2021-04-02", "extendedSupport": "2026-04-02",
     "latest": "16.04.7", "latestReleaseDate": "2020-08-13", "releaseDate": "2016-04-21"},
]  # fmt: skip
CENTOS_STREAM = [
    {"cycle": "9", "support": "2027-05-31", "eol": "2027-05-31", "releaseDate": "2021-09-15"},
    {"cycle": "8", "support": "2024-05-31", "eol": "2024-05-31", "releaseDate": "2019-09-24"},
]
# synthetic, for the other products; its release date makes the data current at NOW
OTHER = [{"cycle": "1", "eol": "2099-01-01", "latestReleaseDate": "2026-11-10", "releaseDate": "2020-01-01"}]


def _record(os_name: str, host: str = "h", collected: datetime = NOW) -> sboms.HostInventory:
    return sboms.HostInventory(host, host, collected, "20261114T000000Z-0000abcd", os_name, 10, True)


def _row(cycle: str, rows: list[dict]) -> dict:
    parsed = {r["cycle"]: r for r in rows}[cycle]
    return {k: feeds._lifecycle(parsed.get(v)) for k, v in (("support", "support"), ("eol", "eol"),
                                                            ("extended", "extendedSupport"))}  # fmt: skip


@pytest.mark.parametrize(
    ("os_name", "expected"),
    [
        ("debian 12.15", ("debian", "12")),
        ("ubuntu 24.04", ("ubuntu", "24.04")),
        ("rocky 9.8", ("rocky-linux", "9")),
        ("alpine 3.20.3", ("alpine-linux", "3.20")),
        ("amazon 2023.6.20241010", ("amazon-linux", "2023")),
        ("amazon 2 (Karoo)", ("amazon-linux", "2")),
        ("amazon AMI release 2018.03", ("amazon-linux", "2018.03")),  # Amazon Linux 1: its own cycle
        ("centos-stream 9", ("centos-stream", "9")),  # what Trivy reports for Stream
        ("centos 7.9.2009", ("centos", "7")),
        ("sles 15.6", ("sles", "15.6")),
        ("sles 15", ("sles", "15.0")),
        ("redhat 9.4", ("rhel", "9")),
        ("windows 11", None),
        ("debian", None),
    ],
)
def test_os_names_map_to_release_cycles(os_name, expected):
    assert lifecycle.cycle_of(os_name) == expected


class TestAssess:
    def test_regular_support_ended_is_low(self):
        status, found = lifecycle.assess(_record("debian 12.15"), _row("12", DEBIAN), TODAY)
        assert status == "support_ended" and found[0]["rule"]["id"] == lifecycle.RULE
        assert found[0]["rule"]["severity"] == "low" and "until 2028-06-30" in found[0]["title"]
        assert found[0]["package"]["path"] == "debian 12", "the cycle, stable across point releases"

    def test_past_end_of_life_is_high_and_names_paid_extended_support(self):
        status, found = lifecycle.assess(_record("debian 11.11"), _row("11", DEBIAN), TODAY)
        assert status == "eol" and found[0]["rule"]["severity"] == "high"
        assert "ended on 2026-08-31" in found[0]["title"] and "paid extended support" in found[0]["title"]
        assert "until 2031-06-30" in found[0]["title"]

    def test_extended_support_over_too_means_no_fixes(self):
        status, found = lifecycle.assess(_record("ubuntu 16.04"), _row("16.04", UBUNTU), TODAY)
        assert status == "eol" and "no fixes will come" in found[0]["title"]

    def test_ubuntu_standard_support_end_with_esm(self):
        _, found = lifecycle.assess(_record("ubuntu 22.04"), _row("22.04", UBUNTU), date(2027, 6, 2))
        assert found[0]["rule"]["severity"] == "high" and "(ESM/ELS/LTSS) until 2032-04-21" in found[0]["title"]

    def test_end_of_life_soon_is_medium(self):
        status, found = lifecycle.assess(_record("debian 12.15"), _row("12", DEBIAN), date(2028, 3, 1))
        assert status == "eol_soon" and "121 days" in found[0]["title"] and found[0]["rule"]["id"] == lifecycle.RULE

    def test_supported(self):
        assert lifecycle.assess(_record("debian 13.7"), _row("13", DEBIAN), TODAY) == ("supported", [])
        assert lifecycle.assess(_record("ubuntu 24.04"), _row("24.04", UBUNTU), TODAY) == ("supported", [])

    def test_boolean_values(self):  # synthetic rows: products that give true/false instead of dates
        row = {"support": "true", "eol": "false", "extended": None}
        assert lifecycle.assess(_record("fedora 41"), row, TODAY) == ("supported", [])
        status, found = lifecycle.assess(_record("fedora 39"), {**row, "eol": "true"}, TODAY)
        assert status == "eol" and "no fixes will come" in found[0]["title"]

    def test_unknown_is_never_supported(self):
        assert lifecycle.assess(_record("windows 11"), None, TODAY) == ("unknown", [])


class TestParse:
    def test_drops_bad_cycles_and_dates_the_data_by_its_newest_release(self, tmp_path):
        path = tmp_path / "debian.json"
        path.write_text(json.dumps(DEBIAN))
        built, rows = feeds.parse_endoflife("debian", path)
        assert [r[1] for r in rows] == ["13", "12", "11"] and rows[1][2:5] == ("2026-07-11", "2028-06-30", "2033-06-30")
        assert built == datetime(2026, 9, 12, tzinfo=timezone.utc)

    @pytest.mark.parametrize(
        ("content", "message"),
        [
            ('{"not": "a list"}', "not a list"),
            ("[]", "no release cycles"),
            (json.dumps([{"cycle": "../x"}]), "no release cycles"),
            (json.dumps([{"cycle": str(n)} for n in range(feeds.MAX_CYCLES + 1)]), "more than"),
        ],
    )
    def test_refuses_unusable_files(self, tmp_path, content, message):
        path = tmp_path / "p.json"
        path.write_text(content)
        with pytest.raises(feeds.FeedError, match=message):
            feeds.parse_endoflife("debian", path)


@pytest.fixture
def eol(posture_home, monkeypatch):
    """(ctx at NOW, products served, refresh()): the endoflife feed from local files, one per product."""
    products = dict.fromkeys(feeds.EOL_PRODUCTS, OTHER) | {
        "debian": DEBIAN, "ubuntu": UBUNTU, "centos-stream": CENTOS_STREAM,
    }  # fmt: skip
    fetched: list[str] = []

    def fake_download(url, destination, *, max_bytes, timeout, ca_bundle=None):
        fetched.append(url)
        product = url.rsplit("/", 1)[1].removesuffix(".json")
        destination.write_text(json.dumps(products[product]))
        return type("D", (), {"path": destination, "sha256": "ab" * 32, "size": destination.stat().st_size})()

    monkeypatch.setattr(feeds, "download", fake_download)
    ctx = ServiceContext.from_env(now=lambda: NOW)

    def refresh(config: FeedsConfig | None = None):
        return feeds.Feeds(ctx.home, config or FeedsConfig()).refresh(NOW, ("endoflife",))

    return ctx, products, refresh, fetched


def _at(ctx: ServiceContext, moment: datetime) -> ServiceContext:
    return ServiceContext(home=ctx.home, now=lambda: moment, resolver=ctx.resolver)


def _lifecycle_findings(ctx, states=("new", "open", "reopened")) -> list[dict]:
    store = FindingsStore(ctx.home.findings_db)
    return store.query("default", Filters(layers=("os_patches",), scanner=lifecycle.SCANNER, states=states))["findings"]


class TestRefresh:
    def test_fetches_one_file_per_product(self, eol):
        ctx, _, refresh, fetched = eol
        done = refresh()
        assert len(fetched) == len(feeds.EOL_PRODUCTS) and fetched[0] == "https://endoflife.date/api/debian.json"
        assert done[0]["feed"] == "endoflife" and done[0]["built"].startswith("2026-11-10"), "newest release, not now"
        with feeds.FeedReader(ctx.home) as reader:
            assert reader.lifecycle("debian", "12")["eol"] == "2028-06-30"
            assert reader.lifecycle("debian", "99") is None

    def test_a_product_emptied_or_shrunk_is_refused_and_the_data_kept(self, eol):
        ctx, products, refresh, _ = eol
        refresh()
        products["ubuntu"] = []
        with pytest.raises(feeds.FeedError, match="ubuntu: no release cycles"):
            refresh()
        products["ubuntu"] = UBUNTU[:1]
        with pytest.raises(feeds.FeedError, match="ubuntu: 1 release cycles, down from 3"):
            refresh()
        with feeds.FeedReader(ctx.home) as reader:
            assert reader.lifecycle("ubuntu", "22.04") is not None

    def test_a_base_url_with_a_query_is_refused_by_the_config(self):
        with pytest.raises(ValueError, match="a query or a fragment"):
            FeedsConfig(endoflife={"url": "https://mirror.corp.example/eol/?token=x", "max_age_hours": 720})


class TestEvaluate:
    def test_ingests_findings_and_skips_unknown_oses(self, eol):
        ctx, _, refresh, _ = eol
        refresh()
        records = [_record("debian 12.15", "deb12"), _record("ubuntu 24.04", "ubu"), _record("windows 11", "win")]
        result = lifecycle.evaluate(ctx, records, "tester", "test")
        assert result["hosts"] == {"deb12": "support_ended", "ubu": "supported", "win": "unknown"}
        assert result["run_id"].endswith("-lifecycle") and "stale" not in result
        assert [(f["host"]["id"], f["rule"]["id"]) for f in _lifecycle_findings(ctx)] == [("deb12", lifecycle.RULE)]

    def test_a_release_that_gets_worse_escalates_the_same_finding(self, eol):
        ctx, _, refresh, _ = eol
        refresh()
        lifecycle.evaluate(ctx, [_record("debian 12.15", "deb12")], "t", "t")
        later = _at(ctx, datetime(2028, 1, 5, tzinfo=timezone.utc))
        result = lifecycle.evaluate(later, [_record("debian 12.15", "deb12", later.now())], "t", "t")
        assert result["hosts"] == {"deb12": "eol_soon"} and result["counts"].get("fixed", 0) == 0
        (finding,) = _lifecycle_findings(ctx)
        assert finding["rule"]["severity"] == "medium" and "days" in finding["posture"]["untrusted"]["title"]

    def test_an_upgrade_retires_the_old_release(self, eol):
        ctx, _, refresh, _ = eol
        refresh()
        lifecycle.evaluate(ctx, [_record("debian 12.15", "deb12")], "t", "t")
        later = _at(ctx, NOW + timedelta(hours=1))
        result = lifecycle.evaluate(later, [_record("debian 13.7", "deb12", later.now())], "t", "t")
        assert result["counts"]["fixed"] == 1 and _lifecycle_findings(ctx) == []

    def test_a_move_to_an_os_posture_cannot_assess_retires_the_old_release(self, eol):
        ctx, _, refresh, _ = eol
        refresh()
        lifecycle.evaluate(ctx, [_record("centos-stream 8", "cs")], "t", "t")
        assert [f["rule"]["severity"] for f in _lifecycle_findings(ctx)] == ["high"]
        later = _at(ctx, NOW + timedelta(hours=1))
        result = lifecycle.evaluate(later, [_record("photon 5.0", "cs", later.now())], "t", "t")
        assert result["hosts"] == {"cs": "unknown"} and result["counts"]["fixed"] == 1

    def test_a_cycle_missing_from_the_feed_keeps_the_finding(self, eol):
        ctx, products, refresh, _ = eol
        refresh()
        lifecycle.evaluate(ctx, [_record("debian 12.15", "deb12")], "t", "t")
        result = lifecycle.evaluate(_at(ctx, NOW + timedelta(hours=1)), [_record("debian 12.16", "deb12")], "t", "t")
        assert result["hosts"] == {"deb12": "support_ended"}
        assert lifecycle.evaluate(ctx, [_record("debian 7.11", "old")], "t", "t")["status"] == "nothing assessed"
        assert len(_lifecycle_findings(ctx)) == 1

    def test_stale_data_still_gives_verdicts_with_a_warning(self, eol):
        ctx, _, refresh, _ = eol
        refresh()  # built 2026-11-10, max age 30 days
        far = _at(ctx, NOW + timedelta(days=90))
        result = lifecycle.evaluate(far, [_record("debian 12.15", "deb12", far.now())], "t", "t")
        assert (
            result["hosts"] == {"deb12": "support_ended"} and "as of 2026-11-10 is past its max age" in result["stale"]
        )


def test_without_the_feed_nothing_is_claimed(posture_home):
    ctx = ServiceContext.from_env(now=lambda: NOW)
    result = lifecycle.evaluate(ctx, [_record("debian 12.15")], "t", "t")
    assert result["status"].startswith("no endoflife data") and result["hosts"] == {}
    assert not Path(ctx.home.findings_db).exists()


class TestHooks:
    def test_scan_assesses_only_inventories_this_run_stored(self, eol, monkeypatch):
        from src.posture import scanning

        ctx, _, refresh, _ = eol
        refresh()
        sboms.save(ctx.home, _record("debian 12.15", "deb12"), {"trivy": b'{"bomFormat": "CycloneDX"}'})
        hosts = (type("H", (), {"host_id": "deb12"})(), type("H", (), {"host_id": "absent"})())
        assert scanning._lifecycle(ctx, hosts, "t", "another-run") == {}
        result = scanning._lifecycle(ctx, hosts, "t", "20261114T000000Z-0000abcd")
        assert result["hosts"] == {"deb12": "support_ended"}

    def test_rematch_evaluates_even_when_vulnerability_data_is_stale(self, eol, monkeypatch):
        from src.posture import rematch
        from src.posture.data.vulndb import DataError

        ctx, _, refresh, _ = eol
        refresh()
        sboms.save(ctx.home, _record("debian 11.11", "deb11"), {"trivy": b'{"bomFormat": "CycloneDX"}'})
        old = _record("debian 12.15", "old", NOW - timedelta(days=60))  # too old to describe the host
        sboms.save(ctx.home, old, {"trivy": b'{"bomFormat": "CycloneDX"}'})

        def stale(*_):
            raise DataError("trivy database is stale")

        monkeypatch.setattr(rematch, "_vulndb", lambda c: type("V", (), {"require_fresh": stale})())
        with pytest.raises(DataError, match=r"stale \(end-of-life status evaluated anyway: ingested: deb11 eol\)"):
            rematch.rematch(ctx, "t")
        assert [f["host"]["id"] for f in _lifecycle_findings(ctx)] == ["deb11"]


def test_the_feed_is_part_of_data_refresh():
    assert "endoflife" in feeds.FEEDS and "centos-stream" in feeds.EOL_PRODUCTS
    assert FeedsConfig().endoflife.max_age_hours == 24 * 30

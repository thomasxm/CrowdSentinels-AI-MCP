"""The Windows half of the os_packages layer: the msrc feed (src/posture/enrich/msrc.py), the
matcher (src/posture/scanners/windows_os.py) and the scan (src/posture/windows.py)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

UTC = timezone.utc
from pathlib import Path

import pytest

from src.posture.enrich import msrc
from src.posture.scanners import windows_os

NOW = datetime(2026, 11, 14, 12, tzinfo=UTC)
PRODUCTS = {"11923": "Windows Server 2022", "11924": "Windows Server 2022 (Server Core installation)",
            "12436": "Windows Server 2025", "11676-11923": "Microsoft .NET Framework 4.8 on Windows Server 2022"}  # fmt: skip


def _document(fixes: list[tuple], products: dict[str, str] | None = None) -> dict:
    """A minimal CVRF document: fixes = [(cve, product_id, kb, fixed_build[, subtype])]."""
    vulns: dict[str, dict] = {}
    for cve, pid, kb, build, *subtype in fixes:
        v = vulns.setdefault(cve, {"CVE": cve, "Remediations": [], "Threats": [], "CVSSScoreSets": []})
        v["Remediations"].append({"Description": {"Value": kb}, "ProductID": [pid], "Type": 2, "FixedBuild": build,
                                  "SubType": subtype[0] if subtype else "Security Update"})  # fmt: skip
        v["Threats"].append({"Type": 3, "ProductID": [pid], "Description": {"Value": "Important"}})
        v["CVSSScoreSets"].append({"BaseScore": 7.8, "Vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                                   "ProductID": [pid]})  # fmt: skip
    return {"ProductTree": {"FullProductName": [{"ProductID": k, "Value": v} for k, v in (products or PRODUCTS).items()]},
            "Vulnerability": list(vulns.values())}  # fmt: skip


def _index(*months: tuple[str, str]) -> str:
    return json.dumps({"value": [{"ID": m, "InitialReleaseDate": f"{d}T08:00:00Z", "CurrentReleaseDate": f"{d}T09:00:00Z"}
                                 for m, d in months]})  # fmt: skip


class TestFeed:
    def test_releases_are_the_newest_valid_monthly_ids_each_once(self, tmp_path):
        index = tmp_path / "updates.json"
        index.write_text(json.dumps({"value": [
            {"ID": "2026-Oct", "InitialReleaseDate": "2026-10-13T07:00:00Z", "CurrentReleaseDate": "2026-11-14T01:00:00Z"},
            {"ID": "2026-Nov", "InitialReleaseDate": "2026-11-10T08:00:00Z", "CurrentReleaseDate": "2026-11-14T02:00:00Z"},
            *[{"ID": "2026-Nov", "InitialReleaseDate": "2026-11-10T08:00:00Z", "CurrentReleaseDate": "2026-11-14T02:00:00Z"}] * 11,
            {"ID": "2025-Dec", "InitialReleaseDate": "2025-12-09T08:00:00Z", "CurrentReleaseDate": "2026-01-01T00:00:00Z"},
            {"ID": "2017-May-B", "InitialReleaseDate": "2017-05-30T00:00:00Z", "CurrentReleaseDate": "2017-05-30T00:00:00Z"},
            {"ID": "../../etc", "InitialReleaseDate": "2026-11-14T00:00:00Z", "CurrentReleaseDate": "2026-11-14T00:00:00Z"},
            {"ID": "２０２６-Nov", "InitialReleaseDate": "2026-11-14T00:00:00Z", "CurrentReleaseDate": "2026-11-14T00:00:00Z"},
        ]}))  # fmt: skip
        assert [m for m, _, _ in msrc.releases(index, 2)] == ["2026-Oct", "2026-Nov"]
        assert [m for m, _, _ in msrc.releases(index, 12)] == ["2025-Dec", "2026-Oct", "2026-Nov"], "duplicates once"
        index.write_text('{"value": "nope"}')
        with pytest.raises(msrc.MsrcError):
            msrc.releases(index, 12)

    def test_documents_keep_windows_os_fixes_only(self, tmp_path):
        doc = _document([("CVE-2026-1001", "11923", "5126655", "10.0.20348.5761"),
                         ("CVE-2026-1002", "11676-11923", "5126000", "10.0.20348.5761"),  # .NET: not the OS
                         ("CVE-2026-1003", "11923", "5126655", "23.11.8-1"),  # not an OS build
                         ("BAD-1", "11923", "5126655", "10.0.20348.5761"),
                         ("CVE-2026-1004", "11923", "KB-x", "10.0.20348.5761"),
                         ("CVE-2026-1005", "11923", "5126777", "10.0.20348.5700", "Security Hotpatch Update")])  # fmt: skip
        (tmp_path / "doc.json").write_text(json.dumps(doc))
        rows = msrc.parse_document(tmp_path / "doc.json", "2026-Oct")
        assert rows == [("11923", "Windows Server 2022", "CVE-2026-1001", "5126655", 20348, 5761, "10.0.20348.5761",
                         "high", 7.8, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "2026-Oct", msrc.month_ord("2026-Oct"))]  # fmt: skip

    @pytest.mark.parametrize(
        "document",
        [[], {"Vulnerability": "x"}, {"Vulnerability": [1, "x", None]}, {"ProductTree": [], "Vulnerability": []},
         {"ProductTree": {"FullProductName": [1, {"ProductID": 5}]},
          "Vulnerability": [{"CVE": "CVE-2026-1", "Remediations": [5, {"Type": 2, "ProductID": "11923"}],
                             "Threats": "x", "CVSSScoreSets": [{"BaseScore": True}]}]}],
    )  # fmt: skip
    def test_malformed_documents_are_msrc_errors_or_nothing(self, tmp_path, document):
        (tmp_path / "doc.json").write_text(json.dumps(document))
        try:
            assert msrc.parse_document(tmp_path / "doc.json", "2026-Oct") == []
        except msrc.MsrcError:
            pass

    def test_parsing_runs_isolated_and_fails_cleanly(self, tmp_path):
        good = tmp_path / "good.json"
        good.write_text(json.dumps(_document([("CVE-2026-1001", "11923", "5126655", "10.0.20348.5761")])))
        assert len(msrc.parse_isolated(good, "2026-Oct", tmp_path)) == 1
        bad = tmp_path / "bad.json"
        bad.write_text("{not json")
        with pytest.raises(msrc.MsrcError, match="could not be parsed"):
            msrc.parse_isolated(bad, "2026-Oct", tmp_path)

    def test_the_cache_is_validated_and_versioned(self, tmp_path):
        import gzip

        doc = tmp_path / "doc.json"
        doc.write_text(json.dumps(_document([("CVE-2026-1001", "11923", "5126655", "10.0.20348.5761")])))
        fetched = []

        def fetch():
            fetched.append(1)
            return doc

        cache = tmp_path / "cache"
        cache.mkdir()
        first = msrc.cached_rows(cache, "2026-Oct", NOW, fetch, tmp_path)
        assert msrc.cached_rows(cache, "2026-Oct", NOW, fetch, tmp_path) == first and len(fetched) == 1
        (cached,) = cache.iterdir()
        assert cached.name.endswith(f"-v{msrc.PARSER_VERSION}.json.gz")
        with gzip.open(cached, "wt") as handle:  # one column short, a non-integer UBR: a miss, not a failure
            json.dump([[*first[0][:5], "abc", *first[0][6:]], list(first[0][:-1])], handle)
        assert msrc.cached_rows(cache, "2026-Oct", NOW, fetch, tmp_path) == first and len(fetched) == 2
        msrc.cached_rows(cache, "2026-Oct", NOW.replace(hour=13), fetch, tmp_path)
        assert len(fetched) == 3 and len(list(cache.iterdir())) == 1, "a revision replaces the cached month"
        msrc.prune_cache(cache, ["2026-Nov"])
        assert not list(cache.iterdir()), "months outside the window are dropped"

    @pytest.mark.parametrize(
        ("product", "kind", "build", "display", "arch", "expected"),
        [
            ("Windows Server 2025 Datacenter", "Server", 26100, "24H2", "AMD64", "Windows Server 2025"),
            ("Windows Server 2022 Standard", "Server Core", 20348, "21H2", "AMD64",
             "Windows Server 2022 (Server Core installation)"),
            ("Windows Server 2022 Datacenter", "Server Core", 25398, "23H2", "AMD64",
             "Windows Server 2022, 23H2 Edition (Server Core installation)"),
            ("Windows Server 2012 R2 Datacenter", "Server", 9600, "", "AMD64", "Windows Server 2012 R2"),
            ("Windows 10 Pro", "Client", 22631, "23H2", "AMD64", "Windows 11 Version 23H2 for x64-based Systems"),
            ("Windows 10 Enterprise", "Client", 19045, "22H2", "ARM64", "Windows 10 Version 22H2 for ARM64-based Systems"),
            ("Windows 10 Enterprise LTSC 2019", "Client", 17763, "1809", "AMD64",
             "Windows 10 Version 1809 for x64-based Systems"),
            ("Windows 10 Pro", "Client", 19045, "", "AMD64", None),
            ("Windows Vista", "Client", 6002, "", "x86", None),
        ],
    )  # fmt: skip
    def test_host_identity_maps_to_one_microsoft_product(self, product, kind, build, display, arch, expected):
        assert msrc.os_product(product, kind, build, display, arch) == expected


INVENTORY = {"product_name": "Windows Server 2022 Datacenter", "edition": "ServerDatacenter", "installation_type": "Server",
             "current_build": "20348", "ubr": "5100", "display_version": "21H2", "architecture": "AMD64",
             "apps": [{"name": "Amazon SSM Agent", "version": "3.3", "publisher": "Amazon"}, {"name": ""}, "x"]}  # fmt: skip


def _feed_db(tmp_path: Path, rows: list[tuple]) -> Path:
    path = tmp_path / "msrc.db"
    with closing(sqlite3.connect(path)) as db:
        db.execute(msrc.SCHEMA)
        db.executemany("INSERT INTO data VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        db.commit()
    return path


def _row(cve, kb, ubr, month="2026-Oct", product="Windows Server 2022", build=20348, cvss=7.8):
    return ("11923", product, cve, kb, build, ubr, f"10.0.{build}.{ubr}", "high", cvss, "CVSS:3.1/AV:N", month,
            msrc.month_ord(month))  # fmt: skip


class TestMatcher:
    def test_inventory_is_validated_field_by_field(self):
        parsed = windows_os.parse_inventory(json.dumps(INVENTORY))
        assert (
            parsed["build"] == 20348
            and parsed["ubr"] == 5100
            and [a["name"] for a in parsed["apps"]] == ["Amazon SSM Agent"]
        )
        for field, bad in (("current_build", "20348; rm"), ("ubr", "-1"), ("architecture", "MIPS"), ("ubr", "５１００"),
                           ("product_name", "Linux"), ("installation_type", "Desktop")):  # fmt: skip
            with pytest.raises(windows_os.WindowsInventoryError, match=field):
                windows_os.parse_inventory(json.dumps({**INVENTORY, field: bad}))
        for raw in ("not json", "[]", "x" * (windows_os.MAX_INVENTORY_BYTES + 1)):
            with pytest.raises(windows_os.WindowsInventoryError):
                windows_os.parse_inventory(raw)

    @pytest.mark.parametrize("apps", [{"x": 1}, 5, "text", None, [[1], 2]])
    def test_hostile_application_lists_are_only_empty(self, apps):
        assert windows_os.parse_inventory(json.dumps({**INVENTORY, "apps": apps}))["apps"] == []

    def test_a_lone_surrogate_is_an_inventory_error_not_a_crash(self):
        text = json.dumps({**INVENTORY, "product_name": "Windows Server 2022 \\ud800"})
        with pytest.raises(windows_os.WindowsInventoryError):
            windows_os.parse_inventory(text)

    def test_the_newest_release_of_a_cve_decides(self, tmp_path):
        path = _feed_db(tmp_path, [
            _row("CVE-2026-0001", "5000000", 5000, month="2026-Sep"), _row("CVE-2026-0001", "5126655", 5761),  # re-released
            _row("CVE-2026-0002", "5126655", 5761, cvss=9.8),
            _row("CVE-2026-0003", "5126655", 5761, build=25398),  # another build line
            _row("CVE-2026-0004", "5126655", 5761, product="WINDOWS SERVER 2022"),  # case differs
            _row("CVE-2026-0005", "4999999", 4000, month="2026-Sep"),  # long fixed
        ])  # fmt: skip
        with closing(windows_os.open_feed(path)) as db:
            fixes = windows_os.missing_fixes(db, "Windows Server 2022", 20348, 5100)
            assert windows_os.coverage_floor(db, "windows server 2022", 20348) == (4000, "2026-Sep", "10.0")
            assert windows_os.coverage_floor(db, "Windows Server 2025", 26100) is None
        assert sorted(f["cve"] for f in fixes) == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0004"], (
            "CVE-2026-0001 was re-released in October: the September fix alone is not enough"
        )
        found = windows_os.findings("h1", "Windows Server 2022", "10.0.20348.5100", fixes)
        crit = next(f for f in found if f["vulnerability"]["id"] == "CVE-2026-0002")
        assert crit["vulnerability"]["severity"] == "critical" and crit["layer"] == "os_patches"
        assert crit["package"] == {"name": "Windows Server 2022", "version": "10.0.20348.5100", "type": "windows"}
        assert crit["fix"] == {"available": True, "version": "10.0.20348.5761", "state": "fixed"}
        assert crit["control_refs"] == ["KB5126655"]


# ── The feed through Feeds.refresh, against a stand-in mirror ─────────────────────────────
@pytest.fixture
def mirror(monkeypatch):
    from src.posture.enrich import feeds

    served = {
        "updates": _index(("2026-Oct", "2026-10-13"), ("2026-Nov", "2026-11-10")),
        "cvrf/2026-Oct": json.dumps(_document([("CVE-2026-0001", "11923", "5126655", "10.0.20348.5761")])),
        "cvrf/2026-Nov": json.dumps(_document([("CVE-2026-0002", "11923", "5131090", "10.0.20348.5870"),
                                               ("CVE-2026-0003", "12436", "5131091", "10.0.26100.7000")])),
    }  # fmt: skip
    asked: list[str] = []

    def fake_download(url, destination, *, max_bytes, timeout, ca_bundle=None, accept=None):
        assert accept == "application/json"
        key = url.split("/v3.0/", 1)[1]
        asked.append(key)
        data = served[key].encode()
        destination.write_bytes(data)
        return type("D", (), {"path": destination, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})()

    monkeypatch.setattr(feeds, "download", fake_download)
    return asked, served


def _feeds(ctx):
    from src.posture.config.loader import load_posture_config
    from src.posture.enrich.feeds import Feeds

    return Feeds(ctx.home, load_posture_config(ctx.home).config.data_sources.feeds)


def test_refresh_installs_reuses_unrevised_months_and_is_opt_in(configured_home, mirror):
    from src.posture.service import ServiceContext

    asked, _ = mirror
    ctx = ServiceContext.from_env()
    assert "msrc" not in _feeds(ctx).default_feeds(), "only a Windows fleet needs ~360 MB of Microsoft data"
    (done,) = _feeds(ctx).refresh(NOW, ("msrc",))
    assert (
        done["records"] == 3 and done["months"] == ["2026-Oct", "2026-Nov"] and done["built"].startswith("2026-11-10")
    )
    assert asked == ["updates", "cvrf/2026-Oct", "cvrf/2026-Nov"], "month URLs are built from validated ids"
    assert "msrc" in _feeds(ctx).default_feeds(), "fetched once on purpose: kept fresh from then on"
    _feeds(ctx).refresh(NOW, ("msrc",))
    assert asked[3:] == ["updates"], "unrevised months come from the cache"


def test_empty_or_hostile_mirror_data_is_a_feed_error(configured_home, mirror):
    from src.posture.enrich.feeds import FeedError
    from src.posture.service import ServiceContext

    _, served = mirror
    served["cvrf/2026-Oct"] = json.dumps(_document([], products={}))
    served["cvrf/2026-Nov"] = served["cvrf/2026-Oct"]
    with pytest.raises(FeedError, match="no usable records"):
        _feeds(ServiceContext.from_env()).refresh(NOW, ("msrc",))
    served["cvrf/2026-Nov"] = "[1, 2"
    with pytest.raises(FeedError, match="msrc"):
        _feeds(ServiceContext.from_env()).refresh(NOW, ("msrc",))


class TestScan:
    def _hosts(self, *names):
        from src.posture.inventory.models import Host

        return tuple(Host(name=n, host_id=n, fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
                          connection="psrp") for n in names)  # fmt: skip

    def _run(self, monkeypatch, outputs: dict, run: int = 1):
        from src.posture import windows
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        monkeypatch.setattr(windows, "_recorded_run", lambda c, sel, playbook, hosts, actor, extra: (
            RunOutcome(f"20261114T00000{run}Z-0000abcd", playbook, "successful", 0,
                       tuple(HostResult(n, "ok") for n in outputs), (), outputs), None))  # fmt: skip
        return windows.scan_windows(ctx, None, self._hosts(*outputs), "tester")

    def test_missing_fixes_become_os_patch_findings(self, configured_home, mirror, monkeypatch):
        from src.posture.service import ServiceContext

        _feeds(ServiceContext.from_env()).refresh(NOW, ("msrc",))
        win2022 = {"windows": {"stdout": json.dumps({**INVENTORY, "ubr": "5800"})}}
        unknown = {"windows": {"stdout": json.dumps({**INVENTORY, "product_name": "Windows Server 2019 Datacenter",
                                                     "current_build": "17763"})}}  # fmt: skip
        broken = {"windows": {"stdout": "garbage"}}
        hostile = {"windows": {"stdout": json.dumps({**INVENTORY, "apps": {"x": 1}})}}
        _, warning, rows, ingested = self._run(monkeypatch, {"h1": win2022, "h2": unknown, "h3": broken, "h4": hostile})
        rows = {r["host"]: r for r in rows}
        assert rows["h1"]["status"] == "scanned" and rows["h1"]["findings"] == {"os_patches": 1}
        assert "latest needed update KB5131090" in rows["h1"]["detail"], "5761 is installed, 5870 is not"
        assert rows["h2"]["status"] == "not_run" and "no Microsoft security update data for it" in rows["h2"]["detail"]
        assert rows["h3"]["status"] == "failed" and rows["h4"]["status"] == "partial", "h4: UBR 5100 predates 5761"
        assert ingested["msrc"]["counts"]["new"] == 3
        win2022_patched = {"windows": {"stdout": json.dumps({**INVENTORY, "ubr": "5870"})}}
        _, _, _, ingested = self._run(monkeypatch, {"h1": win2022_patched}, run=2)
        assert ingested["msrc"]["counts"]["fixed"] == 1, "complete coverage retires an installed fix"

    def test_a_host_older_than_the_window_is_partial_and_retires_nothing(self, configured_home, mirror, monkeypatch):
        from src.posture.service import ServiceContext

        _feeds(ServiceContext.from_env()).refresh(NOW, ("msrc",))
        old = {"windows": {"stdout": json.dumps({**INVENTORY, "ubr": "4000"})}}
        _, _, rows, ingested = self._run(monkeypatch, {"h1": old})
        assert rows[0]["status"] == "partial" and "predates the data's oldest release (2026-Oct)" in rows[0]["detail"]
        assert ingested["msrc"]["counts"]["new"] == 2
        _, served = mirror  # a month later: October has left the window, the host did not change
        # (dated before the real clock: the scan checks freshness against it)
        served["updates"] = _index(("2026-Nov", "2026-11-10"), ("2026-Dec", "2026-11-12"))
        served["cvrf/2026-Dec"] = json.dumps(_document([("CVE-2026-0009", "11923", "5135000", "10.0.20348.6000")]))
        _feeds(ServiceContext.from_env()).refresh(NOW, ("msrc",))
        _, _, _, ingested = self._run(monkeypatch, {"h1": old}, run=2)
        assert ingested["msrc"]["counts"]["fixed"] == 0, "CVE-2026-0001 left the window: not evidence of a fix"

    def test_without_microsoft_data_nothing_is_contacted(self, configured_home, monkeypatch):
        from src.posture import windows
        from src.posture.service import ServiceContext

        monkeypatch.setattr(windows, "_recorded_run", lambda *a: pytest.fail("no host may be contacted"))
        summary, warning, rows, ingested = windows.scan_windows(ServiceContext.from_env(), None, self._hosts("h1"), "t")
        assert summary == {"status": "not_run"} and "--feed msrc" in warning and ingested == {}


def test_the_playbook_reads_the_registry_only():
    import yaml

    play = yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/collect_windows_os.yml").read_text()
    )[0]
    assert play["pre_tasks"][0]["ansible.builtin.import_tasks"] == "scope_pin.yml"
    (task,) = play["tasks"]
    script = task["ansible.windows.win_shell"]
    assert "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" in script and "ConvertTo-Json" in script
    assert "ReleaseId" in script, "Windows 10 LTSC releases have no DisplayVersion"
    for forbidden in (
        "Set-",
        "New-Item",
        "Remove-",
        "Invoke-WebRequest",
        "Get-WmiObject",
        "Get-CimInstance",
        "Start-Process",
    ):
        assert forbidden not in script
    assert "become" not in str(play)


def test_mcp_prepare_reports_stale_microsoft_data_only_for_windows_hosts(configured_home, monkeypatch):
    from src.posture import jobs
    from src.posture.service import ServiceContext

    status = {"databases": [{"db": "trivy", "kind": "database", "fresh": True},
                            {"db": "msrc", "kind": "feed", "fresh": False}]}  # fmt: skip
    monkeypatch.setattr("src.posture.data.commands.data_status", lambda ctx: status)
    ctx = ServiceContext.from_env()
    assert jobs._data_ready(ctx, ("trivy",)) == {"ready": True, "stale": []}
    assert jobs._data_ready(ctx, ("trivy",), windows=True) == {"ready": False, "stale": ["msrc"]}

"""Microsoft products besides Windows in the os_packages layer: their MSRC rows
(src/posture/enrich/msrc.py), their lines (src/posture/scanners/windows_apps.py) and the host's
versions (src/posture/scanners/windows_os.py). Fixed builds and KBs are as Microsoft's November
2026 release lists them."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from tests.posture.test_windows_scan import _document

from src.posture.enrich import msrc
from src.posture.scanners import windows_apps as apps
from src.posture.scanners import windows_os

EXCHANGE = "Microsoft Exchange Server Subscription Edition RTM"
SQL19_CU, SQL19_GDR = (
    "Microsoft SQL Server 2019 for x64-based Systems (CU32)",
    "Microsoft SQL Server 2019 for x64-based Systems (GDR)",
)
SQL17_CU, SQL17_GDR = (
    "Microsoft SQL Server 2017 for x64-based Systems (CU31)",
    "Microsoft SQL Server 2017 for x64-based Systems (GDR)",
)
OFFICE = "Microsoft Office LTSC 2021 for 64-bit editions"


_IDS = iter(range(100, 100_000))


def _row(product, cve, kb, fixed, month="2026-Nov"):
    """A row; each its own product id, so no two rows collapse under the table's key."""
    return (str(next(_IDS)), product, cve, kb, 0, 0, fixed, "high", 8.8, "CVSS:3.1/AV:N", month, msrc.month_ord(month))


@pytest.fixture
def db():
    rows = [
        _row(EXCHANGE, "CVE-2026-118149", "5133453", "15.02.2562.057"),
        _row(SQL19_CU, "CVE-2026-116929", "5132745", "15.0.4510.2"),
        _row(SQL19_GDR, "CVE-2026-116929", "5132751", "15.0.2210.4"),
        _row(SQL17_CU, "CVE-2026-116929", "5132746", "14.0.3570.2"),
        _row(SQL17_GDR, "CVE-2026-116929", "5132749", "14.0.2150.2"),
        _row(OFFICE, "CVE-2026-109487", "", "16.0.14334.21048"),
        _row(OFFICE, "CVE-2026-100001", "", "16.0.14334.20000", "2026-Oct"),
        _row(OFFICE, "CVE-2026-100001", "", "16.0.14334.20500", "2026-Nov"),  # re-released: the newest decides
    ]
    connection = sqlite3.connect(":memory:")
    connection.execute(msrc.SCHEMA)
    connection.executemany("INSERT OR REPLACE INTO data VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    yield connection
    connection.close()


class TestLines:
    def test_exchange_is_judged_on_its_cumulative_update(self, db):
        assert [f["kb"] for f in apps.exchange(db, "15.02.2562.040").fixes] == ["5133453"]
        assert apps.exchange(db, "15.02.2562.057").fixes == []
        assert apps.exchange(db, "15.2.2562.57").fixes == [], "the same build, written without padding"
        assert apps.exchange(db, "15.02.1544.014") is None, "a cumulative update the data does not list"

    @pytest.mark.parametrize(
        ("version", "kb"),
        [("15.0.4430.1", "5132745"), ("15.0.2155.2", "5132751"), ("15.0.2000.5", "5132751"), ("14.0.1000.169", "5132749"),
         ("14.0.3456.2", "5132746")],
        ids=["2019-cu", "2019-gdr", "2019-rtm", "2017-rtm", "2017-cu"],
    )  # fmt: skip
    def test_sql_server_is_judged_on_its_line(self, db, version, kb):
        assert [f["kb"] for f in apps.sql_server(db, version).fixes] == [kb]

    def test_a_patched_sql_server_and_an_unknown_major_give_nothing(self, db):
        assert apps.sql_server(db, "15.0.4510.2").fixes == [] and apps.sql_server(db, "15.0.2210.4").fixes == []
        assert apps.sql_server(db, "13.0.6300.2") is None

    def test_office_ltsc_by_edition_and_platform_and_the_newest_release_decides(self, db):
        missing = apps.office(db, "16.0.14334.20400", "ProPlus2021Volume,VisioPro2021Volume", "x64")
        assert [f["cve"] for f in missing.fixes] == ["CVE-2026-100001", "CVE-2026-109487"]
        assert [f["cve"] for f in apps.office(db, "16.0.14334.20600", "ProPlus2021Volume", "x64").fixes] == [
            "CVE-2026-109487"
        ], "past the old fix, below the re-released one"
        assert apps.office(db, "16.0.14334.20400", "ProPlus2021Volume", "x86") is None, "no 32-bit rows here"
        assert apps.office(db, "16.0.19000.20000", "O365ProPlusRetail", "x64") is None

    def test_match_says_what_the_data_does_not_list(self, db):
        found, unlisted = apps.match(db, {"exchange": "15.02.1544.014", "sql": [("MSSQLSERVER", "15.0.4430.1")],
                                          "office": ("16.0.19000.20000", "O365ProPlusRetail", "x64")})  # fmt: skip
        assert [m.product for m in found] == ["Microsoft SQL Server 2019 for x64-based Systems (CU line)"]
        assert unlisted == ["Exchange Server 15.02.1544.014"], "Microsoft 365 Apps: channel releases, not judged"


class TestReview:
    """The review of 6502da3: SQL Server 2025's CU builds passed a thousand, a CVE listed twice in one
    release, 2016 SP3's version, and the Windows patch plan."""

    @pytest.fixture
    def sql(self):
        rows = [_row("Microsoft SQL Server 2025 for x64-based Systems (GDR)", "CVE-2026-1001", "5130001", "17.0.1155.3"),
                _row("Microsoft SQL Server 2025 for x64-based Systems (CU9)", "CVE-2026-1001", "5130002", "17.0.5015.4"),
                _row("Microsoft SQL Server 2025 for x64-based Systems CU10", "CVE-2026-1001", "5130003", "17.0.5045.3"),
                _row("Microsoft SQL Server 2022 for x64-based Systems (GDR)", "CVE-2026-32176", "5120001", "16.0.1175.1",
                     "2026-Apr"),
                _row("Microsoft SQL Server 2022 for x64-based Systems (GDR)", "CVE-2026-32176", "5120002", "16.0.1225.2",
                     "2026-Apr"),
                _row("Microsoft SQL Server 2016 for x64-based Systems Service Pack 3 (GDR)", "CVE-2026-1002", "5130004",
                     "13.0.6455.2")]  # fmt: skip
        connection = sqlite3.connect(":memory:")
        connection.execute(msrc.SCHEMA)
        connection.executemany("INSERT OR REPLACE INTO data VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        yield connection
        connection.close()

    @pytest.mark.parametrize(("version", "kb"), [("17.0.4085.5", "5130003"), ("17.0.5015.4", "5130003"),
                                                 ("17.0.1100.1", "5130001"), ("17.0.1000.7", "5130001")])  # fmt: skip
    def test_the_line_is_microsofts_own_not_the_thousands(self, sql, version, kb):
        assert [f["kb"] for f in apps.sql_server(sql, version).fixes] == [kb]

    def test_a_gdr_newer_than_the_data_stays_on_the_gdr_line(self, sql):
        assert apps.sql_server(sql, "17.0.1165.2").fixes == [], "installed after the data was fetched"
        assert [f["kb"] for f in apps.sql_server(sql, "17.0.4006.2").fixes] == ["5130003"], "CU1: the CU line"

    def test_the_product_name_stays_the_same_month_after_month(self, sql):
        assert (
            apps.sql_server(sql, "17.0.4085.5").product == "Microsoft SQL Server 2025 for x64-based Systems (CU line)"
        )
        assert (
            apps.sql_server(sql, "17.0.1100.1").product == "Microsoft SQL Server 2025 for x64-based Systems (GDR line)"
        )

    def test_a_major_with_only_cu_fixes_in_the_data_is_on_the_cu_line(self):
        connection = sqlite3.connect(":memory:")
        connection.execute(msrc.SCHEMA)
        row = _row("Microsoft SQL Server 2019 for x64-based Systems (CU32)", "CVE-2026-2001", "5140001", "15.0.4440.1")
        connection.execute("INSERT OR REPLACE INTO data VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", row)
        found = apps.sql_server(connection, "15.0.4430.1")
        connection.close()
        assert found is not None and [f["kb"] for f in found.fixes] == ["5140001"]
        assert found.product == "Microsoft SQL Server 2019 for x64-based Systems (CU line)"

    def test_patched_on_either_line(self, sql):
        assert apps.sql_server(sql, "17.0.5045.3").fixes == [] and apps.sql_server(sql, "17.0.1155.3").fixes == []

    def test_a_cve_listed_twice_in_one_release_needs_the_higher_fix(self, sql):
        assert [f["fixed_build"] for f in apps.sql_server(sql, "16.0.1200.5").fixes] == ["16.0.1225.2"]

    def test_2016_sp3_reports_its_service_pack_in_the_minor(self, sql):
        assert [f["kb"] for f in apps.sql_server(sql, "13.3.6300.2").fixes] == ["5130004"]
        assert apps.sql_server(sql, "13.3.6455.2").fixes == []

    @pytest.mark.parametrize("fixes", [("16.0.14334.20900", "16.0.14334.21048"), ("16.0.14334.21048", "16.0.14334.20900")],
                             ids=["lower first", "higher first"])  # fmt: skip
    def test_a_document_listing_one_fix_twice_under_one_key_keeps_the_higher(self, tmp_path, fixes):
        document = _document([("CVE-2026-10003", "21", "Release Notes", fix) for fix in fixes], {"21": OFFICE})
        path = tmp_path / "doc.json"
        path.write_text(json.dumps(document))
        assert [r[6] for r in msrc.parse_document(path, "2026-Nov")] == ["16.0.14334.21048"]

    def test_the_windows_patch_plan_takes_windows_findings_only(self):
        from src.posture.remediation import windows_plan

        found: dict = {}
        finding = {"host": {"id": "w1"}, "package": {"name": SQL19_CU},
                   "posture": {"fix": {"state": "fixed", "version": "15.0.4510.2"}, "fingerprint": "f" * 64,
                               "control_refs": ["KB5132745"]}}  # fmt: skip
        host = type("H", (), {"host_id": "w1"})()
        windows_plan._take(found, finding, {"w1": host}, windows_plan.Criteria() if hasattr(windows_plan, "Criteria")
                           else None)  # fmt: skip
        assert found == {}, "a SQL Server fix is not a Windows update"


class TestData:
    def test_products_besides_windows_keep_version_fixes_only(self, tmp_path):
        products = {"11923": "Windows Server 2022", "20": EXCHANGE, "21": OFFICE,
                    "22": "Microsoft 365 Apps for Enterprise for 64-bit Systems", "23": "Microsoft Edge (Chromium-based)"}  # fmt: skip
        document = _document([("CVE-2026-10001", "11923", "5070000", "10.0.20348.4405"),
                              ("CVE-2026-10002", "20", "5133453", "15.02.2562.057"),
                              ("CVE-2026-10003", "21", "Release Notes", "16.0.14334.21048"),
                              ("CVE-2026-10004", "22", "Release Notes", "https://aka.ms/OfficeSecurityReleases"),
                              ("CVE-2026-10005", "23", "Release Notes", "142.0.3595.53")], products)  # fmt: skip
        path = tmp_path / "doc.json"
        path.write_text(json.dumps(document))
        rows = msrc.parse_document(path, "2026-Nov")
        assert sorted((r[1], r[3], r[4], r[6]) for r in rows) == [
            (EXCHANGE, "5133453", 0, "15.02.2562.057"), (OFFICE, "", 0, "16.0.14334.21048"),
            ("Windows Server 2022", "5070000", 20348, "10.0.20348.4405")]  # fmt: skip
        assert all(msrc._valid_row(list(r), "2026-Nov") for r in rows)
        assert not msrc._valid_row(["1", OFFICE, "CVE-2026-10003", "", 20348, 0, "10.0.20348.1", "", None, "", "2026-Nov",
                                    msrc.month_ord("2026-Nov")], "2026-Nov"), "a Windows row always names its KB"  # fmt: skip


class TestInventory:
    BASE = {"product_name": "Windows Server 2022 Datacenter", "installation_type": "Server", "current_build": "20348",
            "ubr": "4405", "display_version": "21H2", "architecture": "AMD64", "apps": []}  # fmt: skip

    def test_the_products_own_versions_are_read_where_valid(self):
        data = {**self.BASE, "exchange": "15.02.2562.057", "sql": [{"name": "MSSQLSERVER", "version": "15.0.4430.1"},
                {"name": "BAD", "version": "15.0.4430.1; drop"}, "x"],
                "office": {"version": "16.0.14334.20400", "releases": "ProPlus2021Volume", "platform": "x64"}}  # fmt: skip
        products = windows_os.parse_inventory(json.dumps(data))["products"]
        assert products == {"exchange": "15.02.2562.057", "sql": [("MSSQLSERVER", "15.0.4430.1")],
                            "office": ("16.0.14334.20400", "ProPlus2021Volume", "x64")}  # fmt: skip

    def test_a_host_without_them_or_with_one_instance_as_an_object(self):
        assert windows_os.parse_inventory(json.dumps(self.BASE))["products"] == {"exchange": None, "sql": [],
                                                                                  "office": None}  # fmt: skip
        one = {**self.BASE, "sql": {"name": "SQLEXPRESS", "version": "16.0.4315.2"}, "exchange": "x" * 40}
        assert windows_os.parse_inventory(json.dumps(one))["products"]["sql"] == [("SQLEXPRESS", "16.0.4315.2")]

    def test_findings_name_the_kb_when_there_is_one(self):
        (with_kb, without) = windows_os.findings("h", SQL19_CU, "15.0.4430.1", [
            {"cve": "CVE-2026-116929", "kb": "5132745", "fixed_build": "15.0.4510.2", "severity": "high", "cvss": 8.8,
             "vector": "CVSS:3.1/AV:N"},
            {"cve": "CVE-2026-109487", "kb": "", "fixed_build": "16.0.14334.21048", "severity": "high", "cvss": None,
             "vector": ""}])  # fmt: skip
        assert with_kb["control_refs"] == ["KB5132745"] and "lacks KB5132745" in with_kb["title"]
        assert without["control_refs"] == [] and "lacks its fix (fixed in 16.0.14334.21048)" in without["title"]


def test_the_collector_reads_the_products_versions_read_only():
    import yaml

    book = Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/collect_windows_os.yml"
    script = yaml.safe_load(book.read_text())[0]["tasks"][0]["ansible.windows.win_shell"]
    for needed in ("ExSetup.exe", "Instance Names\\SQL", "PatchLevel", "ClickToRun\\Configuration", "VersionToReport"):
        assert needed in script
    for forbidden in ("Set-", "New-Item", "Remove-", "Start-Process", "Invoke-"):
        assert forbidden not in script


def test_a_hosts_products_join_its_os_row_and_an_unlisted_one_keeps_it_partial(db):
    from src.posture import windows
    from src.posture.inventory.models import Host

    db.execute("INSERT INTO data VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
               ("11923", "Windows Server 2022", "CVE-2026-20001", "5070000", 20348, 4405, "10.0.20348.4405", "high", 8.1,
                "CVSS:3.1/AV:N", "2026-Nov", msrc.month_ord("2026-Nov")))  # fmt: skip
    host = Host("w1", "id-w1", None, (), (), "server", "psrp")
    base = {**TestInventory.BASE, "ubr": "4405"}
    with_sql = windows_os.parse_inventory(
        json.dumps({**base, "sql": [{"name": "MSSQLSERVER", "version": "15.0.4430.1"}]})
    )
    row, found, coverage = windows._assess(db, host, with_sql)
    sql_line = "Microsoft SQL Server 2019 for x64-based Systems (CU line)"
    assert [f["package"]["name"] for f in found] == [sql_line] and row["status"] == "scanned" and coverage["complete"]
    assert (
        "Microsoft SQL Server 2019 for x64-based Systems (CU line) 15.0.4430.1: 1 CVEs without their fix"
        in row["detail"]
    )
    old_exchange = windows_os.parse_inventory(json.dumps({**base, "exchange": "15.02.1544.014"}))
    row, found, coverage = windows._assess(db, host, old_exchange)
    assert found == [] and row["status"] == "partial" and not coverage["complete"]
    assert "no security update data for Exchange Server 15.02.1544.014" in row["detail"]


def test_every_free_form_windows_command_splits_as_ansible_splits_it():
    """Seen live: an apostrophe in a comment of collect_windows_os.yml's win_shell text made
    Ansible refuse the whole task ("unbalanced jinja2 block or quotes"): every Windows host's
    os_packages scan stopped."""
    import yaml
    from ansible.parsing.splitter import split_args

    books = Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks"
    checked = 0
    for book in sorted(books.glob("*.yml")):
        for play in yaml.safe_load(book.read_text()) or []:
            for task in (play.get("tasks") or []) if isinstance(play, dict) else []:
                for module in ("ansible.windows.win_shell", "win_shell", "ansible.windows.win_command"):
                    if isinstance(task.get(module), str):
                        split_args(task[module])  # raises on what Ansible itself refuses
                        checked += 1
    assert checked, "the Windows collectors use free-form win_shell text"

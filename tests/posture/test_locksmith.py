"""Locksmith AD CS reports brought by the user (src/posture/scanners/locksmith.py): converted into a
posture batch, imported through `posture findings import --format locksmith` and the MCP tool. The
CSVs below have Locksmith's columns (Invoke-Locksmith -Mode 2 and -Mode 3) with made-up issue text."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.posture.errors import FindingsError
from src.posture.scanners import locksmith

DOMAINS = frozenset({"corp.example"})
WHEN = datetime(2026, 11, 15, 22, 0, tzinfo=timezone.utc)
MODE2 = ("Forest", "Technique", "Name", "Issue", "Risk")
MODE3 = ("Forest", "Technique", "Name", "DistinguishedName", "Issue", "Fix", "Risk", "Risk Score",
         "Risk Score Detail")  # fmt: skip


def _row(technique, name, risk="High", issue="A made-up issue for the test", forest="corp.example"):
    return {"Forest": forest, "Technique": technique, "Name": name, "Issue": issue, "Risk": risk,
            "DistinguishedName": f"CN={name},CN=Public Key Services", "Fix": "Remove-Everything -Now",
            "Risk Score": "4", "Risk Score Detail": "made up: +4"}  # fmt: skip


def _csv(*rows, columns=MODE2, bom=True) -> bytes:
    """As Export-Csv -NoTypeInformation -Encoding UTF8 writes it (every field quoted)."""
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=columns, quoting=csv.QUOTE_ALL, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return (b"\xef\xbb\xbf" if bom else b"") + out.getvalue().encode()


def _batch(content, complete=True, domain="corp.example"):
    return json.loads(locksmith.to_batch(content, DOMAINS, domain=domain, complete=complete, observed=WHEN))


class TestConvert:
    def test_each_issue_is_a_finding_under_the_forest(self):
        batch = _batch(_csv(_row("ESC8", "corp-CA", "Critical"), _row("DETECT", "corp-CA", "Informational")))
        assert batch["scanner"] == {"name": "locksmith", "version": "unknown"}
        assert batch["observed_at"] == WHEN.isoformat()
        assert batch["coverage"] == [{"host_id": "ad:corp.example", "host_name": "corp.example (Active Directory)",
                                      "layer": "active_directory", "complete": True}]  # fmt: skip
        found = {f["rule"]["id"]: f for f in batch["findings"]}
        assert set(found) == {"locksmith.esc8", "locksmith.auditing"}
        assert found["locksmith.esc8"]["rule"] == {"id": "locksmith.esc8", "name": "ESC8", "ruleset": "locksmith",
                                                   "severity": "critical"}  # fmt: skip
        assert found["locksmith.auditing"]["rule"]["severity"] == "info"
        assert found["locksmith.esc8"]["package"] == {"name": "corp-CA", "type": "adcs_object"}
        assert found["locksmith.esc8"]["title"] == "A made-up issue for the test"

    @pytest.mark.parametrize(("columns", "bom"), [(MODE2, True), (MODE3, True), (MODE2, False)])
    def test_mode_2_and_mode_3_with_or_without_a_byte_order_mark(self, columns, bom):
        batch = _batch(_csv(_row("ESC6", "corp-CA"), columns=columns, bom=bom))
        assert [f["rule"]["id"] for f in batch["findings"]] == ["locksmith.esc6"]

    def test_the_fix_column_is_never_read(self):
        assert b"Remove-Everything" not in locksmith.to_batch(
            _csv(_row("ESC1", "WebServer"), columns=MODE3), DOMAINS, domain="corp.example", complete=True, observed=WHEN
        )

    def test_rows_for_one_technique_and_object_are_one_finding_at_the_highest_risk(self):
        batch = _batch(_csv(_row("ESC4", "Machine", "Medium", "first"), _row("ESC4", "Machine", "Critical", "second"),
                            _row("ESC4", "User", "Low")))  # fmt: skip
        found = {f["package"]["name"]: f for f in batch["findings"]}
        assert found["Machine"]["rule"]["severity"] == "critical" and found["Machine"]["title"] == "first (+1 more)"
        assert found["User"]["rule"]["severity"] == "low"

    def test_an_empty_report_is_a_clean_complete_run_only_when_the_person_says_so(self):
        assert _batch(b"")["findings"] == [] and _batch(b"")["coverage"][0]["complete"] is True
        assert _batch(b"\xef\xbb\xbf\r\n", complete=False)["coverage"][0]["complete"] is False

    def test_without_complete_nothing_retires(self):
        assert _batch(_csv(_row("ESC1", "WebServer")), complete=False)["coverage"][0]["complete"] is False

    @pytest.mark.parametrize("row", [
        _row("ESC99x", "corp-CA"),
        _row("ESC1", "corp-CA", risk="Severe"),
        _row("ESC1", "bad\x07name"),
    ])  # fmt: skip
    def test_an_unusable_row_is_dropped_and_makes_the_import_incomplete(self, row):
        batch = _batch(_csv(_row("ESC6", "corp-CA"), row))
        assert [f["rule"]["id"] for f in batch["findings"]] == ["locksmith.esc6"]
        assert batch["coverage"][0]["complete"] is False, "a doubtful read never retires"

    def test_a_short_row_is_unusable(self):
        content = _csv(_row("ESC6", "corp-CA")) + b'"corp.example","ESC1"\r\n'
        assert _batch(content)["coverage"][0]["complete"] is False

    def test_a_row_for_another_forest_refuses_the_file_without_echoing_it(self):
        with pytest.raises(FindingsError, match="another forest than corp.example") as refused:
            _batch(_csv(_row("ESC6", "corp-CA"), _row("ESC8", "x-CA", forest="other.example")))
        assert "other.example" not in str(refused.value), "the file's content never reaches the caller"

    def test_an_over_long_row_is_unusable(self):
        content = _csv(_row("ESC6", "corp-CA")) + b'"corp.example","ESC1","T","issue","High","extra"\r\n'
        batch = _batch(content)
        assert [f["rule"]["id"] for f in batch["findings"]] == ["locksmith.esc6"]
        assert batch["coverage"][0]["complete"] is False

    def test_names_the_store_keeps_alike_are_one_finding_at_the_highest_risk(self):
        batch = _batch(_csv(_row("ESC4", "T", "Low"), _row("ESC4", "T\u200b", "Critical"), _row("ESC4", "\u200b")))
        assert [(f["package"]["name"], f["rule"]["severity"]) for f in batch["findings"]] == [("T", "critical")]
        assert batch["coverage"][0]["complete"] is False, "a name of format characters only is unusable"

    @pytest.mark.parametrize(("domain", "message"), [
        ("other.example", "no domain the inventory names"),
        ("", "names the forest"),
        ("corp example", "names the forest"),
    ])  # fmt: skip
    def test_the_domain_must_be_given_and_named_by_the_inventory(self, domain, message):
        with pytest.raises(FindingsError, match=message):
            _batch(_csv(_row("ESC6", "corp-CA")), domain=domain)

    def test_the_domain_matches_whatever_its_case(self):
        assert _batch(_csv(_row("ESC6", "corp-CA", forest="CORP.example")), domain="Corp.Example")["findings"]

    @pytest.mark.parametrize(("content", "message"), [
        (b"Name,Issue\r\nx,y\r\n", "no Forest, Technique, Risk column"),
        (b"\xff\xfeF\x00", "not UTF-8"),
        (b"x" * (locksmith.MAX_BYTES + 1), "larger than"),
    ])  # fmt: skip
    def test_what_is_not_a_locksmith_csv_is_refused(self, content, message):
        with pytest.raises(FindingsError, match=message):
            _batch(content)

    def test_too_many_rows_are_refused(self):
        rows = [_row("ESC1", f"T{n}") for n in range(locksmith.MAX_ROWS + 1)]
        with pytest.raises(FindingsError, match="more than"):
            _batch(_csv(*rows))

    def test_text_is_printable(self):
        title = _batch(_csv(_row("ESC1", "WebServer", issue="line one\nline‮two\x1b[2J")))["findings"][0]["title"]
        assert title == "line one line two [2J"

    def test_the_run_id_is_the_time_the_domain_and_the_content(self):
        content = _csv(_row("ESC1", "WebServer"))
        assert _batch(content)["run_id"] != _batch(content, complete=False)["run_id"]
        assert _batch(content)["run_id"].startswith("locksmith-corp.example-20261115T220000Z-")
        assert _batch(content)["run_id"].endswith("-complete")
        later = json.loads(locksmith.to_batch(content, DOMAINS, domain="corp.example", complete=True,
                                              observed=WHEN + timedelta(days=1)))  # fmt: skip
        assert later["run_id"] != _batch(content)["run_id"], "a later run that found the same is a new run"

    def test_a_long_domain_still_makes_a_valid_run_id(self):
        domain = "a" * 40 + "." + "b" * 40 + ".example"
        batch = json.loads(locksmith.to_batch(b"", frozenset({domain}), domain=domain, complete=False, observed=WHEN))
        from src.posture.findings.models import parse_batch

        assert len(batch["run_id"]) <= 128 and parse_batch(json.dumps(batch).encode(), "test").run_id

    @pytest.mark.parametrize(("text", "expected"), [
        ("2026-11-16T13:05:00Z", datetime(2026, 11, 16, 13, 5, tzinfo=timezone.utc)),
        ("2026-11-16T14:05:00+01:00", datetime(2026, 11, 16, 13, 5, tzinfo=timezone.utc)),
        ("2026-11-16T14:05:00+0100", datetime(2026, 11, 16, 13, 5, tzinfo=timezone.utc)),
        ("2026-11-16T13:05:00.5Z", datetime(2026, 11, 16, 13, 5, 0, 500000, tzinfo=timezone.utc)),
    ])  # fmt: skip
    def test_the_observed_time_is_read_with_its_zone(self, text, expected):
        assert locksmith.parse_observed(text) == expected

    @pytest.mark.parametrize(("text", "message"), [
        (None, "when Locksmith ran"), ("yesterday", "when Locksmith ran"), ("2026-11-16T13:05:00", "needs a zone"),
    ])  # fmt: skip
    def test_an_observed_time_posture_cannot_place_is_refused(self, text, message):
        with pytest.raises(FindingsError, match=message):
            locksmith.parse_observed(text)

    def test_rule_ids(self):
        assert locksmith.rule_id("ESC11") == "locksmith.esc11" and locksmith.rule_id("DETECT") == "locksmith.auditing"


# ── through the import path, as a user and as an MCP client ──────────────────────────────────────
def _at(when: datetime) -> str:
    return when.replace(microsecond=0).isoformat()


def test_a_complete_later_report_retires_only_locksmiths_own_findings(ad_home, tmp_path):
    from src.posture.service import ServiceContext, findings_import, findings_query, ingest_batch, make_filters

    ctx = ServiceContext.from_env()
    now = datetime.now(timezone.utc)
    own = {"batch_version": 1, "run_id": "r-ad", "scanner": {"name": "posture-ad", "version": "1"},
           "observed_at": (now - timedelta(days=3)).isoformat(),
           "coverage": [{"host_id": "ad:corp.example", "layer": "active_directory", "complete": True}],
           "findings": [{"host_id": "ad:corp.example", "layer": "active_directory",
                         "rule": {"id": "adcs.esc1", "severity": "critical"},
                         "package": {"name": "WebServer", "type": "adcs_template"}}]}  # fmt: skip
    ingest_batch(ctx, json.dumps(own).encode(), "test", "t", sync=False)

    def run(name, content, when, complete):
        (tmp_path / name).write_bytes(content)
        return findings_import(ctx, tmp_path / name, "tester", "locksmith", domain="corp.example", complete=complete,
                               observed_at=_at(when))["counts"]  # fmt: skip

    assert (
        run("a.csv", _csv(_row("ESC6", "corp-CA"), _row("ESC8", "corp-CA")), now - timedelta(days=2), True)["new"] == 2
    )
    assert run("b.csv", _csv(_row("ESC6", "corp-CA")), now - timedelta(days=1), False)["fixed"] == 0
    assert run("c.csv", _csv(_row("ESC6", "corp-CA")), now - timedelta(hours=1), True)["fixed"] == 1
    fixed = findings_query(ctx, make_filters(states=("fixed",), limit=50))["findings"]
    assert [f["rule"]["id"] for f in fixed] == ["locksmith.esc8"], "posture-ad's own finding is untouched"


def test_a_domain_back_to_an_earlier_state_retires_what_was_fixed(ad_home, tmp_path):
    """clean, then ESC8, then clean again (byte-identical to the first): the third run is a new
    run and ESC8 is fixed."""
    from src.posture.service import ServiceContext, findings_import

    ctx = ServiceContext.from_env()
    now = datetime.now(timezone.utc)
    clean, esc8 = _csv(_row("ESC6", "corp-CA")), _csv(_row("ESC6", "corp-CA"), _row("ESC8", "corp-CA"))
    counts = []
    for n, (content, ago) in enumerate(((clean, 3), (esc8, 2), (clean, 1))):
        (tmp_path / f"{n}.csv").write_bytes(content)
        counts.append(findings_import(ctx, tmp_path / f"{n}.csv", "tester", "locksmith", domain="corp.example",
                                      complete=True, observed_at=_at(now - timedelta(days=ago)))["counts"])  # fmt: skip
    assert counts[1]["new"] == 1 and counts[2]["fixed"] == 1


def test_a_report_again_at_its_own_time_changes_nothing_and_an_earlier_time_is_refused(ad_home, tmp_path):
    from src.posture.service import ServiceContext, findings_import

    ctx = ServiceContext.from_env()
    now = datetime.now(timezone.utc)
    (tmp_path / "tue.csv").write_bytes(_csv(_row("ESC6", "corp-CA"), _row("ESC8", "corp-CA")))
    first = findings_import(ctx, tmp_path / "tue.csv", "tester", "locksmith", domain="corp.example", complete=True,
                            observed_at=_at(now - timedelta(days=1)))  # fmt: skip
    again = findings_import(ctx, tmp_path / "tue.csv", "tester", "locksmith", domain="corp.example", complete=True,
                            observed_at=_at(now - timedelta(days=1)))  # fmt: skip
    assert first["status"] == "ingested" and again["status"] == "already_ingested"
    (tmp_path / "mon.csv").write_bytes(_csv(_row("ESC6", "corp-CA")))
    with pytest.raises(FindingsError, match="older than data already imported"):
        findings_import(ctx, tmp_path / "mon.csv", "tester", "locksmith", domain="corp.example", complete=True,
                        observed_at=_at(now - timedelta(days=2)))  # fmt: skip


def test_a_time_in_the_future_is_refused(ad_home, tmp_path):
    from src.posture.service import ServiceContext, findings_import

    (tmp_path / "future.csv").write_bytes(_csv(_row("ESC6", "corp-CA")))
    with pytest.raises(FindingsError, match="future"):
        findings_import(ServiceContext.from_env(), tmp_path / "future.csv", "tester", "locksmith",
                        domain="corp.example", observed_at=_at(datetime.now(timezone.utc) + timedelta(days=9)))  # fmt: skip


@pytest.mark.parametrize(
    "extra", [{"domain": "corp.example"}, {"complete": True}, {"observed_at": "2026-11-16T13:05:00Z"}]
)
def test_locksmith_options_belong_to_locksmith_only(ad_home, tmp_path, extra):
    from src.posture.service import ServiceContext, findings_import

    (tmp_path / "x.json").write_bytes(b"{}")
    with pytest.raises(FindingsError, match="only for the locksmith format"):
        findings_import(ServiceContext.from_env(), tmp_path / "x.json", "tester", "pingcastle", **extra)


def test_the_cli_imports_a_report_in_every_format(ad_home, tmp_path):
    from tests.posture.test_cli import run_cli

    report = tmp_path / "Locksmith ADCSIssues.CSV"
    report.write_bytes(_csv(_row("ESC8", "corp-CA", "Critical")))
    when = _at(datetime.now(timezone.utc) - timedelta(minutes=5))
    for fmt in ("json", "table", "summary"):
        done = run_cli(ad_home, "posture", "findings", "import", str(report), "--format", "locksmith",
                       "--domain", "corp.example", "--observed-at", when, "--complete", "-o", fmt)  # fmt: skip
        assert done.returncode == 0, done.stderr
    assert "locksmith" in done.stdout
    no_domain = run_cli(ad_home, "posture", "findings", "import", str(report), "--format", "locksmith",
                        "--observed-at", when)  # fmt: skip
    assert no_domain.returncode != 0 and "names the forest" in no_domain.stderr
    no_time = run_cli(ad_home, "posture", "findings", "import", str(report), "--format", "locksmith",
                      "--domain", "corp.example")  # fmt: skip
    assert no_time.returncode != 0 and "when Locksmith ran" in no_time.stderr


@pytest.mark.asyncio
async def test_an_mcp_client_imports_a_report_from_the_imports_folder(ad_home):
    from fastmcp import Client
    from fastmcp.exceptions import ToolError

    from src.posture.server import build_server

    imports = Path(ad_home) / "imports"
    imports.mkdir(mode=0o700, exist_ok=True)
    (imports / "Locksmith 2026-11-15 10-00-00 ADCSIssues.CSV").write_bytes(_csv(_row("ESC11", "corp-CA")))
    arguments = {"format": "locksmith", "domain": "corp.example",
                 "observed_at": _at(datetime.now(timezone.utc) - timedelta(minutes=5))}  # fmt: skip
    async with Client(build_server()) as client:
        result = await client.call_tool(
            "posture_findings_import", {"file": "Locksmith 2026-11-15 10-00-00 ADCSIssues.CSV", **arguments}
        )
        with pytest.raises(ToolError, match="no paths"):
            await client.call_tool("posture_findings_import", {"file": "../escape.csv", **arguments})
    data = json.loads(result[0].text)
    assert data["scanner"] == "locksmith unknown" and data["counts"]["new"] == 1

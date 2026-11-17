"""`posture export`: findings as ECS, CSV, OCSF and an HTML report (src/posture/export*.py)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import stat
import sys

import pytest
from tests.posture.test_findings import ROOT_LOGIN, SSH_CVE, XZ_CVE, _write_batch, batch, vuln

from src.posture import export as export_module
from src.posture.errors import PostureError
from src.posture.export_ocsf import event
from src.posture.ledger import read_entries

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")

HOSTILE = '=HYPERLINK("http://evil.example","x")<script>alert(1)</script>'


def _doc(**over) -> dict:
    posture = {"fingerprint": "ab" * 32, "layer": "os_packages", "state": "new", "first_seen": "2026-11-01T09:00:00+00:00",
               "last_seen": "2026-11-01T09:00:00+00:00", "fixed_at": None, "reopen_count": 0, "conflict": False,
               "sources": [{"scanner": "trivy"}], "control_refs": [], **over.pop("posture", {})}  # fmt: skip
    return {"@timestamp": posture["last_seen"], "host": {"id": "web01", "name": "web01.corp.example"},
            "labels": {"tenant": "default"}, "posture": posture, **over}  # fmt: skip


def _imported(tmp_path, findings: list[dict], layers=("os_packages",)):
    from src.posture.service import ServiceContext, findings_import

    ctx = ServiceContext.from_env()
    findings_import(ctx, _write_batch(tmp_path, batch("r1", findings, layers=layers)), actor="t@t")
    return ctx


def _export(ctx, fmt, **kw):
    from src.posture.enrich.views import risk_filters
    from src.posture.service import make_filters

    return export_module.export(ctx, "tester@test", fmt, kw.pop("filters", make_filters()), risk_filters(), **kw)


class TestUntrustedText:
    @pytest.mark.parametrize("start", ["=", "+", "-", "@", "\t", "\r"])
    def test_a_csv_cell_a_spreadsheet_would_run_gets_an_apostrophe(self, start):
        assert export_module._safe_cell(start + "1+1") == "'" + start + "1+1"
        assert export_module._safe_cell("openssh 1:9.2") == "openssh 1:9.2"

    def test_hostile_text_is_inert_in_csv_and_html(self):
        document = _doc(posture={"untrusted": {"title": HOSTILE}},
                        package={"name": "@SUM(A1)", "version": "-1"}, vulnerability={"id": "CVE-2024-1", "severity": "high"})  # fmt: skip
        row = next(csv.DictReader(io.StringIO(export_module._csv([document]))))
        assert row["title"].startswith("'=") and row["package"] == "'@SUM(A1)" and row["package_version"] == "'-1"
        page = export_module.render("html", [document], {"tenant": "t", "generated_at": "now", "filters": "<b>",
                                                         "truncated": False, "version": "x"})  # fmt: skip
        assert "<script" not in page and "&lt;script&gt;" in page and "&lt;b&gt;" in page
        assert "default-src 'none'" in page


class TestOcsf:
    def test_a_cve_is_a_vulnerability_finding(self):
        risk = {"kev": {"listed": True}, "epss": {"score": 0.97, "percentile": 0.99}}
        found = event(_doc(vulnerability={"id": "CVE-2024-3094", "severity": "critical", "score": {"base": 10.0, "version": "3.1"}},
                           package={"name": "xz-utils", "version": "5.6.0"},
                           posture={"risk": risk, "fix": {"available": True, "version": "5.6.1"}}), "default", "9.9")  # fmt: skip
        assert (found["class_uid"], found["category_uid"], found["type_uid"], found["severity_id"]) == (
            2002,
            2,
            200201,
            5,
        )
        detail = found["vulnerabilities"][0]
        assert detail["cve"] == {"uid": "CVE-2024-3094", "cvss": [{"version": "3.1", "base_score": 10.0}],
                                 "epss": {"score": "0.97", "percentile": 0.99}}  # OCSF: score is a string  # fmt: skip
        assert detail["affected_packages"] == [{"name": "xz-utils", "version": "5.6.0", "fixed_in_version": "5.6.1"}]
        assert detail["is_fix_available"] is True and detail["is_exploit_available"] is True
        assert found["metadata"]["version"] == "1.9.0" and found["finding_info"]["uid"] == "ab" * 32

    def test_not_listed_in_kev_claims_no_exploit_and_a_non_cve_is_an_advisory(self):
        found = event(_doc(vulnerability={"id": "DSA-5000-1", "severity": "low"},
                           posture={"risk": {"kev": {"listed": False}}}), "t", "v")  # fmt: skip
        detail = found["vulnerabilities"][0]
        assert (
            "is_exploit_available" not in detail and detail["advisory"] == {"uid": "DSA-5000-1"} and "cve" not in detail
        )

    def test_a_check_is_a_compliance_finding_and_a_fixed_one_is_closed(self):
        found = event(_doc(rule={"id": "sshd_disable_root_login", "ruleset": "CIS", "severity": "medium"},
                           posture={"state": "fixed", "layer": "config", "control_refs": ["CIS 5.2.7"]}), "t", "v")  # fmt: skip
        assert (found["class_uid"], found["activity_id"], found["type_uid"], found["status_id"]) == (2003, 3, 200303, 4)
        assert found["compliance"] == {"control": "sshd_disable_root_login", "status_id": 1, "status": "Pass",
                                       "standards": ["CIS"], "requirements": ["CIS 5.2.7"]}  # fmt: skip

    def test_no_null_values_reach_ocsf(self):
        found = event(_doc(host={"id": "h"}, rule={"id": "x"}), "t", "v")
        text = json.dumps(found)
        assert "null" not in text and found["device"] == {"type_id": 0, "uid": "h"}


class TestExport:
    def test_every_format_to_a_private_file_ledgered_with_its_hash(self, configured_home, tmp_path):
        ctx = _imported(
            tmp_path, [vuln(SSH_CVE, title="regreSSHion"), vuln(XZ_CVE, package="xz-utils", version="5.6.0")]
        )
        for fmt in export_module.FORMATS:
            summary, text = _export(ctx, fmt)
            path = configured_home / "exports" / summary["destination"].rsplit("/", 1)[1]
            assert text is None and summary["findings"] == 2 and path.suffix == "." + export_module.EXTENSIONS[fmt]
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
            assert hashlib.sha256(path.read_bytes()).hexdigest() == summary["sha256"]
            entry = [e for e in read_entries(ctx.home.ledger_file) if e["action"] == "findings_export"][-1]
            assert entry["detail"]["format"] == fmt and entry["detail"]["sha256"] == summary["sha256"]
        lines = (configured_home / "exports").glob("*.ndjson")
        assert all(len(p.read_text().splitlines()) == 2 for p in lines)

    def test_filters_select_and_stdout_returns_the_text(self, configured_home, tmp_path):
        from src.posture.service import make_filters

        ctx = _imported(tmp_path, [vuln(SSH_CVE), vuln(XZ_CVE, package="xz-utils", version="5.6.0")])
        summary, text = _export(ctx, "ecs", filters=make_filters(severities=("critical",)), to_stdout=True)
        docs = [json.loads(line) for line in text.splitlines()]
        assert summary["destination"] == "stdout" and [d["vulnerability"]["id"] for d in docs] == ["CVE-2024-3094"]
        assert (
            summary["sha256"] == hashlib.sha256(text.encode()).hexdigest() and "severity=critical" in summary["filters"]
        )

    def test_more_than_one_export_holds_is_said(self, configured_home, tmp_path, monkeypatch):
        ctx = _imported(tmp_path, [vuln(SSH_CVE), vuln(XZ_CVE, package="xz-utils", version="5.6.0")])
        monkeypatch.setattr(export_module, "MAX_FINDINGS", 1)
        summary, text = _export(ctx, "csv", to_stdout=True)
        assert summary["truncated"] and summary["findings"] == 1 and len(text.splitlines()) == 2  # header + 1

    def test_checks_and_vulnerabilities_together(self, configured_home, tmp_path):
        rule = {"host_id": "web01", "layer": "config", "rule": ROOT_LOGIN}
        ctx = _imported(tmp_path, [vuln(SSH_CVE), rule], layers=("os_packages", "config"))
        _, text = _export(ctx, "ocsf", to_stdout=True)
        assert sorted(json.loads(line)["class_uid"] for line in text.splitlines()) == [2002, 2003]

    def test_an_unknown_format_is_refused(self, configured_home, tmp_path):
        ctx = _imported(tmp_path, [vuln(SSH_CVE)])
        with pytest.raises(PostureError, match="unknown export format"):
            _export(ctx, "xlsx")


def test_cli_export_to_stdout_and_to_a_file(configured_home, tmp_path):
    from tests.posture.test_cli import run_cli

    source = _write_batch(tmp_path, batch("r1", [vuln(SSH_CVE), vuln(XZ_CVE, package="xz-utils", version="5.6.0")]))
    assert run_cli(configured_home, "posture", "findings", "import", str(source)).returncode == 0
    piped = run_cli(configured_home, "posture", "export", "-f", "csv", "--severity", "critical")
    assert piped.returncode == 0, piped.stderr
    rows = list(csv.DictReader(io.StringIO(piped.stdout)))
    assert [r["issue"] for r in rows] == ["CVE-2024-3094"] and "Exported 1 finding(s) as csv to stdout" in piped.stderr
    for fmt in ("json", "table", "summary"):
        target = tmp_path / f"report-{fmt}.html"
        written = run_cli(configured_home, "posture", "export", "-f", "html", "--file", str(target), "-o", fmt)
        assert written.returncode == 0, written.stderr
        assert target.read_text().startswith("<!doctype html>") and str(target) in written.stdout
    bad = run_cli(configured_home, "posture", "export", "-f", "csv", "--layer", "nope")
    assert bad.returncode == 2 and "unknown layer" in bad.stderr


@pytest.mark.asyncio
async def test_mcp_export_writes_a_file_and_returns_no_content(configured_home, tmp_path):
    from fastmcp import Client

    from src.posture.server import build_server

    _imported(tmp_path, [vuln(SSH_CVE, title=HOSTILE)])
    async with Client(build_server()) as client:
        data = json.loads((await client.call_tool("posture_export", {"format": "ocsf", "kev_only": False}))[0].text)
    assert data["findings"] == 1 and data["destination"].startswith(str(configured_home / "exports"))
    assert "HYPERLINK" not in json.dumps(data)  # the content stays in the file, away from the model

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
    """(summary, text): text is what went to the stream when `to_stdout`, else None."""
    from src.posture.enrich.views import risk_filters
    from src.posture.service import make_filters

    filters = kw.pop("filters", make_filters())
    if kw.pop("to_stdout", False):
        buffer = io.BytesIO()
        summary = export_module.export(ctx, "tester@test", fmt, filters, risk_filters(), stream=buffer, **kw)
        return summary, buffer.getvalue().decode()
    return export_module.export(ctx, "tester@test", fmt, filters, risk_filters(), **kw), None


class TestUntrustedText:
    @pytest.mark.parametrize("start", ["=", "+", "-", "@", "\t", "\r", " =", "\n=", "\ufeff=", "\x00@", "\xa0+"])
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
        # the hostile title is escaped, never reaches a script context; the only <script> is the
        # report's own static filter/sort code (which contains no finding data)
        assert "<script>alert(1)" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
        assert "&lt;b&gt;" in page and page.count("<script>") == 1
        script_block = page.split("<script>")[1].split("</script>")[0]
        assert "alert(1)" not in script_block  # finding data never lands inside the script
        assert "default-src 'none'" in page and 'id="rows"' in page  # still locked down, now interactive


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


_META = {"version": "9.9", "tenant": "t", "generated_at": "now", "filters": "f", "truncated": False}


class TestSarif:
    def test_sarif_is_2_1_0_with_rule_severity_fix_and_fingerprint(self):
        doc = _doc(vulnerability={"id": "CVE-2024-3094", "severity": "critical"},
                   package={"name": "xz-utils", "version": "5.6.0"},
                   posture={"risk": {"kev": {"listed": True}, "epss": {"score": 0.9}},
                            "fix": {"available": True, "version": "5.6.1"}})  # fmt: skip
        out = json.loads(export_module.render("sarif", [doc], _META))
        assert out["version"] == "2.1.0"
        run = out["runs"][0]
        assert run["tool"]["driver"]["name"] == "CrowdSentinel posture"
        rule = run["tool"]["driver"]["rules"][0]
        assert rule["id"] == "CVE-2024-3094" and rule["properties"]["security-severity"] == "9.5"
        res = run["results"][0]
        assert res["ruleId"] == "CVE-2024-3094" and res["level"] == "error"
        assert res["properties"]["kev"] is True and res["partialFingerprints"]["postureFingerprint"] == "ab" * 32
        assert "5.6.1" in res["message"]["text"] and res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]

    def test_sarif_severity_maps_to_level_and_rules_dedupe(self):
        docs = [_doc(rule={"id": "triage.x", "severity": "medium", "name": "n"}, posture={"layer": "triage"}),
                _doc(rule={"id": "triage.x", "severity": "medium", "name": "n"}, posture={"layer": "triage"})]  # fmt: skip
        run = json.loads(export_module.render("sarif", docs, _META))["runs"][0]
        assert len(run["results"]) == 2 and len(run["tool"]["driver"]["rules"]) == 1  # one rule, two results
        assert run["results"][0]["level"] == "warning"  # medium -> warning


class TestJUnit:
    def test_junit_is_well_formed_grouped_by_layer_and_states_shape(self):
        import xml.dom.minidom as minidom

        docs = [
            _doc(vulnerability={"id": "CVE-2024-3094", "severity": "critical"},
                 package={"name": "xz-utils", "version": "5.6.0"},
                 posture={"state": "new", "layer": "os_packages", "fix": {"available": True, "version": "5.6.1"}}),
            _doc(vulnerability={"id": "CVE-2026-1", "severity": "low"},
                 posture={"state": "fixed", "layer": "os_packages", "fingerprint": "cc" * 32}),
            _doc(rule={"id": "triage.sudo_root_rule", "severity": "high", "name": "sudo root rule"},
                 posture={"state": "accepted", "layer": "integrity", "fingerprint": "dd" * 32}),
        ]  # fmt: skip
        out = export_module.render("junit", docs, _META)
        parsed = minidom.parseString(out)  # raises if not well-formed
        root = parsed.documentElement
        assert root.tagName == "testsuites"
        suites = {s.getAttribute("name"): s for s in parsed.getElementsByTagName("testsuite")}
        assert set(suites) == {"os_packages", "integrity"}  # one testsuite per layer
        pkgs_cases = suites["os_packages"].getElementsByTagName("testcase")
        assert len(pkgs_cases) == 2
        failed = [c for c in pkgs_cases if c.getElementsByTagName("failure")]
        assert len(failed) == 1 and failed[0].getElementsByTagName("failure")[0].getAttribute("type") == "critical"
        integ_case = suites["integrity"].getElementsByTagName("testcase")[0]
        assert integ_case.getElementsByTagName("skipped") and not integ_case.getElementsByTagName("failure")

    def test_junit_escapes_untrusted_text_and_handles_empty(self):
        import xml.dom.minidom as minidom

        empty = minidom.parseString(export_module.render("junit", [], _META))
        assert empty.documentElement.tagName == "testsuites" and empty.documentElement.getAttribute("tests") == "0"
        doc = _doc(posture={"untrusted": {"title": HOSTILE}, "state": "new", "layer": "os_packages"},
                   package={"name": 'q"<x>&', "version": "1"},
                   vulnerability={"id": "CVE-1", "severity": "high"})  # fmt: skip
        parsed = minidom.parseString(export_module.render("junit", [doc], _META))
        case = parsed.getElementsByTagName("testcase")[0]
        assert case.getAttribute("name") == HOSTILE  # the title round-trips through XML escape
        out = export_module.render("junit", [doc], _META)
        assert "<script>alert" not in out and "&lt;" in out

    def test_junit_cdata_body_survives_terminator_and_controls(self):
        """A host name or scanner value containing `]]>` or a C0 control must not break the
        CDATA body: the XML has to stay well-formed. Empty findings must round-trip too."""
        import xml.dom.minidom as minidom

        doc = _doc(host={"id": "a]]>b", "name": "a]]>b"},
                   package={"name": "p]]>pkg", "version": "1.0\x00bad"},
                   vulnerability={"id": "CVE-]]>INJ", "severity": "high"},
                   posture={"state": "new", "layer": "os_packages"})  # fmt: skip
        out = export_module.render("junit", [doc], _META)
        parsed = minidom.parseString(out)  # raises if the CDATA injection breaks the doc
        failures = parsed.getElementsByTagName("failure")
        assert len(failures) == 1
        text = "".join(c.data for c in failures[0].childNodes if c.nodeType == c.CDATA_SECTION_NODE)
        assert "CVE-]]>INJ" in text and "a]]>b" in text  # the terminator split restores the exact bytes
        assert "\x00" not in text  # C0 controls are stripped


class TestXml:
    def test_xml_is_well_formed_and_escapes_untrusted_values(self):
        import xml.dom.minidom as minidom

        doc = _doc(posture={"untrusted": {"title": HOSTILE}}, package={"name": 'q"<x>&', "version": "1"},
                   vulnerability={"id": "CVE-1", "severity": "high"})  # fmt: skip
        out = export_module.render("xml", [doc], {**_META, "filters": "<b>"})
        parsed = minidom.parseString(out)  # raises if not well-formed
        finding = parsed.getElementsByTagName("finding")[0]
        assert finding.getAttribute("severity") == "high" and finding.getAttribute("kev") == "no"
        # the parser returns the original strings, proving they were escaped in the markup, not broken
        assert parsed.getElementsByTagName("issue")[0].getAttribute("title") == HOSTILE
        assert parsed.getElementsByTagName("package")[0].getAttribute("name") == 'q"<x>&'
        assert "<script>alert" not in out and "&lt;" in out

    def test_xml_empty_is_still_well_formed(self):
        import xml.dom.minidom as minidom

        parsed = minidom.parseString(export_module.render("xml", [], _META))
        assert parsed.documentElement.tagName == "posture_findings"

    def test_xml_stays_well_formed_with_control_characters(self):
        import xml.dom.minidom as minidom

        # a NUL / 0x01 / 0x1f from a scanner string must not make the document unparseable
        doc = _doc(package={"name": "ev\x00i\x01l\x1f", "version": "1"},
                   posture={"untrusted": {"title": "t\x0bt"}}, vulnerability={"id": "CVE-1", "severity": "high"})  # fmt: skip
        out = export_module.render("xml", [doc], _META)
        parsed = minidom.parseString(out)  # raises if the control chars leaked through
        assert parsed.getElementsByTagName("package")[0].getAttribute("name") == "evil"  # stripped


class TestHtmlRobustness:
    def test_a_crafted_severity_cannot_break_the_filter_selector(self):
        # a hostile severity is normalised to a known token, so data-sev is always a safe JS/CSS value
        doc = _doc(vulnerability={"id": "CVE-1", "severity": '"]},x'})
        page = export_module.render("html", [doc], _META)
        assert 'data-sev="unknown"' in page and 'data-sev="&quot;]},x"' not in page
        assert '"]},x' not in page.split("<tbody")[1]  # the hostile string never reaches the row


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


class TestReviewOfE48c080:
    def test_an_existing_file_is_kept_unless_forced_and_the_ledger_says_so(self, configured_home, tmp_path):
        ctx = _imported(tmp_path, [vuln(SSH_CVE)])
        target = tmp_path / "out.csv"
        target.write_text("keep me")
        with pytest.raises(PostureError, match="exists: give another name, or --force"):
            _export(ctx, "csv", target=target)
        assert target.read_text() == "keep me"
        summary, _ = _export(ctx, "csv", target=target, force=True)
        assert summary["replaced"] and target.read_text().startswith("fingerprint,")
        entry = [e for e in read_entries(ctx.home.ledger_file) if e["action"] == "findings_export"][-1]
        assert entry["detail"]["replaced"] is True and entry["subject"] == str(target)

    def test_a_directory_or_a_link_is_refused_cleanly(self, configured_home, tmp_path):
        ctx = _imported(tmp_path, [vuln(SSH_CVE)])
        (tmp_path / "d").mkdir()
        with pytest.raises(PostureError, match="is a directory"):
            _export(ctx, "csv", target=tmp_path / "d")
        (tmp_path / "link.csv").symlink_to(tmp_path / "elsewhere.csv")
        with pytest.raises(PostureError, match="symbolic link"):
            _export(ctx, "csv", target=tmp_path / "link.csv", force=True)
        assert not (tmp_path / "elsewhere.csv").exists() and not list(tmp_path.glob(".*.part"))

    def test_findings_are_read_and_written_a_batch_at_a_time(self, configured_home, tmp_path, monkeypatch):
        from src.posture.findings import store as store_module

        many = [vuln({"id": f"CVE-2024-{1000 + i}", "severity": "low"}, package=f"p{i}") for i in range(30)]
        ctx = _imported(tmp_path, many)
        seen = []
        original = store_module.FindingsStore.iter_matching

        def spy(self, tenant, filters, cap, batch=500):
            return original(self, tenant, filters, cap, batch=7)

        monkeypatch.setattr(store_module.FindingsStore, "iter_matching", spy)

        class Stream(io.BytesIO):
            def write(self, data):
                seen.append(len(data))
                return super().write(data)

        summary = export_module.export(ctx, "t", "ecs", __import__("src.posture.service", fromlist=["x"]).make_filters(),
                                       __import__("src.posture.enrich.views", fromlist=["x"]).risk_filters(), stream=Stream())  # fmt: skip
        assert summary["findings"] == 30 and len(seen) == 30  # one write per finding, never one big blob

    def test_output_cut_short_is_ledgered_as_incomplete(self, configured_home, tmp_path):
        ctx = _imported(tmp_path, [vuln(SSH_CVE), vuln(XZ_CVE, package="xz-utils", version="5.6.0")])

        class Closed(io.BytesIO):
            def write(self, data):
                raise BrokenPipeError(32, "Broken pipe")

        with pytest.raises(BrokenPipeError):
            export_module.export(ctx, "t", "ecs", __import__("src.posture.service", fromlist=["x"]).make_filters(),
                                 __import__("src.posture.enrich.views", fromlist=["x"]).risk_filters(), stream=Closed())  # fmt: skip
        entry = [e for e in read_entries(ctx.home.ledger_file) if e["action"] == "findings_export"][-1]
        assert entry["detail"]["complete"] is False and entry["subject"] == "stdout"


class TestDefectDojo:
    # DefectDojo's generic JSON parser (dojo/tools/generic/json_parser.py): it refuses a finding
    # without these, or with any field outside its list. Kept to fields older releases accept too.
    REQUIRED = {"title", "severity", "description"}
    LONG_ACCEPTED = REQUIRED | {"date", "cve", "cvssv3_score", "epss_score", "epss_percentile", "mitigation",
                                "references", "active", "verified", "is_mitigated", "mitigated", "file_path",
                                "component_name", "component_version", "unique_id_from_tool", "vuln_id_from_tool",
                                "tags"}  # fmt: skip

    def test_every_finding_is_one_defectdojo_accepts(self, configured_home, tmp_path):
        rule = {"host_id": "web01", "layer": "config", "rule": {"id": "sshd_root_login", "severity": "unknown"}}
        ctx = _imported(tmp_path, [vuln(SSH_CVE, title="regreSSHion"), vuln(XZ_CVE, package="xz-utils"), rule],
                        layers=("os_packages", "config"))  # fmt: skip
        summary, text = _export(ctx, "defectdojo", to_stdout=True)
        data = json.loads(text)
        assert data["name"] == "CrowdSentinel posture" and len(data["findings"]) == summary["findings"] == 3
        for found in data["findings"]:
            assert self.REQUIRED <= set(found) <= self.LONG_ACCEPTED, set(found) - self.LONG_ACCEPTED
            assert found["severity"] in {"Critical", "High", "Medium", "Low", "Info"}
        by_issue = {f["vuln_id_from_tool"]: f for f in data["findings"]}
        assert (
            by_issue["CVE-2024-3094"]["cve"] == "CVE-2024-3094" and by_issue["CVE-2024-3094"]["severity"] == "Critical"
        )
        assert (
            by_issue["sshd_root_login"]["severity"] == "Info"
            and "severity-unknown" in by_issue["sshd_root_login"]["tags"]
        )
        assert len({f["unique_id_from_tool"] for f in data["findings"]}) == 3  # re-imports update, never duplicate

    def test_empty_and_fixed(self, configured_home, tmp_path):
        from src.posture.export_dojo import finding

        assert json.loads(export_module.render("defectdojo", [], {"version": "x"}))["findings"] == []
        fixed = finding(_doc(vulnerability={"id": "CVE-2024-1", "severity": "high"},
                             posture={"state": "fixed", "fixed_at": "2026-11-02T00:00:00+00:00",
                                      "risk": {"kev": {"listed": True, "date_added": "2026-01-01"},
                                               "ssvc": {"decision": "track*"}}}))  # fmt: skip
        assert fixed["is_mitigated"] and not fixed["active"] and fixed["mitigated"].startswith("2026-11-02")
        assert {"kev", "ssvc-track-star"} <= set(fixed["tags"]) and "CISA KEV" in fixed["description"]

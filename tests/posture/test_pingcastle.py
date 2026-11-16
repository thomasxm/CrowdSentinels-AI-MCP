"""PingCastle reports brought by the user (src/posture/scanners/pingcastle.py): converted into a
posture batch, imported through `posture findings import --format pingcastle` and the MCP tool.
The report below has PingCastle's shape (HealthcheckData, RiskRules) with made-up rule text."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.posture.errors import FindingsError
from src.posture.scanners import pingcastle

DOMAINS = frozenset({"corp.example"})
VERSION = ".".join(("3", "4", "1", "38"))  # four parts, as PingCastle numbers its releases (not an address)


def _rule(risk_id, points, rationale="A made-up rationale for the test", category="StaleObjects", model="Inactive"):
    return (f"<HealthcheckRiskRule><Points>{points}</Points><Category>{category}</Category><Model>{model}</Model>"
            f"<RiskId>{risk_id}</RiskId><Rationale>{rationale}</Rationale><Details><string>x</string></Details>"
            "</HealthcheckRiskRule>")  # fmt: skip


def _report(*rules, domain="corp.example", generated="2026-11-15T22:00:00", version=VERSION) -> bytes:
    return (f'<?xml version="1.0" encoding="utf-8"?><HealthcheckData><EngineVersion>{version}</EngineVersion>'
            f"<GenerationDate>{generated}</GenerationDate><DomainFQDN>{domain}</DomainFQDN>"
            f"<RiskRules>{''.join(rules)}</RiskRules></HealthcheckData>").encode()  # fmt: skip


class TestConvert:
    def test_each_risk_rule_is_a_finding_under_the_domain(self):
        batch = json.loads(pingcastle.to_batch(_report(_rule("S-OldNtlm", 50), _rule("A-Krbtgt", 20)), DOMAINS))
        assert batch["scanner"] == {"name": "pingcastle", "version": VERSION}
        assert batch["coverage"] == [{"host_id": "ad:corp.example", "host_name": "corp.example (Active Directory)",
                                      "layer": "active_directory", "complete": True}]  # fmt: skip
        first = batch["findings"][0]
        assert first["rule"] == {"id": "pingcastle.S-OldNtlm", "name": "S-OldNtlm", "ruleset": "pingcastle",
                                 "severity": "critical"}  # fmt: skip
        assert first["title"] == "A made-up rationale for the test"
        assert first["control_refs"] == ["pingcastle:StaleObjects", "pingcastle:Inactive"]
        assert batch["observed_at"] == "2026-11-15T22:00:00+00:00", "no zone: UTC"

    @pytest.mark.parametrize(("points", "severity"), [(0, "info"), (1, "low"), (9, "low"), (10, "medium"),
                                                      (29, "medium"), (30, "high"), (49, "high"), (50, "critical")])  # fmt: skip
    def test_points_map_to_severities(self, points, severity):
        assert pingcastle.severity(points) == severity

    def test_a_domain_the_inventory_does_not_name_is_refused(self):
        with pytest.raises(FindingsError, match="no domain the inventory names"):
            pingcastle.to_batch(_report(domain="other.example"), DOMAINS)

    @pytest.mark.parametrize("content", [
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><HealthcheckData/>',
        b'<HealthcheckData><!ENTITY a SYSTEM "file:///etc/passwd"></HealthcheckData>',
        b"<HealthcheckData><unclosed></HealthcheckData>",
        b"<Report><DomainFQDN>corp.example</DomainFQDN></Report>",
    ])  # fmt: skip
    def test_hostile_or_foreign_xml_is_refused(self, content):
        with pytest.raises(FindingsError):
            pingcastle.to_batch(content, DOMAINS)

    def test_a_document_type_anywhere_is_refused_before_elementtree_sees_it(self):
        late = (
            b'<?xml version="1.0"?><!--'
            + b"x" * 8192
            + b'--><!DOCTYPE HealthcheckData SYSTEM "http://192.0.2.1/x.dtd">'
        )
        with pytest.raises(FindingsError, match="document type or entity"):
            pingcastle.to_batch(late + _report().split(b"?>", 1)[1], DOMAINS)

    def test_too_many_rules_are_refused(self):
        rules = [_rule(f"R-{n}", 1) for n in range(pingcastle.MAX_RULES + 1)]
        with pytest.raises(FindingsError, match="more than"):
            pingcastle.to_batch(_report(*rules), DOMAINS)

    def test_unusable_rules_are_dropped_and_text_is_printable(self):
        batch = json.loads(pingcastle.to_batch(_report(
            _rule("bad id; rm", 10), _rule("S-Ok", "ten"), _rule("S-Good", 5, rationale="line\u202etwo"),
        ), DOMAINS))  # fmt: skip
        assert [f["rule"]["id"] for f in batch["findings"]] == ["pingcastle.S-Good"]
        assert batch["coverage"][0]["complete"] is False, "a rule posture could not use: nothing retires"
        assert "\u202e" not in batch["findings"][0]["title"], "bidirectional controls never reach a terminal"
        with pytest.raises(FindingsError, match="not well-formed"):  # a raw control character is not XML at all
            pingcastle.to_batch(_report(_rule("S-Esc", 5, rationale="a\u001b[2Jb")), DOMAINS)

    def test_a_report_without_risk_rules_is_refused_and_an_empty_one_is_clean(self):
        bare = _report().replace(b"<RiskRules></RiskRules>", b"")
        with pytest.raises(FindingsError, match="no RiskRules"):
            pingcastle.to_batch(bare, DOMAINS)
        clean = json.loads(
            pingcastle.to_batch(_report().replace(b"<RiskRules></RiskRules>", b"<RiskRules />"), DOMAINS)
        )
        assert clean["findings"] == [] and clean["coverage"][0]["complete"] is True

    def test_dotnet_dates_with_seven_fraction_digits_and_a_zone_are_utc(self):
        batch = json.loads(pingcastle.to_batch(_report(generated="2026-11-15T23:15:30.1234567+02:00"), DOMAINS))
        assert batch["observed_at"] == "2026-11-15T21:15:30.123456+00:00"
        assert batch["run_id"] == "pingcastle-corp.example-20261115T211530Z"

    @pytest.mark.parametrize(("generated", "expected"), [
        ("2026-11-15T23:15:30.5+02:00", "2026-11-15T21:15:30.500000+00:00"),
        ("2026-11-15T23:15:30.12345+02:00", "2026-11-15T21:15:30.123450+00:00"),
        ("2026-11-15T21:15:30Z", "2026-11-15T21:15:30+00:00"),
    ])  # fmt: skip
    def test_dotnet_dates_with_any_number_of_fraction_digits(self, generated, expected):
        assert json.loads(pingcastle.to_batch(_report(generated=generated), DOMAINS))["observed_at"] == expected

    @pytest.mark.parametrize(("raw", "expected"), [
        ("2026-11-15T23:15:30.5+02:00", "2026-11-15T23:15:30.500000+02:00"),
        ("2026-11-15T23:15:30.1234567+02:00", "2026-11-15T23:15:30.123456+02:00"),
        ("2026-11-15T23:15:30+02:00", "2026-11-15T23:15:30+02:00"),
    ])  # fmt: skip
    def test_fractions_become_six_digits_for_python_3_10(self, raw, expected):
        assert pingcastle.six_digit_fraction(raw) == expected

    def test_a_long_domain_still_makes_a_valid_run_id(self):
        from src.posture.findings.models import parse_batch

        domain = "a" * 40 + "." + "b" * 40 + ".example"
        content = pingcastle.to_batch(_report(domain=domain), frozenset({domain}))
        assert len(json.loads(content)["run_id"]) <= 128 and parse_batch(content, "test").run_id

    def test_a_risk_id_over_the_limit_is_unusable_not_cut(self):
        batch = json.loads(pingcastle.to_batch(_report(_rule("A" * 65, 10), _rule("S-Ok", 10)), DOMAINS))
        assert [f["rule"]["id"] for f in batch["findings"]] == ["pingcastle.S-Ok"]
        assert batch["coverage"][0]["complete"] is False

    def test_a_report_over_the_size_cap_is_refused(self):
        with pytest.raises(FindingsError, match="larger than"):
            pingcastle.to_batch(b" " * (pingcastle.MAX_BYTES + 1), DOMAINS)

    def test_a_bad_date_or_domain_is_refused(self):
        with pytest.raises(FindingsError, match="GenerationDate"):
            pingcastle.to_batch(_report(generated="yesterday"), DOMAINS)
        with pytest.raises(FindingsError, match="no usable domain"):
            pingcastle.to_batch(_report(domain="corp example"), DOMAINS)


# ── through the import path, as a user and as an MCP client ──────────────────────────────────────
def test_a_later_report_retires_only_pingcastles_own_findings(ad_home, tmp_path):
    from src.posture.service import ServiceContext, findings_import, findings_query, ingest_batch, make_filters

    ctx = ServiceContext.from_env()
    own = {"batch_version": 1, "run_id": "r-ad", "scanner": {"name": "posture-ad", "version": "1"},
           "observed_at": "2026-11-15T21:00:00+00:00",
           "coverage": [{"host_id": "ad:corp.example", "layer": "active_directory", "complete": True}],
           "findings": [{"host_id": "ad:corp.example", "layer": "active_directory",
                         "rule": {"id": "ad.laps_absent", "severity": "medium"}}]}  # fmt: skip
    ingest_batch(ctx, json.dumps(own).encode(), "test", "t", sync=False)
    first = tmp_path / "ad_hc_corp.example.xml"
    first.write_bytes(_report(_rule("S-OldNtlm", 50), _rule("A-Krbtgt", 20), generated="2026-11-14T22:00:00"))
    assert findings_import(ctx, first, "tester", "pingcastle")["counts"]["new"] == 2
    second = tmp_path / "ad_hc_corp.example-later.xml"
    second.write_bytes(_report(_rule("S-OldNtlm", 50), generated="2026-11-15T22:00:00"))
    assert findings_import(ctx, second, "tester", "pingcastle")["counts"]["fixed"] == 1
    states = {f["rule"]["id"]: f["posture"]["state"] for f in findings_query(ctx, make_filters(limit=50))["findings"]}
    assert states == {"pingcastle.S-OldNtlm": "open", "ad.laps_absent": "new"}, "the dropped rule is fixed (not listed)"
    fixed = findings_query(ctx, make_filters(states=("fixed",), limit=50))["findings"]
    assert [f["rule"]["id"] for f in fixed] == ["pingcastle.A-Krbtgt"], "posture-ad's own finding is untouched"


def test_the_cli_imports_a_report_in_every_format(ad_home, tmp_path):
    from tests.posture.test_cli import run_cli

    report = tmp_path / "ad_hc_corp.example.xml"
    report.write_bytes(_report(_rule("S-OldNtlm", 50)))
    for fmt in ("json", "table", "summary"):
        done = run_cli(ad_home, "posture", "findings", "import", str(report), "--format", "pingcastle", "-o", fmt)
        assert done.returncode == 0, done.stderr
    assert "pingcastle" in run_cli(ad_home, "posture", "findings", "import", str(report), "--format", "pingcastle",
                                   "-o", "json").stdout  # fmt: skip
    foreign = tmp_path / "ad_hc_other.xml"
    foreign.write_bytes(_report(domain="other.example"))
    refused = run_cli(ad_home, "posture", "findings", "import", str(foreign), "--format", "pingcastle")
    assert refused.returncode != 0 and "no domain the inventory names" in refused.stderr


@pytest.mark.asyncio
async def test_an_mcp_client_imports_a_report_from_the_imports_folder(ad_home):
    from fastmcp import Client

    from src.posture.server import build_server

    imports = Path(ad_home) / "imports"
    imports.mkdir(mode=0o700, exist_ok=True)
    (imports / "ad_hc_corp.example.xml").write_bytes(_report(_rule("S-OldNtlm", 50)))
    async with Client(build_server()) as client:
        result = await client.call_tool("posture_findings_import",
                                        {"file": "ad_hc_corp.example.xml", "format": "pingcastle"})  # fmt: skip
    data = json.loads(result[0].text)
    assert data["scanner"] == f"pingcastle {VERSION}" and data["counts"]["new"] == 1


def test_the_domains_the_inventory_names_are_what_a_report_may_speak_for(ad_home, configured_home):
    from src.posture.service import ServiceContext, inventory_ad_domains

    assert inventory_ad_domains(ServiceContext.from_env()) == frozenset({"corp.example"})


def test_no_inventory_host_naming_a_domain_admits_no_report(configured_home):
    from src.posture.service import ServiceContext, inventory_ad_domains

    assert inventory_ad_domains(ServiceContext.from_env()) == frozenset()

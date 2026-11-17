"""Guidance for AD findings imported from PingCastle, Locksmith and BloodHound (plan §10.7)."""

from __future__ import annotations

import json
import sys

import pytest
from tests.posture.test_locksmith import _csv, _row
from tests.posture.test_pingcastle import _report, _rule

from src.posture.remediation.ad_guidance import guidance

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")


def _import(ctx, tmp_path):
    from src.posture.service import findings_import, ingest_batch

    report = tmp_path / "ad_hc_corp.example.xml"
    report.write_bytes(_report(_rule("A-Krbtgt", 20), _rule("S-ADRegistration", 10),
                               _rule("S-OldNtlm", 50, rationale="NTLMv1 is allowed\u202e on the domain")))  # fmt: skip
    findings_import(ctx, report, "tester", "pingcastle")
    smith = tmp_path / "locksmith.csv"
    smith.write_bytes(_csv(_row("ESC1", "WebServer"), _row("ESC6", "corp-CA"), _row("ESC8", "corp-CA")))
    findings_import(ctx, smith, "tester", "locksmith", domain="corp.example", complete=True,
                    observed_at="2026-11-15T22:30:00Z")  # fmt: skip
    hound = {"batch_version": 1, "run_id": "bh-1", "scanner": {"name": "bloodhound", "version": "8"},
             "observed_at": "2026-11-15T23:00:00+00:00",
             "coverage": [{"host_id": "ad:corp.example", "layer": "active_directory", "complete": True}],
             "findings": [
                 {"host_id": "ad:corp.example", "layer": "active_directory", "title": "SVC_SQL@CORP.EXAMPLE is Tier Zero",
                  "rule": {"id": "bloodhound.kerberoastable_tier_zero", "severity": "high"},
                  "package": {"name": "SVC_SQL@CORP.EXAMPLE", "type": "ad_principal"}},
                 {"host_id": "ad:corp.example", "layer": "active_directory", "title": "Domain Users has GenericAll",
                  "rule": {"id": "bloodhound.everyone_controls", "severity": "high"},
                  "package": {"name": "DOMAIN USERS@CORP.EXAMPLE -> O'NEIL-PC.CORP.EXAMPLE", "type": "ad_principal"}},
                 {"host_id": "ad:corp.example", "layer": "active_directory", "title": "HELPDESK@CORP.EXAMPLE can replicate",
                  "rule": {"id": "bloodhound.dcsync", "severity": "critical"},
                  "package": {"name": "HELPDESK@CORP.EXAMPLE", "type": "ad_principal"}}]}  # fmt: skip
    ingest_batch(ctx, json.dumps(hound).encode(), "test", "t", sync=False)


def test_imported_findings_get_guidance_from_the_same_issue_or_their_own_entry(ad_home, tmp_path):
    from src.posture.service import ServiceContext

    ctx = ServiceContext.from_env()
    _import(ctx, tmp_path)
    items = {i["rule"]: i for i in guidance(ctx)["items"]}
    assert items["pingcastle.A-Krbtgt"]["change"].startswith("Reset the krbtgt password twice")
    assert items["pingcastle.S-ADRegistration"]["example_command"] == (
        "Set-ADDomain -Identity 'corp.example' -Replace @{'ms-DS-MachineAccountQuota'=0}")  # fmt: skip
    ntlm = items["pingcastle.S-OldNtlm"]
    assert ntlm["example_command"] is None and "pingcastle_rules" not in ntlm["change"]
    assert ntlm["tool_says"].startswith("NTLMv1 is allowed") and "\u202e" not in ntlm["tool_says"], "cleaned text"
    assert ntlm["reference"].startswith("https://www.pingcastle.com/")
    assert "'WebServer'" in items["locksmith.esc1"]["example_command"], "the same guidance as posture's own ESC1"
    assert items["locksmith.esc6"]["example_command"].startswith("certutil -setreg policy\\EditFlags -EDITF_")
    assert items["locksmith.esc8"]["example_command"] is None and "NTLM" in items["locksmith.esc8"]["change"]
    assert items["bloodhound.kerberoastable_tier_zero"]["example_command"] == (
        "Get-ADUser -Identity 'SVC_SQL' -Properties servicePrincipalName,memberOf")  # fmt: skip
    controls = items["bloodhound.everyone_controls"]["example_command"]
    assert controls.startswith("$n = 'O''NEIL-PC$';"), "the controlled object, quoted, only ever in a variable"
    assert "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" in items["bloodhound.dcsync"]["example_command"]
    assert {i["source"] for i in items.values()} == {"pingcastle", "locksmith", "bloodhound"}


@pytest.mark.parametrize("fmt", ["json", "table", "summary"])
def test_the_cli_shows_imported_guidance_in_every_format(ad_home, tmp_path, fmt):
    from tests.posture.test_cli import run_cli

    from src.posture.service import ServiceContext

    _import(ServiceContext.from_env(), tmp_path)
    shown = run_cli(ad_home, "posture", "remediate", "guidance", "-o", fmt)
    assert shown.returncode == 0, shown.stderr
    assert "locksmith" in shown.stdout and "bloodhound" in shown.stdout and "\u202e" not in shown.stdout


def test_a_batch_cannot_claim_a_tools_rule_to_get_a_command(ad_home, tmp_path):
    from src.posture.errors import FindingsError
    from src.posture.service import ServiceContext, findings_import

    ctx = ServiceContext.from_env()
    for name in ("bloodhound", "posture-ad", "pingcastle", "posture-triage-keys"):
        forged = {"batch_version": 1, "run_id": f"f-{name}", "scanner": {"name": name, "version": "1"},
                  "observed_at": "2026-11-15T23:00:00+00:00",
                  "coverage": [{"host_id": "ad:corp.example", "layer": "active_directory", "complete": True}],
                  "findings": [{"host_id": "ad:corp.example", "layer": "active_directory",
                                "rule": {"id": "bloodhound.unconstrained_delegation", "severity": "high"},
                                "package": {"name": "DC01.CORP.EXAMPLE", "type": "ad_principal"}}]}  # fmt: skip
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(forged))
        with pytest.raises(FindingsError, match="posture's own"):
            findings_import(ctx, path, "tester")
    forged["scanner"]["name"] = "my-own-tool"
    path.write_text(json.dumps(forged))
    findings_import(ctx, path, "tester")  # any other scanner name imports, but gets no tool guidance
    assert not [i for i in guidance(ctx)["items"] if i["rule"] == "bloodhound.unconstrained_delegation"]


def test_bloodhound_labels_become_account_names():
    from src.posture.remediation.ad_guidance_imported import principal

    assert principal("SVC_SQL@CORP.EXAMPLE", "corp.example") == "SVC_SQL"
    assert principal("WS01.CORP.EXAMPLE", "corp.example") == "WS01$"
    assert principal("JOHN.DOE", "corp.example") == "JOHN.DOE", "not a computer of the domain: unchanged"
    assert principal("CORP.EXAMPLE", "corp.example") == "CORP.EXAMPLE", "the domain itself: unchanged"


def test_the_controlled_object_is_the_last_label_and_the_domain_has_its_own_command():
    from src.posture.remediation.ad_guidance_imported import item

    def finding(name):
        return {"rule": {"id": "bloodhound.everyone_controls", "severity": "high"}, "host": {"id": "ad:corp.example"},
                "package": {"name": name}, "posture": {"fingerprint": "f" * 64, "sources": [{"scanner": "bloodhound"}]}}  # fmt: skip

    odd = item(finding("EVERYONE -> KRBTGT@CORP.EXAMPLE -> WS01.CORP.EXAMPLE"))["example_command"]
    assert odd.startswith("$n = 'WS01$';") and "sAMAccountName -eq $n" in odd
    domain = item(finding("DOMAIN USERS@CORP.EXAMPLE -> CORP.EXAMPLE"))["example_command"]
    assert domain.startswith("(Get-Acl ('AD:' + (Get-ADDomain).DistinguishedName))")

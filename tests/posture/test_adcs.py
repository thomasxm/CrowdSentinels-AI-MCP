"""AD CS posture (src/posture/scanners/adcs.py, through the AD layer): published certificate
templates evaluated for ESC1, ESC2, ESC3, ESC4, ESC9 and ESC15 against low-privileged principals,
from the directory read collect_windows_ad.yml makes. Names are documentation-only."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from src.posture.scanners import ad, adcs

NOW = datetime(2026, 11, 15, 12, tzinfo=timezone.utc)
SID = "S-1-5-21-1-2-3"
DOMAIN_USERS, DOMAIN_ADMINS, AUTHENTICATED = f"{SID}-513", f"{SID}-512", "S-1-5-11"
ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
ALL = "00000000-0000-0000-0000-000000000000"
CLIENT = "1.3.6.1.5.5.7.3.2"


def _ace(sid, rights="ReadProperty, ExtendedRight", object_type=ENROLL, kind="Allow"):
    return {"sid": sid, "rights": rights, "type": kind, "object_type": object_type}


def _template(name, name_flag=0, enrollment_flag=0, ra=0, schema=2, ekus=(CLIENT,), aces=None):
    return {"name": name, "name_flag": str(name_flag), "enrollment_flag": str(enrollment_flag), "ra_signatures": str(ra),
            "schema_version": str(schema), "ekus": list(ekus), "application_policies": [],
            "aces": aces if aces is not None else [_ace(DOMAIN_ADMINS, "GenericAll", ALL), _ace(DOMAIN_USERS)]}  # fmt: skip


def _adcs(*templates, published=None):
    names = [t["name"] for t in templates] if published is None else published
    return {"present": True, "cas": [{"name": "corp-CA", "templates": names}], "cas_truncated": False,
            "templates": list(templates), "templates_truncated": False}  # fmt: skip


def _rules(found):
    return sorted((f["rule"]["id"], f["package"]["name"]) for f in found)


def _evaluate(adcs_answer, sid=SID):
    return adcs.findings("corp.example", adcs.parse(adcs_answer), sid)


class TestTemplates:
    def test_each_esc_fires_for_exactly_its_template(self):
        found = _evaluate(_adcs(
            _template("Esc1", name_flag=0x1),
            _template("Esc2", ekus=("2.5.29.37.0",)),
            _template("Esc3", ekus=("1.3.6.1.4.1.311.20.2.1",)),
            _template("Esc4", aces=[_ace(AUTHENTICATED, "ReadProperty, WriteDacl", ALL)]),
            _template("Esc9", enrollment_flag=0x80000),
            _template("Esc15", name_flag=0x1, schema=1, ekus=("1.3.6.1.5.5.7.3.1",)),
            _template("Safe"),
        ))  # fmt: skip
        assert _rules(found) == [("adcs.esc1", "Esc1"), ("adcs.esc15", "Esc15"), ("adcs.esc2", "Esc2"),
                                 ("adcs.esc3", "Esc3"), ("adcs.esc4", "Esc4"), ("adcs.esc9", "Esc9")]  # fmt: skip
        esc1 = next(f for f in found if f["rule"]["id"] == "adcs.esc1")
        assert esc1["rule"]["severity"] == "critical" and "Domain Users may enrol" in esc1["title"]
        assert esc1["host_id"] == "ad:corp.example" and esc1["package"]["type"] == "adcs_template"

    @pytest.mark.parametrize("blocker", [{"enrollment_flag": 0x2}, {"ra": 1}])
    def test_approval_or_an_authorised_signature_stops_esc1(self, blocker):
        assert _evaluate(_adcs(_template("Esc1", name_flag=0x1, **blocker))) == []

    def test_only_low_privileged_enrolment_counts(self):
        admins_only = _template("Admins", name_flag=0x1, aces=[_ace(DOMAIN_ADMINS)])
        assert _evaluate(_adcs(admins_only)) == []
        for sid in ("S-1-1-0", AUTHENTICATED, "S-1-5-32-545", f"{SID}-515"):
            assert _rules(_evaluate(_adcs(_template("T", name_flag=0x1, aces=[_ace(sid)])))) == [("adcs.esc1", "T")]

    def test_a_deny_or_an_unrelated_right_is_no_enrolment(self):
        deny = _template("Denied", name_flag=0x1, aces=[_ace(DOMAIN_USERS, kind="Deny")])
        other = _template(
            "Other", name_flag=0x1, aces=[_ace(DOMAIN_USERS, object_type="11111111-2222-3333-4444-555555555555")]
        )
        assert _evaluate(_adcs(deny, other)) == []

    def test_full_control_is_both_enrolment_and_write(self):
        found = _evaluate(_adcs(_template("Open", name_flag=0x1, aces=[_ace(DOMAIN_USERS, "GenericAll", ALL)])))
        assert _rules(found) == [("adcs.esc1", "Open"), ("adcs.esc4", "Open")]

    def test_an_unpublished_template_is_never_a_finding(self):
        assert _evaluate(_adcs(_template("Esc1", name_flag=0x1), published=[])) == []

    def test_no_eku_counts_as_client_authentication_and_any_purpose(self):
        found = _evaluate(_adcs(_template("NoEku", name_flag=0x1, ekus=())))
        assert _rules(found) == [("adcs.esc1", "NoEku"), ("adcs.esc2", "NoEku")]

    def test_without_a_domain_sid_only_well_known_groups_are_low_privileged(self):
        assert _evaluate(_adcs(_template("Esc1", name_flag=0x1)), sid=None) == []
        assert _evaluate(_adcs(_template("Esc1", name_flag=0x1)), sid="not a sid") == []


class TestHostileOrCutReads:
    @pytest.mark.parametrize("answer", [None, "x", {"present": "yes"}, {"present": True, "error": True}])
    def test_an_unusable_read_is_partial_and_names_nothing(self, answer):
        data = adcs.parse(answer)
        assert data["partial"] is True and data["templates"] == []

    def test_no_ad_cs_is_complete_and_empty(self):
        assert adcs.parse({"present": False}) == {"present": False, "published": frozenset(), "templates": [],
                                                  "partial": False}  # fmt: skip

    @pytest.mark.parametrize("cut", [{"templates_truncated": True}, {"cas_truncated": True}, {"templates": "x"}])
    def test_a_cut_list_is_partial(self, cut):
        assert adcs.parse({**_adcs(_template("T")), **cut})["partial"] is True

    def test_a_published_template_whose_rules_could_not_be_read_is_partial(self):
        unread = _template("T", aces=None)
        unread["aces"] = None
        assert adcs.parse(_adcs(unread))["partial"] is True
        assert adcs.parse(_adcs(unread, published=[]))["partial"] is False, "unpublished: never evaluated"

    def test_hostile_entries_are_dropped_not_trusted(self):
        bad = [{"sid": "S-1-5-11; drop", "rights": "GenericAll", "type": "Allow", "object_type": ALL},
               {"sid": AUTHENTICATED, "rights": "GenericAll", "type": "Maybe", "object_type": ALL},
               {"sid": AUTHENTICATED, "rights": "x" * 600, "type": "Allow", "object_type": ALL}, "junk"]  # fmt: skip
        assert _evaluate(_adcs(_template("T", name_flag=0x1, aces=bad))) == []
        assert adcs.parse(_adcs({"name": "bad\x1bname"}, _template("T")))["templates"][0].name == "T"

    def test_one_element_lists_are_lists(self):
        """PowerShell writes a one-element array as an object or a bare string."""
        answer = _adcs(_template("T", name_flag=0x1))
        answer["cas"] = answer["cas"][0]
        answer["cas"]["templates"] = "T"
        answer["templates"] = answer["templates"][0]
        answer["templates"]["aces"] = _ace(DOMAIN_USERS)
        assert _rules(_evaluate(answer)) == [("adcs.esc1", "T")]


class TestThroughTheAdLayer:
    def test_templates_reach_the_domains_findings_and_a_failed_read_makes_it_partial(self):
        from tests.posture.test_ad import _answer

        data = ad.parse(_answer(adcs=_adcs(_template("Esc1", name_flag=0x1))))
        assert data["partial"] is False
        assert ("adcs.esc1", "Esc1") in [
            (f["rule"]["id"], f.get("package", {}).get("name")) for f in ad.findings(data, NOW)
        ]
        assert ad.parse(_answer(adcs={"present": True, "error": True}))["partial"] is True
        old_collector = json.loads(_answer())
        del old_collector["adcs"]
        assert ad.parse(json.dumps(old_collector))["partial"] is True, "no AD CS read at all: nothing retires"

    def test_guidance_names_the_template_quoted(self):
        from src.posture.remediation.ad_guidance import GUIDANCE, _item

        finding = {"rule": {"id": "adcs.esc4", "severity": "critical"}, "host": {"id": "ad:corp.example"},
                   "package": {"name": "Web'Server"}, "posture": {"fingerprint": "f" * 64, "control_refs": []}}  # fmt: skip
        item = _item(finding)
        assert "Where-Object cn -eq 'Web''Server'" in item["example_command"] and "Get-Acl" in item["example_command"]
        assert all(rule in GUIDANCE for rule in adcs.RULES)


def test_the_collector_reads_ad_cs_read_only_and_deep_enough():
    from pathlib import Path

    import yaml

    playbook = Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/collect_windows_ad.yml"
    script = yaml.safe_load(playbook.read_text())[0]["tasks"][0]["ansible.windows.win_powershell"]["script"]
    assert (
        "SecurityMasks]::Dacl" in script
        and "GetAccessRules" in script
        and "ConvertTo-Json -Compress -Depth 8" in script
    )
    for verb in ("Set-", "New-ADObject", "Add-", "Remove-", "CommitChanges", "Put("):
        assert verb not in script, f"the collector only reads ({verb})"


def test_low_privileged_principals_and_template_rules_directly():
    low = adcs.low_privileged(SID)
    assert low[f"{SID}-513"] == "Domain Users" and low["S-1-5-11"] == "Authenticated Users"
    assert f"{SID}-512" not in low, "Domain Admins are not low-privileged"
    assert set(adcs.low_privileged(None)) == {"S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545"}
    template = adcs.parse(_adcs(_template("T", name_flag=0x1)))["templates"][0]
    assert adcs.template_rules(template, low) == [("adcs.esc1", ["Domain Users"])]
    unread = adcs.Template("U", 1, 0, 0, 2, frozenset(), None)
    assert adcs.template_rules(unread, low) == [], "access rules not read: nothing claimed"

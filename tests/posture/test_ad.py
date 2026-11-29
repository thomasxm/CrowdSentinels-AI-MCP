"""Active Directory posture (src/posture/scanners/ad.py, src/posture/ad.py, collect_windows_ad.yml)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.posture.findings.models import Observation
from src.posture.scanners import ad

NOW = datetime(2026, 11, 15, 12, tzinfo=timezone.utc)


def _filetime(when: datetime) -> str:
    return str(int((when - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000))


def _user(name, uac=0x200, admin=False, spn=False, logon_days=1):
    return {"sAMAccountName": name, "userAccountControl": str(uac), "adminCount": "1" if admin else None,
            "servicePrincipalName": "HTTP/web.corp.example" if spn else None, "pwdLastSet": _filetime(NOW),
            "lastLogonTimestamp": _filetime(NOW - timedelta(days=logon_days))}  # fmt: skip


def _answer(**override) -> str:
    data = {
        "joined": True, "domain": "CORP.example", "naming_context": "DC=CORP,DC=example", "functional_level": "7",
        "machine_account_quota": "10",
        "krbtgt_pwd_last_set": _filetime(NOW - timedelta(days=200)),
        "users": [
            _user("svc-sql", spn=True), _user("svc-admin", admin=True, spn=True), _user("roastme", uac=0x200 | 0x400000),
            _user("noneed", uac=0x200 | 0x20), _user("old-admin", admin=True, uac=0x200 | 0x10000, logon_days=200),
            _user("off", uac=0x200 | 0x2 | 0x400000), _user("krbtgt", uac=0x202, spn=True),
        ],
        "users_truncated": False,
        "computers": [{"sAMAccountName": "DC1$", "userAccountControl": str(0x2000 | 0x80000)},
                      {"sAMAccountName": "APP1$", "userAccountControl": str(0x1000 | 0x80000)}],
        "computers_truncated": False,
        "groups": {"512": 2, "518": 1, "519": 0, "525": 0}, "guest_uac": str(0x222), "laps": [],
        "domain_sid": "S-1-5-21-1-2-3", "adcs": {"present": False},
    }  # fmt: skip
    return json.dumps({**data, **override})


def _rules(found):
    return sorted((f["rule"]["id"], (f.get("package") or {}).get("name", "")) for f in found)


def test_each_rule_fires_for_exactly_its_accounts_and_settings():
    found = ad.findings(ad.parse(_answer()), NOW)
    assert _rules(found) == [
        ("ad.asrep_roastable", "roastme"),
        ("ad.kerberoastable", "svc-sql"),
        ("ad.kerberoastable_privileged", "svc-admin"),
        ("ad.krbtgt_password_old", ""),
        ("ad.laps_absent", ""),
        ("ad.machine_account_quota", ""),
        ("ad.password_not_required", "noneed"),
        ("ad.privileged_password_never_expires", "old-admin"),
        ("ad.schema_or_enterprise_admins_not_empty", "Schema Admins"),
        ("ad.stale_privileged_account", "old-admin"),
        ("ad.unconstrained_delegation", "APP1$"),
    ], "disabled accounts, krbtgt's SPN and the DC's own delegation never count; Guest is disabled"
    for item in found:
        Observation.model_validate(item)
        assert item["host_id"] == "ad:corp.example" and item["layer"] == "active_directory"


def test_settings_that_meet_the_bar_raise_nothing():
    data = ad.parse(_answer(users=[], computers=[], machine_account_quota="0", functional_level="10",
                            krbtgt_pwd_last_set=_filetime(NOW - timedelta(days=30)), laps=["msLAPS-Password"],
                            groups={"518": 0, "519": 0}))  # fmt: skip
    assert ad.findings(data, NOW) == []


def test_a_changing_value_keeps_the_finding_identity():
    ten = ad.findings(ad.parse(_answer(users=[], computers=[])), NOW)
    five = ad.findings(ad.parse(_answer(users=[], computers=[], machine_account_quota="5")), NOW)
    quota = [f for f in ten + five if f["rule"]["id"] == "ad.machine_account_quota"]
    assert len(quota) == 2 and "package" not in quota[0] and "package" not in quota[1]
    assert "10 computers" in quota[0]["title"] and "5 computers" in quota[1]["title"]


@pytest.mark.parametrize("override", [{"users_truncated": True}, {"users": "x"}, {"laps": None}, {"computers": None}])
def test_a_cut_or_missing_list_makes_the_domain_partial(override):
    assert ad.parse(_answer(**override))["partial"] is True
    assert ad.parse(_answer())["partial"] is False


@pytest.mark.parametrize(
    "stdout",
    ["garbage", "[" * 100_000, json.dumps({"joined": "yes"}), _answer(domain="../../etc"), _answer(domain=7),
     "x" * (ad.MAX_BYTES + 1)],
)  # fmt: skip
def test_malformed_answers_are_errors(stdout):
    with pytest.raises(ad.AdDataError):
        ad.parse(stdout)


def test_hostile_entries_are_dropped_not_trusted():
    users = [{"sAMAccountName": "bad\nname", "userAccountControl": "512"}, {"sAMAccountName": "ok", "userAccountControl": "x"},
             "nope", {"sAMAccountName": "x" * 200, "userAccountControl": "512"}]  # fmt: skip
    assert ad.parse(_answer(users=users))["users"] == []
    assert ad.parse(json.dumps({"joined": False})) == {"joined": False}


def _enc_user(name, enc, spn=True, admin=False):
    u = _user(name, spn=spn, admin=admin)
    u["msDS-SupportedEncryptionTypes"] = str(enc)
    return u


def test_resource_based_delegation_is_flagged_per_principal():
    found = ad.findings(ad.parse(_answer(users=[], computers=[], rbcd=["DC1$", "APP1$"])), NOW)
    assert sorted(f["package"]["name"] for f in found if f["rule"]["id"] == "ad.rbcd_configured") == ["APP1$", "DC1$"]


def test_one_rbcd_principal_serialized_as_a_bare_string_is_still_read_and_not_partial():
    data = ad.parse(_answer(users=[], computers=[], rbcd="SRV$"))
    assert data["partial"] is False
    found = ad.findings(data, NOW)
    assert [f["package"]["name"] for f in found if f["rule"]["id"] == "ad.rbcd_configured"] == ["SRV$"]


def test_no_rbcd_and_no_policies_in_the_answer_is_not_partial_and_raises_neither():
    data = ad.parse(_answer(users=[], computers=[]))  # neither key present (older collector)
    assert data["partial"] is False
    assert [
        f for f in ad.findings(data, NOW) if f["rule"]["id"] in ("ad.rbcd_configured", "ad.weak_password_policy")
    ] == []


def test_weak_kerberos_encryption_only_for_a_kerberoastable_account_without_aes():
    users = [_enc_user("svc-rc4", 0x4), _enc_user("svc-aes", 0x4 | 0x18), _enc_user("plain-rc4", 0x4, spn=False)]
    found = ad.findings(ad.parse(_answer(users=users, computers=[])), NOW)
    assert [f["package"]["name"] for f in found if f["rule"]["id"] == "ad.weak_kerberos_encryption"] == ["svc-rc4"]


def test_a_weak_password_policy_names_each_reason_and_a_strong_or_unread_one_is_silent():
    policies = [
        {"name": "Default Domain Policy", "complexity": True, "min_length": 14, "lockout": 5},
        {"name": "WeakPSO", "complexity": False, "min_length": 0, "lockout": 0},
        {"name": "Unknown", "complexity": None, "min_length": None, "lockout": None},
    ]
    found = [f for f in ad.findings(ad.parse(_answer(users=[], computers=[], password_policies=policies)), NOW)
             if f["rule"]["id"] == "ad.weak_password_policy"]  # fmt: skip
    assert [f["package"]["name"] for f in found] == ["WeakPSO"]
    assert found[0]["package"]["type"] == "ad_policy"
    for reason in ("complexity is off", "minimum length is 0", "no account lockout"):
        assert reason in found[0]["title"]


@pytest.mark.parametrize("override", [{"rbcd_truncated": True}, {"password_policies_partial": True}, {"rbcd": 7}])
def test_rbcd_or_pso_read_cut_short_or_wrong_type_makes_the_domain_partial(override):
    assert ad.parse(_answer(**override))["partial"] is True


class TestLayer:
    def _hosts(self, *names, domain="corp.example"):
        from src.posture.inventory.models import Host

        return tuple(Host(name=n, host_id=n, fqdn=None, addresses=("192.0.2.9",), groups=(), asset_class="unknown",
                          connection="psrp", ad_domain=domain) for n in names)  # fmt: skip

    def _run(self, monkeypatch, outputs, run=1):
        from src.posture import ad as layer
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.service import ServiceContext

        monkeypatch.setattr(layer, "_recorded_run", lambda c, sel, playbook, hosts, actor, extra: (
            RunOutcome(f"20261115T00000{run}Z-0000abcd", playbook, "successful", 0,
                       tuple(HostResult(n, "ok") for n in outputs), (), outputs), None))  # fmt: skip
        ctx = ServiceContext.from_env(now=lambda: NOW)
        _, warning, rows, ingested = layer.scan_ad(ctx, None, self._hosts(*outputs), "tester")
        return {r["host"]: r for r in rows}, ingested

    def test_one_domain_is_read_once_and_findings_belong_to_it(self, configured_home, monkeypatch):
        outputs = {"dc1": {"ad": {"stdout": _answer()}}, "dc2": {"ad": {"stdout": _answer()}},
                   "member": {"ad": {"stdout": json.dumps({"joined": False})}},
                   "broken": {"ad": {"stdout": "garbage"}}}  # fmt: skip
        rows, ingested = self._run(monkeypatch, outputs)
        assert rows["dc1"]["status"] == "scanned" and rows["dc1"]["findings"] == {"active_directory": 11}
        assert rows["dc2"]["detail"] == "domain corp.example: read via dc1"
        assert rows["member"]["status"] == "not_run" and rows["broken"]["status"] == "failed"
        assert ingested["posture-ad"]["counts"]["new"] == 11
        fixed = json.loads(_answer())
        fixed["users"] = [u for u in fixed["users"] if u["sAMAccountName"] != "roastme"]
        _, ingested = self._run(monkeypatch, {"dc1": {"ad": {"stdout": json.dumps(fixed)}}}, run=2)
        assert ingested["posture-ad"]["counts"]["fixed"] == 1, "a complete read retires what is gone"

    def test_a_partial_read_retires_nothing(self, configured_home, monkeypatch):
        self._run(monkeypatch, {"dc1": {"ad": {"stdout": _answer()}}})
        rows, ingested = self._run(
            monkeypatch, {"dc1": {"ad": {"stdout": _answer(users=[], users_truncated=True)}}}, run=2
        )
        assert rows["dc1"]["status"] == "partial" and ingested["posture-ad"]["counts"]["fixed"] == 0


def test_ad_runs_on_windows_hosts_only():
    from src.posture import scanning

    assert "ad" in scanning.SCAN_LAYERS and ("windows", "ad") in scanning._PLATFORMS
    assert ("freebsd", "ad") not in scanning._PLATFORMS and "ad" not in scanning._SIDE_LAYERS


def test_the_playbook_only_reads_the_directory():
    import yaml

    play = yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/collect_windows_ad.yml").read_text()
    )[0]
    script = play["tasks"][0]["ansible.windows.win_powershell"]["script"]
    assert "DirectorySearcher" in script and "$searcher.SizeLimit = $limit + 1" in script
    for forbidden in ("CommitChanges", "Put(", "SetInfo", "Invoke(", "Set-AD", "New-AD", "Remove-", "ms-Mcs-AdmPwd'"):
        assert forbidden not in script
    assert "PropertiesToLoad" in script and "'ms-Mcs-AdmPwd'" not in script, "never the LAPS password itself"


# ── Guidance (src/posture/remediation/ad_guidance.py) ────────────────────────────────────────────
def test_every_ad_rule_has_guidance():
    from src.posture.remediation.ad_guidance import GUIDANCE
    from src.posture.scanners import adcs

    assert set(GUIDANCE) == set(ad.RULES) | set(adcs.RULES), "guidance for every AD and AD CS rule, nothing else"


@pytest.mark.parametrize(
    ("name", "quoted"),
    [("svc-web", "'svc-web'"), ("o'brien", "'o''brien'"), ("x'; Remove-ADUser y; '", "'x''; Remove-ADUser y; '''")],
)
def test_names_are_quoted_so_they_cannot_end_their_string(name, quoted):
    from src.posture.remediation.ad_guidance import quoted as quote

    assert quote(name) == quoted


def test_rbcd_guidance_command_is_injection_safe():
    # the account name must sit in a single-quoted $n literal and the filter must be single-quoted,
    # so a name like x$(cmd) is not expanded by PowerShell inside a double-quoted -Filter string
    from src.posture.remediation.ad_guidance import GUIDANCE, quoted

    cmd = GUIDANCE["ad.rbcd_configured"][1].format(who=quoted("x$(calc)"), domain=quoted("d"))
    assert "-Filter '" in cmd and '-Filter "' not in cmd
    assert "$n = 'x$(calc)'" in cmd


def test_guidance_for_ingested_findings_never_touches_a_host(configured_home, monkeypatch):
    from src.posture import ad as layer
    from src.posture.remediation.ad_guidance import NOTE, guidance
    from src.posture.service import ServiceContext

    TestLayer()._run(monkeypatch, {"dc1": {"ad": {"stdout": _answer()}}})
    monkeypatch.setattr(layer, "_recorded_run", lambda *a, **k: pytest.fail("guidance contacts no host"))
    result = guidance(ServiceContext.from_env(), ("ad:corp.example",), ("high",))
    assert result["note"] == NOTE
    assert sorted(i["rule"] for i in result["items"]) == ["ad.asrep_roastable", "ad.kerberoastable_privileged",
                                                          "ad.unconstrained_delegation"]  # fmt: skip
    by_rule = {i["rule"]: i for i in result["items"]}
    assert (
        by_rule["ad.asrep_roastable"]["example_command"]
        == "Set-ADAccountControl -Identity 'roastme' -DoesNotRequirePreAuth $false"
    )
    assert by_rule["ad.unconstrained_delegation"]["object"] == "APP1$"
    everything = guidance(ServiceContext.from_env())
    quota = next(i for i in everything["items"] if i["rule"] == "ad.machine_account_quota")
    assert quota["example_command"] == "Set-ADDomain -Identity 'corp.example' -Replace @{'ms-DS-MachineAccountQuota'=0}"
    assert everything["returned"] == 11


# ── Review fixes (2026-11-15) ────────────────────────────────────────────────────────────────────
def test_a_lone_result_is_a_one_element_list_and_an_empty_group_raises_nothing():
    """PowerShell writes a one-element array as an object: a domain with one DC must not be partial."""
    data = ad.parse(_answer(computers={"sAMAccountName": "DC1$", "userAccountControl": str(0x2000 | 0x80000)},
                            users=_user("svc-sql", spn=True), groups={"518": 0, "519": 0}))  # fmt: skip
    assert data["partial"] is False and [c.name for c in data["computers"]] == ["DC1$"]
    assert [u.name for u in data["users"]] == ["svc-sql"]
    assert not [f for f in ad.findings(data, NOW) if f["rule"]["id"] == "ad.schema_or_enterprise_admins_not_empty"]


@pytest.mark.parametrize("override", [{"groups": {"518": None, "519": 0}}, {"guest_uac": None}])
def test_a_value_that_could_not_be_read_makes_the_domain_partial(override):
    assert ad.parse(_answer(**override))["partial"] is True


def test_a_child_domain_has_no_schema_or_enterprise_admins_to_read_and_is_not_partial_for_it():
    """Both groups live in the forest root: a child domain's collector does not look them up."""
    data = ad.parse(_answer(forest_root=False, groups={"512": 2, "525": 0}))
    assert data["partial"] is False
    assert not [f for f in ad.findings(data, NOW) if f["rule"]["id"] == "ad.schema_or_enterprise_admins_not_empty"]


def test_another_domain_of_the_forest_still_reports_members_it_does_send_and_stays_partial_on_others():
    data = ad.parse(_answer(forest_root=False, groups={"512": 2, "518": 1, "525": 0}))
    assert [f for f in ad.findings(data, NOW) if f["rule"]["id"] == "ad.schema_or_enterprise_admins_not_empty"]
    assert ad.parse(_answer(forest_root=False, groups={"512": 2, "525": 0}, guest_uac=None))["partial"] is True


def test_the_collector_says_whether_it_read_the_forest_root():
    from pathlib import Path

    playbook = (Path(ad.__file__).parent.parent / "ansible" / "playbooks" / "collect_windows_ad.yml").read_text()
    assert "forest_root           = $forestRoot" in playbook
    assert "$forestRoot = (-not $rootContext) -or ($rootContext -eq $base)" in playbook  # empty: the root


@pytest.mark.parametrize("flag", [True, None, "false", 0])
def test_only_a_collector_saying_child_domain_skips_the_two_groups(flag):
    override = {"groups": {"512": 2, "525": 0}} | ({} if flag is None else {"forest_root": flag})
    assert ad.parse(_answer(**override))["partial"] is True


def test_dates_beyond_what_a_datetime_holds_are_no_dates_not_a_crash():
    data = ad.parse(_answer(krbtgt_pwd_last_set="9000000000000000000",
                            users=[{**_user("a"), "lastLogonTimestamp": "9223372036854775806"}]))  # fmt: skip
    assert data["krbtgt"] is None and data["users"][0].last_logon is None


@pytest.mark.parametrize("context", ["DC=other,DC=example", "OU=x,DC=corp,DC=example", None, 7])
def test_reads_from_another_domain_than_the_computers_are_refused(context):
    with pytest.raises(ad.AdDataError):
        ad.parse(_answer(naming_context=context))


def test_the_inventory_decides_which_domain_a_host_may_speak_for(configured_home, monkeypatch):
    layer = TestLayer()
    rows, ingested = layer._run(
        monkeypatch, {"dc1": {"ad": {"stdout": _answer(domain="other.example", naming_context="DC=other,DC=example")}}}
    )
    assert rows["dc1"]["status"] == "failed" and "the inventory gives it corp.example" in rows["dc1"]["detail"]
    assert ingested == {}

    from src.posture import ad as module
    from src.posture.service import ServiceContext

    monkeypatch.setattr(
        module, "_recorded_run", lambda *a, **k: pytest.fail("a host with no posture_ad_domain is not asked")
    )
    _, _, rows2, _ = module.scan_ad(ServiceContext.from_env(), None, layer._hosts("member", domain=None), "t")
    assert rows2[0]["status"] == "not_run" and "posture_ad_domain" in rows2[0]["detail"]


def test_a_complete_answer_wins_over_a_partial_one(configured_home, monkeypatch):
    outputs = {"member": {"ad": {"stdout": _answer(users=[], users_truncated=True)}},
               "dc1": {"ad": {"stdout": _answer()}}}  # fmt: skip
    rows, ingested = TestLayer()._run(monkeypatch, outputs)
    assert rows["dc1"]["status"] == "scanned" and rows["member"]["detail"] == "domain corp.example: read via dc1"
    assert ingested["posture-ad"]["counts"]["new"] == 11


@pytest.mark.parametrize("mark", ["\u2018", "\u2019", "\u201a", "\u201b", "'"])
def test_every_powershell_single_quote_is_doubled(mark):
    from src.posture.remediation.ad_guidance import quoted

    hostile = f"x{mark} $(Add-ADGroupMember -Identity Admins -Members eve) {mark}"
    assert quoted(hostile) == "'" + hostile.replace(mark, mark * 2) + "'"


def test_guidance_reads_only_postures_own_ad_scanner(configured_home):
    from src.posture.remediation.ad_guidance import guidance
    from src.posture.service import ServiceContext, ingest_batch

    batch = {"batch_version": 1, "run_id": "r1", "scanner": {"name": "someone-else", "version": "1"},
             "observed_at": NOW.isoformat(),
             "coverage": [{"host_id": "ad:corp.example", "layer": "active_directory", "complete": True}],
             "findings": [{"host_id": "ad:corp.example", "layer": "active_directory",
                           "rule": {"id": "ad.asrep_roastable", "severity": "high"}, "package": {"name": "eve"}}]}  # fmt: skip
    ingest_batch(ServiceContext.from_env(), json.dumps(batch).encode(), "test", "t", sync=False)
    assert guidance(ServiceContext.from_env())["items"] == []


def test_a_run_label_keeps_short_domains_and_tells_long_ones_apart():
    from src.posture.scanners.ad import run_label

    assert run_label("corp.example") == "corp.example"
    first, second = run_label("a" * 70 + ".one"), run_label("a" * 70 + ".two")
    assert len(first) == 60 and first != second


def test_clean_text_is_what_the_store_keeps():
    from src.posture.findings.models import clean_text

    assert clean_text(" T\u200b\u202e\x07 ") == "T" and clean_text("\u200b") == ""


@pytest.mark.parametrize(("text", "expected"), [
    ("2026-11-16T13:05:00Z", "2026-11-16T13:05:00+00:00"),
    ("2026-11-16T14:05:00+0100", "2026-11-16T14:05:00+01:00"),
    ("2026-11-16T13:05:00.5-0230", "2026-11-16T13:05:00.500000-02:30"),
])  # fmt: skip
def test_iso_text_is_what_python_3_10_reads(text, expected):
    from src.posture.scanners.ad import iso_text

    assert iso_text(text) == expected

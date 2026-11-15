"""Windows administrator checks (src/posture/scanners/hk_admin.py, src/posture/windows_audit.py,
audit_windows_config.yml, audit_identity.yml), opt-in per host through an audit identity."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.posture.scanners import hardeningkitty as hk
from src.posture.scanners import hk_admin

DOMAIN = "S-1-5-21-1111-2222-3333"
SECEDIT = """[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 0
PasswordComplexity = 1
ClearTextPassword = 0
NewAdministratorName = "Administrator"
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-11,*S-1-5-32-544
SeDenyNetworkLogonRight = *S-1-5-32-546
SeTcbPrivilege =
SeRemoteShutdownPrivilege = *S-1-5-32-544
"""
AUDITPOL = """Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
DC1,System,Credential Validation,{0CCE923F-69AE-11D9-BED3-505054503030},Success and Failure,,3
DC1,System,Security Group Management,{0CCE9237-69AE-11D9-BED3-505054503030},Success,,1
"""
NET = ["Force user logoff how long after time expires?:       Never", "Minimum password age (days):                          0",
       "Maximum password age (days):                          42", "Minimum password length:                              0",
       "Length of password history maintained:                None", "Lockout threshold:                                    Never",
       "Lockout duration (minutes):                           30", "Lockout observation window (minutes):                 30",
       "Computer role:                                        SERVER"]  # fmt: skip


def _answer(**override) -> str:
    data = {"user": "POSTURE\\posture-audit", "elevated": True, "domain_sid": DOMAIN, "secedit": SECEDIT,
            "auditpol": AUDITPOL, "net": NET, "accounts": {"500": {"enabled": True, "name": "Administrator"},
                                                           "501": {"enabled": False, "name": "Guest"}},
            "asr": {"ids": ["b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4"], "actions": [1]},
            "services": {"Spooler": {"type": 272, "start": "Automatic"}},
            "values": [{"p": "System\\CurrentControlSet\\Services\\NTDS\\Parameters", "i": "LDAPServerIntegrity",
                        "s": "value", "k": "DWord", "v": 2}]}  # fmt: skip
    return json.dumps({**data, **override})


def _check(method, argument, recommended, operator="=", name="x", default=""):
    return hk.Check("1", "Category", name, "", "", default, recommended, operator, "medium", method=method,
                    argument=argument)  # fmt: skip


class TestMethods:
    @pytest.mark.parametrize(
        ("check", "value", "passed"),
        [
            (_check("auditpol", "{0cce923f-69ae-11d9-bed3-505054503030}", "Success and Failure"), "Success and Failure", True),
            (_check("auditpol", "{0CCE9237-69AE-11D9-BED3-505054503030}", "Success and Failure"), "Success", False),
            (_check("auditpol", "{0CCE9999-69AE-11D9-BED3-505054503030}", "Success"), "", False),  # not in the backup
            (_check("secedit", "System Access\\PasswordComplexity", "1"), 1, True),
            (_check("secedit", "System Access\\NewAdministratorName", "Administrator"), "", False),  # not an int: $null
            (_check("secedit", "System Access\\LockoutBadCount", "3", "<="), "", True),  # absent: [int]$null = 0
            (_check("accesschk", "SeNetworkLogonRight", "BUILTIN\\Administrators;NT AUTHORITY\\Authenticated Users"),
             "S-1-5-11;S-1-5-32-544", True),  # both sides sorted, names translated to SIDs
            (_check("accesschk", "SeTcbPrivilege", ""), "", True),
            (_check("accesschk", "SeBackupPrivilege", "BUILTIN\\Administrators"), "", False),  # nobody holds it
            (_check("accountpolicy", "", "3", "<=", name="Account lockout threshold"), "Never", False),
            (_check("accountpolicy", "", "14", ">=", name="Minimum password length"), "0", False),
            (_check("localaccount", "501", "False", name="Accounts: Guest account status (Member)"), "False", True),
            (_check("localaccount", "500", "Administrator", "!=", name="Accounts: Rename administrator account"),
             "Administrator", False),
            (_check("MpPreferenceAsr", "B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4", "1", default="0"), 1, True),
            (_check("MpPreferenceAsr", "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "1", default="0"), "0", False),
            (_check("service", "Spooler", "Disabled"), "Automatic", False),
        ],
    )  # fmt: skip
    def test_each_method_reads_and_compares_as_documented(self, check, value, passed):
        data = hk_admin.parse(_answer())
        found = hk_admin.result(check, data)
        assert found is not None and found[0] == value
        flist = hk.FindingList("list", "msft", (), 1, 0, (check,))
        result = hk.evaluate_admin(flist, data)
        assert (result.passed == 1) is passed

    def test_a_deny_right_never_answers_for_the_allow_right(self):
        data = hk_admin.parse(_answer(secedit=SECEDIT.replace("SeNetworkLogonRight = *S-1-5-11,*S-1-5-32-544\n", "")))
        assert hk_admin.result(_check("accesschk", "SeNetworkLogonRight", ""), data) == ("", False)

    def test_the_builtin_accounts_use_the_computers_sid_and_the_domains_on_a_dc(self):
        check = _check("accesschk", "SeRemoteShutdownPrivilege", "Administrator;BUILTIN\\Administrators")
        machine = "S-1-5-21-9-9-9"
        member = hk_admin.parse(_answer(machine_sid=machine))
        assert hk_admin.recommended(check, member, "S-1-5-32-544") == f"{machine}-500;S-1-5-32-544", "as upstream"
        dc = hk_admin.parse(_answer(machine_sid=None))
        assert hk_admin.recommended(check, dc, "S-1-5-32-544") == f"{DOMAIN}-500;S-1-5-32-544"

    def test_data_the_identity_could_not_read_is_unread_and_defaults_follow_upstream(self):
        data = hk_admin.parse(_answer(secedit=None, auditpol=None, net=None, accounts=None, asr=None, services={}))
        assert hk_admin.result(_check("secedit", "System Access\\X", "1"), data) is None
        assert hk_admin.result(_check("auditpol", "{0CCE923F-69AE-11D9-BED3-505054503030}", "x"), data) is None
        assert hk_admin.result(_check("accountpolicy", "", "3", name="Account lockout threshold"), data) is None
        default = _check("MpPreferenceAsr", "x", "1", default="0")
        assert hk_admin.result(default, data) == ("0", True), "Defender not readable: the list's default, as upstream"
        assert hk_admin.result(_check("service", "Spooler", "Disabled", default="Automatic"), data) == (
            "Automatic",
            True,
        )
        guest = _check("localaccount", "501", "False", name="Accounts: Guest account status", default="False")
        assert hk_admin.result(guest, data) is None, "Get-LocalUser failed: unread, never the default"

    def test_nothing_counts_without_an_elevated_token(self):
        data = hk_admin.parse(_answer(elevated=False))
        flist = hk.FindingList("list", "msft", (), 2, 0, (_check("secedit", "System Access\\PasswordComplexity", "1"),))
        assert hk.evaluate_admin(flist, data) == hk.Evaluation((), 0, 1)

    @pytest.mark.parametrize(
        "stdout", ["garbage", "[" * 100_000, json.dumps({"elevated": "yes"}), "x" * (hk_admin.MAX_BYTES + 1)]
    )
    def test_malformed_answers_are_errors(self, stdout):
        with pytest.raises(hk_admin.AdminDataError):
            hk_admin.parse(stdout)

    def test_hostile_fields_are_dropped(self):
        data = hk_admin.parse(_answer(domain_sid="../../x", accounts={"500": "x", "1000": {}}, user=["x"],
                                      services={"a": {"type": "16"}}, asr={"ids": "x"}))  # fmt: skip
        assert data.domain_sid is None and data.accounts == {} and data.user == "" and data.services == {}
        assert data.asr == ((), ()) or data.asr is None


class TestLayer:
    def _host(self, audit_user="posture-audit"):
        from src.posture.inventory.models import Host

        return Host(name="dc1", host_id="dc1", fqdn=None, addresses=("192.0.2.9",), groups=(), asset_class="unknown",
                    connection="psrp", audit_user=audit_user, audit_password=True)  # fmt: skip

    def _flist(self):
        admin = (_check("secedit", "System Access\\PasswordComplexity", "1"),
                 _check("auditpol", "{0CCE9237-69AE-11D9-BED3-505054503030}", "Success and Failure"))  # fmt: skip
        registry = (hk.Check("2", "Security Options", "LDAP server signing", "System\\CurrentControlSet\\Services\\NTDS"
                             "\\Parameters", "LDAPServerIntegrity", "1", "2", "=", "medium"),)  # fmt: skip
        return hk.FindingList("finding_list_x_dc_machine", "msft", (), 3, 0, admin, registry)

    def test_the_audit_identity_reads_settings_and_admin_keys(self):
        from src.posture import windows_audit

        note, found, coverage = windows_audit._judge(self._host(), self._flist(), {"admin": {"stdout": _answer()}})
        assert note["complete"] and coverage["complete"] and note["count"] == 1 == len(found)
        assert "administrator checks as POSTURE\\posture-audit: 1 failed, 2 passed of 3" in note["detail"]
        assert found[0]["rule"]["name"] == "x" and found[0]["title"].endswith(
            "'Success', recommended Success and Failure"
        )

    @pytest.mark.parametrize(
        ("answer", "says"),
        [
            ({"user": "POSTURE\\Administrator"}, "not the account the inventory names"),
            ({"elevated": False}, "no elevated token"),
        ],
    )
    def test_another_account_or_no_elevation_counts_for_nothing(self, answer, says):
        from src.posture import windows_audit

        note, found, coverage = windows_audit._judge(
            self._host(), self._flist(), {"admin": {"stdout": _answer(**answer)}}
        )
        assert says in note["detail"] and not note["complete"] and found == [] and coverage is None

    def test_an_unread_value_makes_it_partial(self):
        from src.posture import windows_audit

        values = [
            {"p": "System\\CurrentControlSet\\Services\\NTDS\\Parameters", "i": "LDAPServerIntegrity", "s": "denied"}
        ]
        note, _, coverage = windows_audit._judge(
            self._host(), self._flist(), {"admin": {"stdout": _answer(values=values)}}
        )
        assert not note["complete"] and coverage["complete"] is False and "partial: 1 not read" in note["detail"]

    def test_a_note_merges_into_the_hosts_row(self):
        from src.posture.windows_config import _with_note

        row = {"host": "dc1", "layer": "config", "status": "scanned", "findings": {"config": 4},
               "detail": "x: 4 failed; 75 need an administrator (not assessed)"}  # fmt: skip
        merged = _with_note(row, {"detail": "administrator checks as A: 2 failed", "complete": False, "count": 2})
        assert merged["status"] == "partial" and merged["findings"] == {"config": 6}
        assert merged["detail"] == "x: 4 failed; 75 need an administrator; administrator checks as A: 2 failed"


def test_the_runner_keeps_the_audit_identity_to_audit_playbooks():
    from src.posture.executors import runner

    assert "audit" in runner.IDENTITIES
    extra = runner._identity_extravars("audit")
    assert extra["ansible_user"] == "{{ posture_audit_user }}" and extra["ansible_become"] is False
    assert "posture_audit_password_file" in extra["ansible_password"], "a lookup, never the password itself"
    assert extra["ansible_psrp_negotiate_delegate"] is False and extra["ansible_psrp_cert_validation"] == "validate"
    assert extra["ansible_psrp_configuration_name"] == "Microsoft.PowerShell"


def test_the_inventory_names_an_audit_identity_only_for_psrp(tmp_path):
    from src.posture.inventory.ansible_source import _audit_user

    assert _audit_user("POSTURE\\posture-audit") == "POSTURE\\posture-audit" and _audit_user("posture-audit")
    for bad in ("a b", "{{ x }}", "a\\b\\c", "x" * 40, None, ["a"]):
        assert _audit_user(bad) is None
    host = TestLayer()._host()
    assert host.has_audit_identity
    assert not type(host)(**{**host.__dict__, "connection": "ssh"}).has_audit_identity


def test_the_audit_playbook_reads_only_and_cleans_up():
    import yaml

    folder = Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks"
    play = yaml.safe_load((folder / "audit_windows_config.yml").read_text())[0]
    assert [t["ansible.builtin.import_tasks"] for t in play["pre_tasks"]] == ["scope_pin.yml", "audit_identity.yml"]
    script = play["tasks"][0]["ansible.windows.win_powershell"]["script"]
    assert "secedit.exe /export" in script and "auditpol.exe /backup" in script and "Remove-Item -Path $work" in script
    for forbidden in ("/configure", "/set", "/restore", "Set-", "New-ItemProperty", "SetValue", "Invoke-", "Start-Process",
                      "{{"):  # fmt: skip
        assert forbidden not in script
    identity = yaml.safe_load((folder / "audit_identity.yml").read_text())[0]["ansible.builtin.assert"]["that"]
    assert "ansible_connection == 'psrp'" in identity
    for alias in ("ansible_psrp_user", "ansible_winrm_pass", "ansible_winrm_password", "ansible_psrp_proxy",
                  "ansible_psrp_certificate_pem"):  # fmt: skip
        assert f"{alias} is not defined" in identity, alias
    assert "ansible_psrp_auth is not defined or ansible_psrp_auth in ['negotiate', 'kerberos', 'ntlm']" in identity


def test_no_script_variable_shadows_a_parameter():
    """Seen live: `$services = [ordered]@{}` overwrote the $Services parameter (PowerShell names
    ignore case) before it was decoded."""
    import re

    import yaml

    folder = Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks"
    for name in ("audit_windows_config.yml", "collect_windows_config.yml"):
        module = yaml.safe_load((folder / name).read_text())[0]["tasks"][0]["ansible.windows.win_powershell"]
        assigned = {m.lower() for m in re.findall(r"\$([A-Za-z_]\w*)\s*=(?!=)", module["script"])}
        assert not assigned & {p.lower() for p in module["parameters"]}, name


def test_file_contents_are_sent_as_plain_strings():
    """Seen live: Get-Content's strings carry PSPath/PSProvider, which ConvertTo-Json expanded to
    2 MB each, and ansible-runner dropped the whole result (MAX_EVENT_RES)."""
    import yaml

    folder = Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks"
    script = yaml.safe_load((folder / "audit_windows_config.yml").read_text())[0]["tasks"][0][
        "ansible.windows.win_powershell"]["script"]  # fmt: skip
    assert "Get-Content" not in script and "[IO.File]::ReadAllText($inf, [Text.Encoding]::Unicode)" in script


def test_exported_documents_of_any_real_size_are_read():
    """Seen live: the DC's secedit export (about 8 KB) was refused by a 4096-character limit meant
    for names, so every secedit/auditpol check was unread."""
    big = SECEDIT + "".join(f"MACHINE\\\\Software\\\\X{n}=4,1\r\n" for n in range(400))
    data = hk_admin.parse(_answer(secedit=big, auditpol=AUDITPOL * 40))
    assert data.security is not None and data.audit is not None
    assert hk_admin.parse(_answer(secedit="[System Access]\x00")).security is None, "NUL: not a document"


def test_an_audit_run_failure_keeps_the_registry_halfs_rows(configured_home, monkeypatch):
    """Review: an ExecutorError from the audit run came after the registry half was ingested and
    turned every row into a failure."""
    from tests.posture.test_windows_config import HARDENED, LIST, MEMBER_2022, ROOT, _pack
    from tests.posture.test_windows_config import _answer as registry_answer

    from src.posture import windows_audit, windows_config
    from src.posture.errors import ExecutorError
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.inventory.models import Host
    from src.posture.service import ServiceContext
    from src.posture.toolstore.lockfile import ContentPack

    pack = ContentPack(version="0.9.4", license="MIT", url="https://example.invalid/v.0.9.4.tar.gz", sha256="a" * 64,
                       root=ROOT, pinned="lock-time")  # fmt: skip
    store = type("S", (), {"lock": type("L", (), {"content": {"hardeningkitty": pack}})(),
                           "archive_bytes": lambda self, c: _pack({MEMBER_2022: LIST})})()  # fmt: skip
    monkeypatch.setattr(windows_config, "content_store", lambda c: store)
    monkeypatch.setattr(windows_config, "_recorded_run", lambda *a, **k: (RunOutcome(
        "20261115T000001Z-0000abcd", "collect_windows_config.yml", "successful", 0, (HostResult("dc1", "ok"),), (),
        {"dc1": {"registry": {"stdout": registry_answer(HARDENED)}}}), None))  # fmt: skip
    monkeypatch.setattr(windows_audit, "run", lambda *a, **k: (_ for _ in ()).throw(ExecutorError("winrm refused")))
    host = Host(name="dc1", host_id="dc1", fqdn=None, addresses=("192.0.2.9",), groups=(), asset_class="unknown",
                connection="psrp", audit_user="posture-audit", audit_password=True)  # fmt: skip
    _, _, rows, ingested = windows_config.scan_windows_config(ServiceContext.from_env(), None, (host,), "t")
    assert rows[0]["status"] == "partial" and "the audit run failed (winrm refused)" in rows[0]["detail"]
    assert "registry checks" in rows[0]["detail"] and "hardeningkitty" in ingested


def test_runs_keep_whole_collector_answers():
    from src.posture.executors.runner import MAX_OUTPUT_CHARS
    from src.posture.executors.settings import run_envvars

    env = run_envvars(Path("/k"), None)
    assert int(env["MAX_EVENT_RES"]) > MAX_OUTPUT_CHARS, "ansible-runner empties results above MAX_EVENT_RES"

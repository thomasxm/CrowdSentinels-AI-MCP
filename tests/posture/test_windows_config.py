"""Windows `config` layer: HardeningKitty's lists evaluated on the controller
(src/posture/scanners/hardeningkitty.py, src/posture/windows_config.py, collect_windows_config.yml)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from src.posture.errors import ToolStoreError
from src.posture.findings.models import Observation
from src.posture.scanners import hardeningkitty as hk
from src.posture.scanners import windows_hardening

ROOT = "HardeningKitty-v.0.9.4"
MEMBER_2022 = "finding_list_msft_security_baseline_windows_server_2022_21h2_member_machine.csv"
HEADER = ("ID,Category,Name,Method,MethodArgument,RegistryPath,RegistryItem,RegistryPathIntune,RegistryPathDCP,"
          "RegistryItemIntune,ClassName,Namespace,Property,DefaultValue,DefaultValueIntune,RecommendedValue,"
          "RecommendedValueIntune,Operator,OperatorIntune,Severity,Filter")  # fmt: skip


def _row(id_, name, path, item, default, recommended, operator="=", severity="Medium", method="Registry", level=""):
    return (f'{id_},"Security Options","{name}",{method},,{path},{item},,,,,,,"{default}",,"{recommended}",,'
            f"{operator},,{severity},{level}")  # fmt: skip


LIST = "\n".join([
    HEADER,
    _row("10001", "LSA: Restrict anonymous", r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa", "RestrictAnonymous", "0", "1"),
    _row("10002", "SMB: Require signing", r"HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
         "RequireSecuritySignature", "0", "1"),
    _row("10003", "Lockout duration", "", "", "30", "15", operator=">=", method="accountpolicy"),
    _row("10004", "Machine inactivity limit", r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
         "InactivityTimeoutSecs", "", "900", operator="<=!0"),
    _row("10004", "Same id, another value", r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service",
         "AllowBasic", "1", "0"),
    _row("10005", "Paths (a Machine value)", r"HKLM:\SOFTWARE\Policies\Example\Paths", "Machine", "a;b", "a;b"),
    _row("10006", "DC only rule (DC)", r"HKLM:\SYSTEM\X", "Y", "0", "1"),
    _row("10007", "Level 2 rule", r"HKLM:\SYSTEM\X", "L2", "0", "1", level="L2"),
    _row("bad id!", "Malformed", r"HKLM:\SYSTEM\X", "Z", "0", "1"),
    _row("10008", "Not HKLM", r"HKCU:\Software\X", "Z", "0", "1"),
]).encode()  # fmt: skip


def _pack(lists: dict[str, bytes], manifest: dict[str, str] | None = None) -> bytes:
    digests = manifest if manifest is not None else {n: hashlib.sha256(b).hexdigest().upper() for n, b in lists.items()}
    psd1 = (
        "@{\n    Version = 1\n    Lists = @{\n"
        + "".join(f"        '{n}' = '{d}'\n" for n, d in digests.items())
        + "}}\n"
    )
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in {**lists, "hardeningkitty_lists_manifest.psd1": psd1.encode()}.items():
            info = tarfile.TarInfo(f"{ROOT}/lists/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _flist(role="member", levels=("L1",)):
    return hk.parse_list(MEMBER_2022, "msft", LIST, levels, role)


class TestLists:
    def test_registry_checks_for_the_role_and_level_only(self):
        flist = _flist()
        assert [c.id for c in flist.checks] == ["10001", "10002", "10004", "10004", "10005"]
        assert flist.not_assessed == 1 and flist.dropped == 2, "accountpolicy needs an administrator; 2 malformed"
        assert {c.path for c in flist.checks} >= {r"SYSTEM\CurrentControlSet\Control\Lsa"}, "HKLM:\\ is stripped"
        assert "10006" in [c.id for c in _flist(role="dc").checks] and "10007" in [
            c.id for c in _flist(levels=("L2",)).checks
        ]

    def test_rule_ids_are_stable_and_distinct_for_repeated_list_ids(self):
        first, second = [c for c in _flist().checks if c.id == "10004"]
        assert first.rule_id != second.rule_id and first.rule_id == _flist().checks[2].rule_id
        assert first.rule_id.startswith("hardeningkitty.10004:")

    @pytest.mark.parametrize("data", [b"\xff\xfe\x00junk", b"ID,Name\n1,x\n", b"x" * (hk.MAX_LIST_BYTES + 1)])
    def test_unreadable_lists_are_refused(self, data):
        with pytest.raises(hk.HardeningKittyError):
            hk.parse_list(MEMBER_2022, "msft", data, ("L1",), "member")

    @pytest.mark.parametrize(
        ("family", "build", "role", "expected"),
        [
            ("msft", 20348, "member", MEMBER_2022),
            ("msft", 26100, "dc", "finding_list_msft_security_baseline_windows_server_2025_2602_dc_machine.csv"),
            ("msft", 26100, "client", "finding_list_msft_security_baseline_windows_11_24h2_machine.csv"),
            ("cis", 17763, "member", "finding_list_cis_microsoft_windows_server_2019_1809_3.0.0_machine.csv"),
            ("msft", 17763, "member", None), ("msft", 99999, "client", None), ("cis", 26200, "client", None),
        ],
    )  # fmt: skip
    def test_a_host_gets_its_own_release_list_or_none(self, family, build, role, expected):
        assert hk.list_file(family, build, role) == expected
        if expected:
            assert expected in hk.candidate_files(family)

    def test_the_pack_must_match_hardeningkittys_manifest(self):
        pack = _pack({MEMBER_2022: LIST})
        assert hk.read_pack(pack, ROOT, [MEMBER_2022, "finding_list_absent.csv"]) == {MEMBER_2022: LIST}
        with pytest.raises(hk.HardeningKittyError, match="does not match"):
            hk.read_pack(_pack({MEMBER_2022: LIST}, {MEMBER_2022: "0" * 64}), ROOT, [MEMBER_2022])
        with pytest.raises(hk.HardeningKittyError, match="does not match"):
            hk.read_pack(_pack({MEMBER_2022: LIST}, {}), ROOT, [MEMBER_2022])

    def test_queries_read_each_value_once(self):
        reads = hk.queries([_flist(), _flist()])
        assert len(reads) == 5 and {"p": r"SYSTEM\CurrentControlSet\Control\Lsa", "i": "RestrictAnonymous"} in reads


def _answer(values: list[dict], identity: dict | None = None) -> str:
    ident = {"product_name": "Windows Server 2022 Datacenter", "current_build": "20348", "display_version": "21H2",
             "product_type": "ServerNT", "installation": "Server", "edition": "ServerDatacenter"
             } if identity is None else identity  # fmt: skip
    return json.dumps({"identity": ident, "values": values})


LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
SMB = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
POLICY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
WINRM = r"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"
WINREG = r"SOFTWARE\Policies\Example\Paths"  # a Machine value outside the administrator-only keys
HARDENED = [
    {"p": LSA, "i": "RestrictAnonymous", "s": "value", "k": "DWord", "v": 1},
    {"p": SMB, "i": "RequireSecuritySignature", "s": "value", "k": "DWord", "v": 1},
    {"p": POLICY, "i": "InactivityTimeoutSecs", "s": "value", "k": "DWord", "v": 900},
    {"p": WINRM, "i": "AllowBasic", "s": "value", "k": "DWord", "v": 0},
    {"p": WINREG, "i": "Machine", "s": "value", "k": "MultiString", "v": ["a", "b"]},
]  # fmt: skip


class TestEvaluation:
    def test_values_defaults_and_joined_lists(self):
        identity, reads = hk.parse_collected(_answer(HARDENED))
        assert identity == {"build": 20348, "role": "member", "product_name": "Windows Server 2022 Datacenter",
                            "display_version": "21H2"}  # fmt: skip
        assert hk.evaluate(_flist(), reads) == hk.Evaluation((), 5, 0), "Machine joins with ';' as HardeningKitty does"
        missing = [{**v, "s": "nokey"} for v in HARDENED]  # no key at all, as on a fresh host
        result = hk.evaluate(_flist(), hk.parse_collected(_answer(missing))[1])
        failed = {c.id: (r, d) for c, r, d in result.failed}
        assert failed["10001"] == ("0", True) and "10004" in failed and result.unread == 0
        assert failed["10005"] == ("a b", True), "a Machine default with no key has ';' replaced, as upstream does"

    @pytest.mark.parametrize(
        "entry",
        [
            {"s": "denied"}, {"s": "error"}, {"s": "truncated"}, {"s": "value", "k": "DWord", "v": "1"},
            {"s": "value", "k": "DWord", "v": 1 << 40}, {"s": "value", "k": "Nope", "v": 1},
            {"s": "value", "k": "Binary", "v": "not base64!"}, {"s": "value", "k": "MultiString", "v": [1]},
            {"s": "value", "k": "DWord", "v": True},
        ],
    )  # fmt: skip
    def test_anything_not_cleanly_read_is_unread_never_guessed(self, entry):
        values = [HARDENED[0] | entry | {"p": LSA, "i": "RestrictAnonymous"}, *HARDENED[1:]]
        result = hk.evaluate(_flist(), hk.parse_collected(_answer(values))[1])
        assert result.unread == 1 and result.passed == 4 and result.failed == ()

    def test_a_value_the_host_did_not_answer_for_is_unread(self):
        result = hk.evaluate(_flist(), hk.parse_collected(_answer(HARDENED[1:]))[1])
        assert result.unread == 1

    @pytest.mark.parametrize(
        "stdout",
        [
            "garbage", "[]", json.dumps({"identity": {}, "values": "x"}), _answer([], {"current_build": "x"}),
            _answer([], {"current_build": "20348", "product_type": "Domain"}), "x" * (hk.MAX_COLLECTED_BYTES + 1),
        ],
    )  # fmt: skip
    def test_malformed_answers_are_errors(self, stdout):
        with pytest.raises(hk.HardeningKittyError):
            hk.parse_collected(stdout)

    def test_findings_are_valid_observations_and_never_echo_raw_host_text(self):
        values = [HARDENED[0] | {"v": 0}, HARDENED[1] | {"s": "missing"},
                  {"p": POLICY, "i": "InactivityTimeoutSecs", "s": "value", "k": "String", "v": "\x1b[31m" + "x" * 90},
                  *HARDENED[3:]]  # fmt: skip
        flist = _flist()
        found = hk.findings("h1", flist, hk.evaluate(flist, hk.parse_collected(_answer(values))[1]))
        assert len(found) == 3
        for item in found:
            Observation.model_validate(item)
        titles = sorted(f["title"] for f in found)
        assert titles[0] == "Security Options: LSA: Restrict anonymous: 0, recommended 1"
        assert titles[1].endswith(
            "Machine inactivity limit: a value of 95 characters, recommended at most (and not 0) 900"
        )
        assert titles[2] == "Security Options: SMB: Require signing: not set, recommended 1"
        assert found[0]["control_refs"] == [f"hardeningkitty:{flist.name}:10001"] and found[0]["confidence"] == "high"


class TestLayer:
    def _hosts(self, *names):
        from src.posture.inventory.models import Host

        return tuple(Host(name=n, host_id=n, fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
                          connection="psrp") for n in names)  # fmt: skip

    def _run(self, monkeypatch, outputs: dict, run: int = 1, installed: bool = True, pack: bytes | None = None):
        from src.posture import windows_config as layer
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.service import ServiceContext
        from src.posture.toolstore.lockfile import ContentPack

        ctx = ServiceContext.from_env()
        seen = {}
        lock_pack = ContentPack(version="0.9.4", license="MIT", url="https://example.invalid/v.0.9.4.tar.gz",
                                sha256="a" * 64, root=ROOT, pinned="lock-time")  # fmt: skip

        class Store:
            lock = type("Lock", (), {"content": {"hardeningkitty": lock_pack}})()

            def archive_bytes(self, content_id):
                if not installed:
                    raise ToolStoreError(
                        "hardeningkitty 0.9.4 is not installed (`posture tools install hardeningkitty`)"
                    )
                return pack if pack is not None else _pack({MEMBER_2022: LIST})

        def fake_run(context, selection, playbook, hosts, actor, extravars):
            assert playbook == "collect_windows_config.yml"
            seen.update(extravars=extravars)
            return (RunOutcome(f"20261115T00000{run}Z-0000abcd", playbook, "successful", 0,
                               tuple(HostResult(n, "ok") for n in outputs), (), outputs), None)  # fmt: skip

        monkeypatch.setattr(layer, "_recorded_run", fake_run)
        monkeypatch.setattr(layer, "content_store", lambda c: Store())
        _, warning, rows, ingested = layer.scan_windows_config(ctx, None, self._hosts(*outputs), "tester")
        return {r["host"]: r for r in rows}, ingested, seen, warning

    def test_hosts_are_judged_on_their_own_and_fixed_checks_retire(self, configured_home, monkeypatch):
        weak = [HARDENED[0] | {"v": 0}, HARDENED[1] | {"s": "missing"}, *HARDENED[2:]]
        denied = [HARDENED[0] | {"s": "denied"}, *HARDENED[1:]]
        win2019 = _answer(HARDENED, {"current_build": "17763", "product_type": "ServerNT", "installation": "Server"})
        outputs = {"h1": {"registry": {"stdout": _answer(weak)}}, "h2": {"registry": {"stdout": _answer(denied)}},
                   "h3": {"registry": {"stdout": win2019}}, "h4": {"registry": {"stdout": "garbage"}},
                   "h5": {"registry": {"stdout": "{}", "truncated": True}}}  # fmt: skip
        rows, ingested, seen, _ = self._run(monkeypatch, outputs)
        queries = json.loads(base64.b64decode(seen["extravars"]["posture_collect_registry_queries"]))["q"]
        assert len(queries) == 6 + len(windows_hardening.QUERIES), (
            "the lists' values and the behaviour values, once each"
        )
        assert {"p": r"SYSTEM\CurrentControlSet\Control\Terminal Server", "i": "fDenyTSConnections"} in queries
        assert rows["h1"]["status"] == "scanned" and rows["h1"]["findings"] == {"config": 2}
        assert "behaviour checks: 0 finding(s)" in rows["h1"]["detail"]  # folded into the config row
        assert "2 failed, 3 passed of 5 registry checks; 1 need an administrator" in rows["h1"]["detail"]
        assert rows["h2"]["status"] == "partial" and "1 values the scan identity could not read" in rows["h2"]["detail"]
        assert rows["h3"]["status"] == "not_run" and "no msft list for this release" in rows["h3"]["detail"]
        assert rows["h3"]["detail"].endswith("it has a cis list: benchmarks.windows_family: cis")
        assert rows["h4"]["status"] == "failed" and rows["h5"]["status"] == "failed"
        assert ingested["hardeningkitty"]["counts"]["new"] == 2
        fixed = {"h1": {"registry": {"stdout": _answer(HARDENED)}}}
        _, ingested, _, _ = self._run(monkeypatch, fixed, run=2)
        assert ingested["hardeningkitty"]["counts"]["fixed"] == 2, "a complete read retires what now passes"

    def test_a_partial_read_retires_nothing(self, configured_home, monkeypatch):
        weak = [HARDENED[0] | {"v": 0}, *HARDENED[1:]]
        self._run(monkeypatch, {"h1": {"registry": {"stdout": _answer(weak)}}})
        unread = [HARDENED[0] | {"s": "denied"}, *HARDENED[1:]]
        rows, ingested, _, _ = self._run(monkeypatch, {"h1": {"registry": {"stdout": _answer(unread)}}}, run=2)
        assert rows["h1"]["status"] == "partial" and ingested["hardeningkitty"]["counts"]["fixed"] == 0

    def test_without_the_pack_nothing_is_contacted(self, configured_home, monkeypatch):
        rows, ingested, seen, warning = self._run(monkeypatch, {"h1": {}}, installed=False)
        assert rows["h1"]["status"] == "not_run" and "posture tools install hardeningkitty" in warning
        assert seen == {} and ingested == {}

    def test_a_pack_that_disagrees_with_its_manifest_contacts_nothing(self, configured_home, monkeypatch):
        bad = _pack({MEMBER_2022: LIST}, {MEMBER_2022: "0" * 64})
        rows, _, seen, warning = self._run(monkeypatch, {"h1": {}}, pack=bad)
        assert rows["h1"]["status"] == "not_run" and "does not match" in warning and seen == {}


def test_windows_hosts_get_config_and_os_packages_only(configured_home, monkeypatch):
    from src.posture import scanning

    assert scanning.platform_flags(("config",)) == (True, True), "FreeBSD hosts: pfSense's configuration"
    assert scanning.platform_flags(("os_packages",)) == (True, True)
    assert scanning.platform_flags(("kernel", "lynis")) == (False, False)
    assert ("windows", "config") in scanning._PLATFORMS and ("freebsd", "config") in scanning._PLATFORMS  # pfSense


def test_the_playbook_reads_the_registry_only():
    import yaml

    play = yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/collect_windows_config.yml").read_text()
    )[0]
    assert play["pre_tasks"][0]["ansible.builtin.import_tasks"] == "scope_pin.yml"
    (task,) = play["tasks"]
    module = task["ansible.windows.win_powershell"]  # in-process: win_shell's command line caps at 32767
    assert set(module) == {"script", "parameters"}, "no `executable`: that would start a new process"
    assert module["parameters"] == {"Queries": "{{ posture_collect_registry_queries }}"}
    script = module["script"]
    assert "OpenSubKey([string]$q.p, $false)" in script, "read-only, no provider path (no wildcards)"
    assert "{{" not in script, "nothing is templated into the script itself"
    for forbidden in ("Set-", "New-Item", "Remove-", "Invoke-", "Get-WmiObject", "Get-CimInstance", "Start-Process",
                      "CreateSubKey", "SetValue", "DeleteValue", "Import-Module", "HardeningKitty"):  # fmt: skip
        assert forbidden not in script
    assert "become" not in str(play)


@pytest.fixture
def windows_inventory(configured_home, inventory_file):
    import yaml

    data = yaml.safe_load(inventory_file.read_text())
    data["all"]["children"]["win"] = {
        "hosts": {"win01.corp.example": {"ansible_host": "192.0.2.50"}},
        "vars": {"ansible_connection": "psrp"},
    }
    inventory_file.write_text(yaml.safe_dump(data))
    return configured_home


@pytest.mark.parametrize("broken", [False, True], ids=["collector-ok", "collector-raises"])
def test_a_config_scan_sends_windows_hosts_to_hardeningkitty_only(windows_inventory, monkeypatch, broken):
    from src.posture import scanning, windows_config
    from src.posture.service import PostureError, ServiceContext

    seen = []

    def fake(c, sel, hosts, actor):
        seen.extend(h.name for h in hosts)
        if broken:
            raise PostureError("pack unreadable")
        return (
            {"status": "successful"},
            None,
            [{"host": h.name, "layer": "config", "status": "scanned"} for h in hosts],
            {},
        )

    monkeypatch.setattr(windows_config, "scan_windows_config", fake)
    monkeypatch.setattr(scanning, "_vulndb", lambda ctx: pytest.fail("config and kernel need no vulnerability data"))
    data = scanning.scan(
        ServiceContext.from_env(), "host:win01.corp.example", "tester@test", layers=("config", "kernel")
    )
    assert seen == ["win01.corp.example"]
    rows = {(r["host"], r["layer"]): (r["status"], r.get("detail")) for r in data["results"]}
    assert rows[("win01.corp.example", "kernel")] == ("not_run", "layer_not_on_windows")
    if broken:
        assert rows[("win01.corp.example", "config")] == ("failed", "windows config scan: pack unreadable")
        assert data["warnings"] == ["windows config scan failed: pack unreadable"]
    else:
        assert rows[("win01.corp.example", "config")] == ("scanned", None)


def test_a_platform_without_hosts_in_the_scan_is_never_run(windows_inventory, monkeypatch):
    """Seen live: a Windows-only os_packages scan called the FreeBSD collector with no hosts."""
    from src.posture import freebsd, scanning, windows
    from src.posture.service import ServiceContext

    monkeypatch.setattr(scanning, "_vulndb", lambda ctx: type("F", (), {"require_fresh": lambda *a: None})())
    monkeypatch.setattr(freebsd, "scan_freebsd", lambda *a: pytest.fail("no FreeBSD host was selected"))
    monkeypatch.setattr(windows, "scan_windows", lambda c, sel, hosts, actor: (
        {"status": "successful"}, None, [{"host": h.name, "layer": "os_packages", "status": "scanned"} for h in hosts],
        {}))  # fmt: skip
    data = scanning.scan(ServiceContext.from_env(), "host:win01.corp.example", "tester@test", layers=("os_packages",))
    assert data["warnings"] == [] and [r["status"] for r in data["results"]] == ["scanned"]


def test_win_powershell_pipeline_output_is_the_collectors_stdout():
    from src.posture.executors.runner import MAX_OUTPUT_CHARS, _output

    assert _output({"output": ['{"a": 1}', {"not": "a string"}, "second"]})["stdout"] == '{"a": 1}\nsecond'
    assert _output({"stdout": "kept", "output": ["ignored"]})["stdout"] == "kept"
    big = _output({"output": ["x" * (MAX_OUTPUT_CHARS + 1)]})
    assert big["truncated"] and len(big["stdout"]) == MAX_OUTPUT_CHARS
    assert _output({"output": "not a list"})["stdout"] == ""


# ── Review fixes, with rows as they are in HardeningKitty 0.9.4's lists (MIT, scipag) ──────────────
# CIS recommendation numbers with four parts, built here: test_boundaries reads dotted quads as IPv4
CIPHER_RULE = ".".join(("18", "6", "18", "1"))
WINREG_RULE = ".".join(("2", "3", "10", "8"))
HARDENED_KEY = r"HKLM:\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"
CIPHERS = r"HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002"
REAL = "\n".join([
    HEADER,
    _row("10654", "Hardened UNC Paths: SYSVOL", HARDENED_KEY, r"\\*\SYSVOL", "",
         "RequireMutualAuthentication=1, RequireIntegrity=1"),
    _row(CIPHER_RULE, "SSL Cipher Suite Order: no TLS_RSA_", CIPHERS, "Functions", "", "TLS_RSA_", operator="notcontains",
         level="L1"),
    _row(CIPHER_RULE, "SSL Cipher Suite Order: no NULL", CIPHERS, "Functions", "", "_NULL_", operator="notcontains",
         level="L1"),
    _row(CIPHER_RULE, "SSL Cipher Suite Order: no NULL", CIPHERS, "Functions", "", "_NULL_", operator="notcontains",
         level="L1"),
    _row("18.5.12", "Event log warning level", r"HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security",
         "WarningLevel", "0", "90", operator="<=", level="L1"),
    _row(WINREG_RULE, "Remotely accessible registry paths",
         r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths", "Machine", "a", "a",
         level="L1"),
    _row("10701", "LDAP server signing (DC)", r"HKLM:\System\CurrentControlSet\Services\NTDS\Parameters",
         "LDAPServerIntegrity", "1", "2"),
    _row("19.1", "A level 2 rule", r"HKLM:\SYSTEM\X", "Y", "0", "1", level="L2"),
]).encode()  # fmt: skip
CIS_2022 = "finding_list_cis_microsoft_windows_server_2022_22h2_4.0.0_machine.csv"


def _real(levels=("L1",)):
    return hk.parse_list(CIS_2022, "cis", REAL, levels, "member")


def _reads(entries):
    return hk.parse_collected(_answer(entries))[1]


@pytest.mark.parametrize("value", ["RequireMutualAuthentication=1,RequireIntegrity=1",
                                   "RequireMutualAuthentication=1, RequireIntegrity=1",
                                   "RequireMutualAuthentication=1 ,  RequireIntegrity=1"])  # fmt: skip
def test_hardened_unc_paths_compare_without_spaces_as_upstream(value):
    (check,) = [c for c in _real().checks if c.id == "10654"]
    reads = _reads([{"p": check.path, "i": check.item, "s": "value", "k": "String", "v": value}])
    flist = hk.FindingList("x", "cis", (check,), 0, 0)
    assert hk.evaluate(flist, reads) == hk.Evaluation((), 1, 0)
    reads = _reads(
        [{"p": check.path, "i": check.item, "s": "value", "k": "String", "v": "RequireMutualAuthentication=1"}]
    )
    assert len(hk.evaluate(flist, reads).failed) == 1


def test_two_tests_of_one_value_stay_two_checks_and_exact_repeats_one():
    first, second = [c for c in _real().checks if c.id == CIPHER_RULE]
    assert first.rule_id != second.rule_id and first.variant == "" and second.variant
    plain = hk.Check(first.id, "", "", first.path, first.item, "", "", "=", "low")
    assert first.rule_id == plain.rule_id, "the first row keeps the id it always had"
    suites = "TLS_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_NULL_SHA"  # TLS_RSA_ gone, a _NULL_ suite kept
    reads = _reads([{"p": first.path, "i": "Functions", "s": "value", "k": "String", "v": suites}])
    result = hk.evaluate(hk.FindingList("x", "cis", (first, second), 0, 0), reads)
    assert [c.rule_id for c, _, _ in result.failed] == [second.rule_id] and result.passed == 1


def test_keys_only_administrators_open_are_not_assessed_and_never_read():
    flist = _real()
    assert {c.id for c in flist.checks} == {"10654", CIPHER_RULE}
    assert flist.not_assessed == 2, "Eventlog\\Security and the winreg ACL (seen live as denied)"
    on_dc = hk.parse_list(CIS_2022, "cis", REAL, ("L1",), "dc")
    assert "10701" not in {c.id for c in on_dc.checks} and on_dc.not_assessed == 3, (
        "NTDS\\Parameters (seen live on a DC)"
    )
    assert not any("eventlog" in q["p"].lower() or "winreg" in q["p"].lower() for q in hk.queries([flist]))


def test_level_2_includes_level_1():
    assert {c.id for c in _real(("L2",)).checks} == {"10654", CIPHER_RULE, "19.1"}
    assert "19.1" not in {c.id for c in _real(("L1",)).checks}


@pytest.mark.parametrize(
    ("product_type", "installation", "edition", "role"),
    [
        ("ServerNT", "Server", "ServerDatacenter", "member"), ("ServerNT", "Server Core", "ServerStandard", "member"),
        ("LanmanNT", "Server", "ServerDatacenter", "dc"), ("WinNT", "Client", "Enterprise", "client"),
        ("ServerNT", "Client", "ServerRdsh", "client"),  # Windows 10/11 Enterprise multi-session
        ("ServerNT", "Client", "Enterprise", None), ("WinNT", "Server", "ServerDatacenter", None),
        ("ServerNT", "", "ServerDatacenter", None), ("ServerNT", "Nano", "", None),
    ],
)  # fmt: skip
def test_the_role_needs_product_and_installation_type_to_agree(product_type, installation, edition, role):
    identity = {"current_build": "26100", "product_type": product_type, "installation": installation,
                "edition": edition}  # fmt: skip
    if role is None:
        with pytest.raises(hk.HardeningKittyError):
            hk.parse_collected(_answer([], identity))
    else:
        assert hk.parse_collected(_answer([], identity))[0]["role"] == role


@pytest.mark.parametrize(
    "stdout",
    [
        "[" * 100_000,
        _answer([], {"current_build": "²²²²", "product_type": "ServerNT", "installation": "Server"}),
        _answer([], {"current_build": "123456", "product_type": "ServerNT", "installation": "Server"}),
    ],
    ids=["deep-nesting", "non-ascii-digits", "six-digit-build"],
)
def test_hostile_answers_are_errors_not_crashes(stdout):
    with pytest.raises(hk.HardeningKittyError):
        hk.parse_collected(stdout)


def test_hostile_value_fields_are_unread_and_identity_text_is_printable():
    entries = [{"p": LSA, "i": "RestrictAnonymous", "s": "value", "k": [], "v": 1},
               {"p": SMB, "i": "RequireSecuritySignature", "s": ["value"], "k": "DWord", "v": 1}]  # fmt: skip
    identity = {"current_build": "20348", "product_type": "ServerNT", "installation": "Server",
                "product_name": "Windows\x1b[2J Server", "display_version": "21H2\x07"}  # fmt: skip
    ident, reads = hk.parse_collected(_answer(entries, identity))
    assert ident["product_name"] == "Windows[2J Server" and ident["display_version"] == "21H2"
    assert all(r.state == "unreadable" for r in reads.values())


def test_a_missing_machine_default_is_spaced_only_when_the_key_is_missing():
    (machine,) = [c for c in _flist().checks if c.item == "Machine"]
    flist = hk.FindingList("x", "msft", (machine,), 0, 0)
    no_key = hk.evaluate(flist, _reads([{"p": WINREG, "i": "Machine", "s": "nokey"}]))
    no_value = hk.evaluate(flist, _reads([{"p": WINREG, "i": "Machine", "s": "missing"}]))
    assert no_key.failed[0][1] == "a b" and no_value.passed == 1, "default 'a;b' recommended 'a;b'"


def test_judge_turns_any_unexpected_answer_error_into_a_failed_row(monkeypatch):
    from src.posture import windows_config as layer

    (host,) = TestLayer()._hosts("h1")
    monkeypatch.setattr(hk, "parse_collected", lambda s: (_ for _ in ()).throw(TypeError("unhashable")))
    row, found, coverage, flist = layer._judge(None, host, {"registry": {"stdout": "{}"}})
    assert row["status"] == "failed" and "TypeError" in row["detail"] and found == [] and coverage is None
    assert flist is None


def test_a_windows_only_package_scan_needs_no_trivy_or_grype_data(windows_inventory, monkeypatch):
    """Seen live on the domain controller: stale Trivy data refused a scan that only Microsoft data serves."""
    from src.posture import scanning, windows
    from src.posture.service import ServiceContext

    seen = []
    monkeypatch.setattr(windows, "scan_windows", lambda c, sel, hosts, actor: (
        seen.extend(h.name for h in hosts) or {"status": "successful"}, None,
        [{"host": h.name, "layer": "os_packages", "status": "scanned"} for h in hosts], {}))  # fmt: skip
    data = scanning.scan(ServiceContext.from_env(), "host:win01.corp.example", "t", layers=("os_packages",))
    assert seen == ["win01.corp.example"] and data["warnings"] == []

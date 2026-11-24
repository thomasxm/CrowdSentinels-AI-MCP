"""Windows updates (src/posture/remediation/windows_plan.py, windows_apply.py): the newest KB a
host's findings name, Microsoft's catalog file checked by the SHA-1 in its name, a read-only check
as the Windows patch identity, a plan for a person to approve; the apply re-checks the file, and
a host counts as patched only at the planned update revision. The live run is in the commit."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

import pytest
import yaml

from src.posture.remediation import windows_apply, windows_plan
from src.posture.remediation.planner import Criteria
from src.posture.service import PostureError

NOW = datetime(2026, 11, 20, 10, tzinfo=timezone.utc)
CONTENT = b"MSCF pretend cumulative update"
SHA1 = hashlib.sha1(CONTENT, usedforsecurity=False).hexdigest()
FILE = f"windows10.0-kb5070884-x64_{SHA1}.msu"


def _host(name: str, identity: bool = True, connection: str = "psrp"):
    from src.posture.inventory.models import Host

    return Host(name=name, host_id=name, fqdn=None, addresses=("192.0.2.9",), groups=(), asset_class="server",
                connection=connection, connect_target="192.0.2.9", patch_user="LAB\\posture-patch" if identity else None,
                patch_password=identity)  # fmt: skip


def _finding(host: str, kb: str, fixed: str, fingerprint: str) -> dict:
    return {"host": {"id": host}, "posture": {"fingerprint": fingerprint, "control_refs": [f"KB{kb}"],
                                              "fix": {"available": True, "version": fixed, "state": "fixed"}}}  # fmt: skip


def _state(**override) -> dict:
    state = {"user": "LAB\\posture-patch", "elevated": True, "product": "Windows Server 2022 Datacenter", "build": "20348",
             "ubr": 2582, "arch": "AMD64", "free_bytes": 20 << 30, "pending_reboot": [], "kb_installed": False,
             "installer": "Manual"}  # fmt: skip
    return {**state, **override}


@pytest.fixture
def windows(configured_home, monkeypatch):
    from src.posture import scanning
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.service import ServiceContext

    ctx = ServiceContext.from_env(now=lambda: NOW)
    config_file = ctx.home.config_dir / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0, "windows_reboot": True}
    config_file.write_text(yaml.safe_dump(document))
    hosts = [_host("dc1"), _host("ws1", identity=False), _host("lin1", connection="ssh")]
    selection = type(
        "Sel", (), {"result": type("R", (), {"selector": type("S", (), {"raw": "all"})(), "in_scope": ()})()}
    )()
    monkeypatch.setattr(scanning, "_select", lambda c, s, a: selection)
    monkeypatch.setattr(scanning, "scan_plan", lambda c, sel, a, windows=False: (tuple(hosts), []))
    monkeypatch.setattr(scanning, "_refused", lambda result: [])
    findings = [_finding("dc1", "5068787", "10.0.20348.4294", "aa" * 32), _finding("dc1", "5070884", "10.0.20348.4405", "bb" * 32),
                _finding("dc1", "5065432", "10.0.20348.4171", "cc" * 32)]  # fmt: skip
    monkeypatch.setattr(windows_plan, "findings_query",
                        lambda c, f, risk: {"findings": findings, "returned": len(findings), "total": len(findings)})  # fmt: skip
    runs, outputs = [], {"dc1": {"state": {"stdout": json.dumps(_state()), "failed": False}}}

    def fake_run(context, sel, playbook, run_hosts, actor, extravars, identity):
        runs.append(
            {"playbook": playbook, "hosts": [h.name for h in run_hosts], "extravars": extravars, "identity": identity}
        )
        return RunOutcome("20261120T100000Z-0000abcd", playbook, "successful", 0,
                          tuple(HostResult(h.name, "ok") for h in run_hosts), (), outputs), None  # fmt: skip

    monkeypatch.setattr(windows_plan, "_recorded_run", fake_run)
    monkeypatch.setattr(windows_plan, "_sha256", lambda content: "cd" * 32)
    monkeypatch.setattr(windows_plan, "read_limited", lambda path: b"scope")
    return ctx, runs, outputs


class TestPlan:
    def test_the_newest_kb_with_a_checked_catalog_file_as_the_windows_patch_identity(self, windows):
        ctx, runs, _ = windows
        (windows_plan.updates_dir(ctx) / FILE).write_bytes(CONTENT)
        result = windows_plan.make_windows_plan(ctx, "all", "alice", Criteria())
        entry = result["plan"]["hosts"][0]
        assert result["status"] == "pending approval: 1 host(s) ready" and result["plan"]["kind"] == "windows"
        assert entry["kb"] == "5070884" and entry["target_ubr"] == 4405 and len(entry["findings"]) == 3
        assert entry["sha256"] == hashlib.sha256(CONTENT).hexdigest() and entry["file"] == FILE
        assert runs[0]["identity"] == "winpatch" and runs[0]["playbook"] == "remediate_windows_check.yml"
        assert runs[0]["extravars"] == {"posture_remediate_windows": {"dc1": {"kb": "5070884"}}}
        reasons = {r["host"]: r["detail"] for r in result["not_planned"]}
        assert "no Windows patch identity" in reasons["ws1"] and "not a Windows host" in reasons["lin1"]

    def test_without_the_file_the_plan_says_where_to_get_it(self, windows):
        ctx, runs, _ = windows
        entry = windows_plan.make_windows_plan(ctx, "all", "alice", Criteria())["plan"]["hosts"][0]
        assert entry["status"] == "needs_update_file"
        assert "catalog.update.microsoft.com/Search.aspx?q=KB5070884" in entry["reasons"][0]

    def test_a_file_that_does_not_match_its_name_is_not_used(self, windows):
        ctx, _, _ = windows
        (windows_plan.updates_dir(ctx) / FILE).write_bytes(CONTENT + b" changed")
        entry = windows_plan.make_windows_plan(ctx, "all", "alice", Criteria())["plan"]["hosts"][0]
        assert entry["status"] == "not_ready" and "SHA-1 in its name" in entry["reasons"][0]
        (windows_plan.updates_dir(ctx) / FILE).unlink()
        (windows_plan.updates_dir(ctx) / FILE.replace("kb5070884", "kb5070885")).write_bytes(CONTENT)
        assert windows_plan.update_file(ctx, "5070884")[0] is None, "another KB's file is never used"

    @pytest.mark.parametrize(("override", "reason"), [
        ({"elevated": False}, "elevated"), ({"pending_reboot": ["component servicing"]}, "reboot is already pending"),
        ({"free_bytes": 1 << 30}, "free space"), ({"kb_installed": True}, "already"), ({"ubr": 4405}, "already"),
        ({"arch": "ARM64"}, "the file is for x64"), ({"installer": "Disabled"}, "Modules Installer"),
        ({"user": "LAB\\Administrator"}, "not the patch account"), ({"user": "OTHER\\posture-patch"}, "not the patch account"),
        ({"build": "26100"}, "not the 20348 its findings name"),
    ])  # fmt: skip
    def test_prechecks(self, windows, override, reason):
        ctx, _, outputs = windows
        (windows_plan.updates_dir(ctx) / FILE).write_bytes(CONTENT)
        outputs["dc1"]["state"]["stdout"] = json.dumps(_state(**override))
        entry = windows_plan.make_windows_plan(ctx, "all", "alice", Criteria())["plan"]["hosts"][0]
        assert entry["status"] == "not_ready" and any(reason in r for r in entry["reasons"]), entry["reasons"]

    def test_criteria_narrow_the_findings(self, windows):
        ctx, _, _ = windows
        (windows_plan.updates_dir(ctx) / FILE).write_bytes(CONTENT)
        only = windows_plan.make_windows_plan(ctx, "all", "alice", Criteria(fingerprints=("cc" * 6,)))
        assert only["plan"]["hosts"][0]["kb"] == "5065432", "only the selected finding's KB"


class TestApply:
    ENTRY = {
        "name": "dc1",
        "kb": "5070884",
        "file": FILE,
        "sha256": hashlib.sha256(CONTENT).hexdigest(),
        "target_ubr": 4405,
    }

    def test_the_file_is_checked_again_and_the_restart_needs_plan_and_config(self, windows):
        ctx, _, _ = windows
        (windows_plan.updates_dir(ctx) / FILE).write_bytes(CONTENT)
        playbook, extravars, inputs = windows_apply.batch(ctx, {"policy": {"reboot": True}}, [self.ENTRY])
        assert playbook == "remediate_windows_apply.yml" and inputs[FILE].read_bytes() == CONTENT
        assert extravars["posture_remediate_windows"]["dc1"]["reboot"] is True
        assert (
            windows_apply.batch(ctx, {"policy": {"reboot": False}}, [self.ENTRY])[1]["posture_remediate_windows"][
                "dc1"
            ]["reboot"]
            is False
        )
        with pytest.raises(PostureError, match="not the file the plan was approved with"):
            windows_apply.batch(ctx, {"policy": {"reboot": True}}, [{**self.ENTRY, "sha256": "0" * 64}])
        (windows_plan.updates_dir(ctx) / FILE).write_bytes(CONTENT + b"!")
        with pytest.raises(PostureError, match="not the file the plan was approved with"):
            windows_apply.batch(ctx, {"policy": {"reboot": True}}, [self.ENTRY])

    @staticmethod
    def _out(stdout: dict | None = None, failed: bool = False, skipped: bool = False, msg: str = "") -> dict:
        return {
            "stdout": json.dumps(stdout) if stdout is not None else "",
            "failed": failed,
            "skipped": skipped,
            "msg": msg,
        }

    def test_results(self):
        ok = {"workdir": self._out({"work": "C:\\t"}), "copy": self._out(), "verify": self._out({"sha256": "x"})}
        judge = windows_apply.result
        untouched = judge(
            self.ENTRY, {**ok, "verify": self._out(failed=True, msg="not validly signed\x1b[31m")}, "failed"
        )
        assert untouched["status"] == "untouched" and "\x1b" not in untouched["reasons"][0]
        assert judge(self.ENTRY, ok, "failed")["status"] == "unknown", "no install result: the host may have changed"
        assert (
            judge(self.ENTRY, {**ok, "install": self._out(failed=True, msg="0x800f081f")}, "failed")["status"]
            == "failed"
        )
        installed = {**ok, "install": self._out({"restart_needed": True})}
        pending = judge(
            self.ENTRY, {**installed, "reboot": self._out(skipped=True), "after": self._out({"ubr": 2582})}, "ok"
        )
        assert pending["status"] == "applied" and pending["reboot"] == "required"
        done = judge(self.ENTRY, {**installed, "reboot": self._out({}), "after": self._out({"ubr": 4405})}, "ok")
        assert done["status"] == "applied" and done["reboot"] == "done" and done["ubr_after"] == 4405
        short = judge(self.ENTRY, {**installed, "reboot": self._out({}), "after": self._out({"ubr": 4294})}, "ok")
        assert short["status"] == "failed" and "4294" in short["reasons"][0]
        partial = {**ok, "install": self._out({"restart_needed": True, "packages": ["SSU-20348.5859-x64.cab"],
                                                "failure": "Windows10.0-KB5131090-x64.cab: 0x800f0922\x1b[31m"})}  # fmt: skip
        half = judge(self.ENTRY, partial, "ok")
        assert half["status"] == "failed" and half["reboot"] == "required" and "\x1b" not in half["reasons"][0]
        assert "installed SSU-20348.5859-x64.cab, then: Windows10.0-KB5131090-x64.cab: 0x800f0922" in half["reasons"][0]
        lost = judge(
            self.ENTRY, {**installed, "reboot": self._out(failed=True, msg="timed out"), "after": None}, "failed"
        )
        assert lost["status"] == "unknown", "installed; whether the host came back is not known"


def test_identity_rules():
    from src.posture.executors import runner

    assert runner._identity_extravars("winpatch")["ansible_user"] == "{{ posture_patch_user }}"
    assert runner._identity_extravars("winpatch")["ansible_psrp_cert_validation"] == "validate"
    assert "remediate_windows_check.yml" in runner.BUILTIN_PLAYBOOKS and "winpatch_identity.yml" in runner.TASK_FILES


def test_the_inventory_takes_a_windows_patch_account(tmp_path):
    from src.posture.inventory.ansible_source import _windows_or_posix_user

    assert (
        _windows_or_posix_user({"ansible_connection": "psrp", "posture_patch_user": "LAB\\posture-patch"})
        == "LAB\\posture-patch"
    )
    assert _windows_or_posix_user({"ansible_connection": "ssh", "posture_patch_user": "LAB\\posture-patch"}) is None
    assert (
        _windows_or_posix_user({"ansible_connection": "ssh", "posture_patch_user": "posture-patch"}) == "posture-patch"
    )


@pytest.mark.parametrize(("playbook", "identity", "allowed"), [
    ("remediate_windows_apply.yml", "winpatch", True), ("remediate_windows_check.yml", "winpatch", True),
    ("remediate_windows_apply.yml", "patch", False), ("remediate_apply.yml", "winpatch", False),
    ("remediate_apply.yml", "patch", True), ("collect_windows_os.yml", "winpatch", False),
])  # fmt: skip
def test_the_two_patch_identities_never_cross(playbook, identity, allowed):
    from src.posture.executors import runner

    request = runner.RunRequest(run_id="20261120T000000Z-0000beef", playbook=playbook, hosts=("h1",),
                                sources=("/srv/inventory.yml",), job_timeout=60, idle_timeout=60, identity=identity,
                                pins={"h1": {"target": "h1", "connection": "psrp"}})  # fmt: skip
    if allowed:
        runner._validate(request)
    else:
        with pytest.raises(ValueError, match="identity"):
            runner._validate(request)


def test_an_approver_sees_the_update_the_build_and_the_restart_policy():
    from src.posture.output_remediation import _show_summary, _show_table

    plan = {"kind": "windows", "policy": {"reboot": True}, "hosts": [
        {"name": "dc1", "status": "ready", "kb": "5070884", "target_build": "10.0.20348.4405", "ubr_before": 2582,
         "file": FILE, "sha256": "ab" * 32, "findings": ["aa" * 32, "bb" * 32], "reasons": []}]}  # fmt: skip
    data = {"plan_id": "plan-x", "state": "pending_approval", "sha256": "cd" * 32, "ready_hosts": ["dc1"], "plan": plan,
            "created_by": "alice", "created_at": "t", "expires_at": "t", "selector": "all", "packages": 0}  # fmt: skip
    summary = _show_summary(data)
    assert "KB5070884 to build 10.0.20348.4405 (now 2582)" in summary and "2 findings; may restart the host" in summary
    assert "package versions" not in summary
    never = _show_table({**data, "plan": {**plan, "policy": {"reboot": False}}})
    assert "never restarts (restart it yourself)" in never and FILE in never


def test_a_windows_apply_runs_with_its_own_long_limits(monkeypatch):
    from src.posture.remediation import apply, windows_apply

    assert windows_apply.RUN_TIMEOUTS[1] > windows_apply.APPLY_TIMEOUT, "silence outlasts one step's own timeout"
    assert windows_apply.RUN_TIMEOUTS[0] >= 3 * windows_apply.APPLY_TIMEOUT, "copy, install and restart fit in one run"
    source = __import__("inspect").getsource(apply._batches)
    assert 'windows_apply.RUN_TIMEOUTS if plan["kind"] == "windows" else None' in source


def test_the_host_check_refuses_an_unsound_chain_and_keeps_running_applies():
    from pathlib import Path

    text = (
        Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/remediate_windows_apply.yml"
    ).read_text()
    assert (
        "$tolerated = 'NoError', 'NotTimeValid', 'NotTimeNested', 'RevocationStatusUnknown', 'OfflineRevocation'"
        in text
    )
    assert "'3B1EFD3A66EA28B16697394703A72CA340A05BD5', '8F43288AD272F3103B6FB1428485EA3014C0BCFE'" in text
    assert "CreationTimeUtc -lt [DateTime]::UtcNow.AddHours(-6)" in text, "only stale folders are removed"


def test_the_update_is_installed_from_its_signed_packages_servicing_stack_first():
    from pathlib import Path

    import yaml as yaml_module

    play = yaml_module.safe_load(
        (Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/remediate_windows_apply.yml").read_text()
    )
    block = next(t for t in play[0]["tasks"] if "block" in t)["block"]
    script = next(t for t in block if t["name"] == "collect: install")["ansible.windows.win_powershell"]["script"]
    assert "expand.exe" in script and "Add-WindowsPackage -Online -PackagePath $package.FullName" in script
    assert "-notmatch '^WSUSSCAN'" in script and "if ($_.Name -match 'SSU') { 0 } else { 1 }" in script
    assert script.index("Assert-MicrosoftSigned $package.FullName") < script.index("Add-WindowsPackage"), (
        "every package checked first"
    )
    assert "$locks += [IO.File]::Open($package.FullName, 'Open', 'Read', 'Read')" in script


def test_verify_rescans_windows_hosts_with_the_os_packages_scan(monkeypatch):
    from src.posture.remediation import verify

    asked = []
    monkeypatch.setattr(
        verify.scanning, "scan", lambda ctx, selector, actor, layers: asked.append(layers) or {"results": []}
    )
    verify._rescan(None, "dc1", "tester", "os_packages")
    assert asked == [("os_packages",)]
    source = __import__("inspect").getsource(verify.verify_plan)
    assert '{"config": "config"}.get(str(plan.get("kind")), "os_packages")' in source, (
        "a Windows update plan rescans os_packages"
    )
    assert '"os_patches"' not in source, "never the os_patches layer name"


def test_one_signature_check_serves_the_update_and_every_package_inside_it():
    from pathlib import Path

    import yaml as yaml_module

    play = yaml_module.safe_load(
        (Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/remediate_windows_apply.yml").read_text()
    )[0]
    check = play["vars"]["posture_signature_check"]
    assert check.startswith("function Assert-MicrosoftSigned([string]$File)") and "{{" not in check
    assert "'3B1EFD3A66EA28B16697394703A72CA340A05BD5', '8F43288AD272F3103B6FB1428485EA3014C0BCFE'" in check
    block = next(t for t in play["tasks"] if "block" in t)["block"]
    scripts = {
        t["name"]: t["ansible.windows.win_powershell"]["script"] for t in block if "ansible.windows.win_powershell" in t
    }
    assert "Assert-MicrosoftSigned $Path" in scripts["collect: verify"]
    assert "[void](Assert-MicrosoftSigned $package.FullName)" in scripts["collect: install"]
    assert "$null -eq $result" in scripts["collect: install"], "an empty answer from DISM counts as a restart needed"
    reboot = next(t for t in block if t["name"] == "collect: reboot")
    assert "(posture_install.output[0] | from_json).failure is none" in reboot["when"], (
        "no restart after a partial install"
    )


# ── direct tests (CI policy: every public function named by a test) ──


def test_has_windows_patch_identity_needs_psrp_a_patch_user_and_its_password():
    from dataclasses import replace

    host = _host("w1")
    assert host.has_windows_patch_identity is True
    assert replace(host, patch_password=False).has_windows_patch_identity is False
    assert replace(host, patch_user=None).has_windows_patch_identity is False
    assert replace(host, patch_user="").has_windows_patch_identity is False
    for connection in ("winrm", "ssh", None):  # updates go over PSRP only
        assert _host("w1", connection=connection).has_windows_patch_identity is False


def test_the_approver_is_told_which_language_a_fix_script_is_in():
    from src.posture.output_remediation import _language

    assert _language("#!/bin/bash\nset -e\n") == "bash script"
    assert _language("#!/usr/bin/env bash\n") == "bash script"
    assert _language("#!/bin/sh\n") == "sh script"
    assert _language("anything", "pfsensefix") == "PHP script"
    assert _language("# CrowdSentinel posture Windows host fixes (plan p)\n", "winfix") == "PowerShell script"
    assert _language("", None) == "script" and _language("#!", None) == "script"


def test_every_script_plan_shows_its_real_script_as_a_table():
    # from the generators themselves: a header change, or a host entry without rules, must not break the view
    from src.posture.output_remediation import _show_table
    from src.posture.remediation import pfsense_fix
    from src.posture.remediation.win_fix_script import scripts as win_scripts

    win, _ = win_scripts(
        "plan-x", "dc01", [{"op": "task_off", "path": "\\", "name": "Lab", "enabled": True, "findings": ["f"]}]
    )
    php = pfsense_fix.HEAD
    cases = [
        ("winfix", win, ["task_off \\Lab"], "PowerShell script"),
        ("pfsensefix", php, ["rule x"], "PHP script"),
        ("hostfix", "#!/bin/bash\n", ["quarantine /x"], "bash script"),
        ("onboard", "#!/bin/bash\n", None, "bash script"),
    ]
    for kind, script, rules, label in cases:
        host = {"name": "h1", "status": "ready", "script": script, "script_sha256": "a" * 64, "findings": ["f"]}
        host = {**host, **({"rules": rules} if rules else {"apply": ["write /etc/sudoers.d/crowdsentinel-scan"]})}
        plan = {"kind": kind, "hosts": [host]}
        data = {
            "plan_id": "p",
            "state": "pending_approval",
            "sha256": "b" * 64,
            "created_by": "me",
            "created_at": "t",
            "expires_at": "t",
            "selector": "all",
            "plan": plan,
        }
        text = _show_table(data)
        assert f"h1: {label} aaaaaaaaaaaa" in text and "exact changes:" in text, (kind, text)

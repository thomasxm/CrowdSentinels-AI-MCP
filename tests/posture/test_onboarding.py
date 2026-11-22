"""Target onboarding: plan as the organisation's admin account, approve, apply the exact
script (src/posture/onboarding.py, onboard_check.yml, onboard_apply.yml)."""

from __future__ import annotations

import base64
import subprocess
import sys

import pytest
import yaml

from src.posture import onboarding
from src.posture.executors import runner

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")

BLOB = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + bytes(36)).decode()
SCAN_KEY, PATCH_KEY, CA_KEY = (f"ssh-ed25519 {BLOB} {name}" for name in ("scan@ctl", "patch@ctl", "corp-user-ca"))
DS = "/usr/share/xml/scap/ssg/content/ssg-debian12-ds.xml"
SEEN_NEW = f"user posture-scan absent\nuser posture-patch absent\nsshd_include yes\nsshd_t yes\nvisudo yes\npython /usr/bin/python3 3.11\ndatastream {DS}\n"


@pytest.fixture
def keys(tmp_path):
    for name, line in (("scan.pub", SCAN_KEY), ("patch.pub", PATCH_KEY), ("ca.pub", CA_KEY)):
        (tmp_path / name).write_text(line + "\n")
    return tmp_path


@pytest.fixture
def config(configured_home, keys):
    path = configured_home / "config" / "posture.yaml"
    document = yaml.safe_load(path.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0}
    document["onboarding"] = {"scan_public_key_file": str(keys / "scan.pub"), "patch_public_key_file": str(keys / "patch.pub"),
                              "patch_key_from": ["192.0.2.10/32"], "ssh_user_ca_file": str(keys / "ca.pub")}  # fmt: skip
    path.write_text(yaml.safe_dump(document))
    from src.posture.config.loader import load_posture_config
    from src.posture.service import ServiceContext

    return load_posture_config(ServiceContext.from_env().home).config


class TestWhatIsInstalled:
    def test_the_desired_state_comes_from_posture_yaml_and_is_checked(self, config):
        want = onboarding.desired(config)
        assert want["scan_key"] == f"restrict {SCAN_KEY}"
        assert want["patch_key"] == f'restrict,from="192.0.2.10/32" {PATCH_KEY}'
        assert want["ssh_user_ca"] == CA_KEY and want["profiles"][0].startswith(onboarding.PROFILE_PREFIX)

    @pytest.mark.parametrize("text", [
        f'command="/bin/sh" ssh-ed25519 {BLOB} x', f"ssh-ed25519 {BLOB}\nssh-ed25519 {BLOB}", "ssh-ed25519 short",
        f"ssh-dss {BLOB}", f"ssh-ed25519 {BLOB} comment'with'quote",
    ])  # fmt: skip
    def test_a_public_key_file_holds_one_plain_key(self, tmp_path, text):
        (tmp_path / "k.pub").write_text(text)
        with pytest.raises(onboarding.OnboardingError):
            onboarding.public_key(str(tmp_path / "k.pub"), "scan_public_key_file")

    def test_scan_and_patch_must_be_different_accounts(self, config):
        same = config.model_copy(
            update={"onboarding": config.onboarding.model_copy(update={"patch_user": "posture-scan"})}
        )
        with pytest.raises(onboarding.OnboardingError, match="different"):
            onboarding.desired(same)

    def test_host_facts_are_checked(self):
        seen = onboarding.facts(SEEN_NEW + "datastream /tmp/evil.xml\ndatastream /usr/share/xml/scap/ssg/content/ssg-x-ds.xml;rm\n"
                                "python /usr/bin/python3 three\nkeys posture-scan $(id)\n")  # fmt: skip
        assert seen["datastreams"] == [DS] and seen["python"] == [("/usr/bin/python3", (3, 11))] and seen["keys"] == {}


class TestScript:
    def test_a_new_host_gets_every_change_and_a_valid_script(self, config):
        want, seen = onboarding.desired(config), onboarding.facts(SEEN_NEW)
        todo = onboarding.changes(want, seen)
        assert "create account posture-scan" in todo and "write /etc/sudoers.d/crowdsentinel-scan" in todo
        script = onboarding.script_for("plan-x", "h1", want, seen)
        assert subprocess.run(["bash", "-n"], input=script, text=True).returncode == 0, "the script parses"
        assert (
            f"posture-scan ALL=(root) NOPASSWD: /usr/bin/oscap xccdf eval --progress --profile {want['profiles'][0]} {DS}"
            in script
        )
        assert "posture-patch ALL=(root) NOPASSWD: ALL" in script and "usermod -p '*'" in script
        assert script.count("visudo -cf") == 1 and "sshd -t" in script and "TrustedUserCAKeys" in script

    def test_a_host_that_already_matches_needs_nothing(self, config):
        want = onboarding.desired(config)
        contents = onboarding._contents(want, [DS])
        state = ("user posture-scan present *\nuser posture-patch present *\n"
                 + "".join(f"keys {u} {onboarding._sha(contents['keys:' + u])}\n" for u in ("posture-scan", "posture-patch"))
                 + "".join(f"file {f} {onboarding._sha(c)}\n" for f, c in contents.items() if f.startswith("/"))
                 + f"sshd_include yes\nvisudo yes\ndatastream {DS}\n")  # fmt: skip
        assert onboarding.changes(want, onboarding.facts(state)) == []

    def test_without_sshd_config_d_the_ca_is_left_out_and_said_so(self, config):
        want, seen = (
            onboarding.desired(config),
            onboarding.facts(SEEN_NEW.replace("sshd_include yes", "sshd_include no")),
        )
        assert "TrustedUserCAKeys" not in onboarding.script_for("plan-x", "h1", want, seen)
        assert any("sshd_config.d" in w for w in onboarding._warnings(want, seen))


class TestRunsAndPlans:
    def test_the_onboard_identity_runs_only_onboard_playbooks(self):
        assert runner._identity_extravars("onboard")["ansible_user"] == "{{ posture_onboard_user }}"
        assert "onboard_identity.yml" in runner.TASK_FILES and "onboard" in runner.IDENTITIES

    def test_a_plan_is_stored_with_the_exact_script(self, config, configured_home, monkeypatch):
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.remediation import apply, plans
        from src.posture.service import ServiceContext

        hosts = []

        def fake_run(
            context, selection, playbook, chosen, actor, extravars, identity="scan", inputs=None, timeouts=None
        ):
            assert (playbook, identity) == ("onboard_check.yml", "onboard")
            assert extravars == {
                "posture_onboarding_scan_user": "posture-scan",
                "posture_onboarding_patch_user": "posture-patch",
            }
            hosts.extend(h.name for h in chosen)
            outputs = {h.name: {"state": {"rc": 0, "stdout": SEEN_NEW}} for h in chosen}
            return RunOutcome("20261117T230000Z-0000abcd", playbook, "successful", 0,
                              tuple(HostResult(h.name, "ok") for h in chosen), (), outputs), None  # fmt: skip

        monkeypatch.setattr(onboarding, "_recorded_run", fake_run)
        monkeypatch.setattr("src.posture.scanning.scan_plan", lambda ctx, sel, ack: (_with_onboard(sel), []))
        result = onboarding.make_plan(ServiceContext.from_env(), "host:web01.corp.example", "alice")
        stored, digest = plans.load(ServiceContext.from_env().home, result["plan_id"])
        assert stored["kind"] == "onboard" and digest == result["sha256"] and hosts
        entry = stored["hosts"][0]
        assert entry["status"] == "ready" and entry["script_sha256"] == onboarding._sha(entry["script"])
        playbook, extravars, inputs = apply._batch_run([entry], {}, "onboard")
        assert playbook == "onboard_apply.yml" and inputs == {f"{entry['name']}.sh": entry["script"].encode()}
        assert extravars == {"posture_onboarding_script_sha256": {entry["name"]: entry["script_sha256"]},
                             "posture_onboarding_benchmark": {}}, "no platform reported: no benchmark content"  # fmt: skip
        assert "onboard identity" in apply._host_problem(entry, _host(entry["name"], onboard=False), "onboard")
        assert apply._host_problem(entry, _host(entry["name"]), "onboard") is None

    def test_a_host_without_the_onboard_identity_is_not_planned(self, config, monkeypatch):
        from src.posture.service import ServiceContext

        monkeypatch.setattr(
            "src.posture.scanning.scan_plan", lambda ctx, sel, ack: ((_host("web01.corp.example", onboard=False),), [])
        )
        result = onboarding.make_plan(ServiceContext.from_env(), "host:web01.corp.example", "alice")
        assert result["plan_id"] is None and "no onboard identity" in result["not_planned"][0]["detail"]


def _host(name, onboard=True):
    from src.posture.inventory.models import Host

    return Host(name=name, host_id=name, fqdn=None, addresses=("192.0.2.10",), groups=(), asset_class="unknown",
                connection=None, connect_target="192.0.2.10", onboard_user="ops" if onboard else None, onboard_key=onboard)  # fmt: skip


def _with_onboard(selection):
    return tuple(_host(a.host.name) for a in selection.result.admitted)


class TestReviewFixes:
    """The first review of onboarding (2026-11-17)."""

    def test_keys_are_written_as_the_account_never_as_root(self, config):
        script = onboarding.script_for("plan-x", "h1", onboarding.desired(config), onboarding.facts(SEEN_NEW))
        assert script.count('runuser -u "$1" --') == 1 and "chown" not in script and "install -d" not in script

    def test_another_ca_is_never_overridden_and_the_patch_key_warning(self, config):
        want = onboarding.desired(config)
        seen = onboarding.facts(SEEN_NEW + "trustedusercakeys /etc/ssh/corp_ca.pub\n")
        assert "TrustedUserCAKeys" not in onboarding.script_for("plan-x", "h1", want, seen)
        assert any("another user CA" in w for w in onboarding._warnings(want, seen))
        ours = onboarding.facts(SEEN_NEW + f"trustedusercakeys {onboarding.CA_FILE}\n")
        assert "TrustedUserCAKeys" in onboarding.script_for("plan-x", "h1", want, ours), "our own CA is no other CA"
        anywhere = {**want, "patch_key_from": []}
        assert any("from anywhere" in w for w in onboarding._warnings(anywhere, seen))

    def test_a_datastream_reported_twice_counts_once(self):
        assert onboarding.facts(f"datastream {DS}\ndatastream {DS}\n")["datastreams"] == [DS]

    def test_the_apply_result_needs_the_scripts_last_word(self):
        from src.posture.remediation.apply import _onboard_result

        entry = {"name": "h1", "changes": ["create account posture-scan"]}
        ok = _onboard_result(
            entry, {"onboard": {"rc": 0, "stdout": "posture: sshd reloaded\nposture: onboarded"}}, "ok"
        )
        cut = _onboard_result(entry, {"onboard": {"rc": 0, "stdout": "posture: sshd reloaded"}}, "ok")
        failed = _onboard_result(entry, {"onboard": {"rc": 3, "stderr": "sudoers does not validate"}}, "failed")
        assert (ok["status"], cut["status"], failed["status"]) == ("applied", "failed", "failed")
        assert "does not validate" in failed["reasons"][0]

    def test_verify_and_rollback_refuse_an_onboard_plan(self, config, monkeypatch):
        from src.posture.errors import PostureError
        from src.posture.remediation import plans, rollback, verify
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        monkeypatch.setattr(
            plans, "load", lambda home, plan_id: ({"kind": "onboard", "plan_id": plan_id, "hosts": []}, "0" * 64)
        )
        with pytest.raises(PostureError, match="check-access"):
            verify.verify_plan(ctx, "plan-20261117T230000Z-0000abcd", "a")
        with pytest.raises(PostureError, match="no automatic rollback"):
            rollback.make_rollback(ctx, "plan-20261117T230000Z-0000abcd", "a")

    def test_the_signer_is_shown_every_hosts_script(self, config, monkeypatch):
        from src.posture import cli_approvals

        document = {"kind": "onboard", "plan_id": "plan-x", "hosts": [
            {"name": "h1", "status": "ready", "apply": ["create account posture-scan"], "script": "echo posture\n",
             "script_sha256": "a" * 64}]}  # fmt: skip
        monkeypatch.setattr("src.posture.remediation.plans.load", lambda home, plan_id: (document, "b" * 64))
        from src.posture.service import ServiceContext

        lines = cli_approvals._show_plan(ServiceContext.from_env(), {"subject": "plan-x"}, {"sha256": "b" * 64})
        assert any("echo posture" in line for line in lines)


class TestThirdReviewOnboarding:
    def test_system_accounts_are_never_taken_over(self, config):
        from pydantic import ValidationError

        from src.posture.config.models import OnboardingConfig

        with pytest.raises(ValidationError):
            OnboardingConfig(scan_user="root")
        host = _host("h1")
        state = {
            "rc": 0,
            "stdout": SEEN_NEW.replace("user posture-scan absent", "user posture-scan present *\nuid posture-scan 2"),
        }
        entry = onboarding._entry(None, "plan-x", host, {"state": state}, "ok", onboarding.desired(config))
        assert entry["status"] == "refused" and "system account" in entry["reasons"][0]
        script = onboarding.script_for("plan-x", "h1", onboarding.desired(config), onboarding.facts(SEEN_NEW))
        assert '[ "$uid" -gt 999 ] && [ "$uid" -ne 65534 ]' in script, "the script refuses one too"
        assert script.index("ordinary 'posture-patch'") < script.index("account 'posture-scan'"), "both checked first"
        for uid_line in ("uid posture-scan 65534", ""):  # nobody, or a user id that was not read
            text = SEEN_NEW.replace("user posture-scan absent", f"user posture-scan present *\n{uid_line}")
            entry = onboarding._entry(
                None, "plan-x", host, {"state": {"rc": 0, "stdout": text}}, "ok", onboarding.desired(config)
            )
            assert entry["status"] == "refused", uid_line

    def test_the_ca_needs_sshds_effective_settings(self, config):
        want = onboarding.desired(config)
        blind = onboarding.facts(SEEN_NEW.replace("sshd_t yes", "sshd_t no"))
        assert "TrustedUserCAKeys" not in onboarding.script_for("plan-x", "h1", want, blind)
        assert any("sshd -T" in w for w in onboarding._warnings(want, blind))
        two = onboarding.facts(SEEN_NEW + "trustedusercakeys /etc/ssh/a.pub /etc/ssh/b.pub\n")
        assert two["other_ca"] is True


class TestBenchmarkContent:
    """Onboarding installs the OpenSCAP scanner and places posture's pinned datastream for exactly
    the host's platform, root-owned, checked on the host, with the exact sudo rule for it."""

    BENCH = {"name": "ssg-debian12-ds.xml", "path": "/var/lib/crowdsentinel-ssg/ssg-debian12-ds.xml",
             "sha256": "ab" * 32, "version": "0.1.82"}  # fmt: skip

    def test_the_plan_names_the_install_the_content_and_its_sudo_rule(self, config):
        want, seen = onboarding.desired(config), onboarding.facts(SEEN_NEW + "oscap no\nplatform Debian|12|12.7\n")
        todo = onboarding.changes(want, seen, self.BENCH)
        assert any(t.startswith("install the OpenSCAP scanner") for t in todo)
        assert any(self.BENCH["path"] in t and self.BENCH["sha256"] in t for t in todo), (
            "the approver sees what is placed"
        )
        script = onboarding.script_for("plan-x", "h1", want, seen, self.BENCH)
        assert subprocess.run(["bash", "-n"], input=script, text=True).returncode == 0
        sudo = onboarding._contents(want, seen["datastreams"], self.BENCH)[onboarding.SCAN_SUDOERS]
        assert f"--profile {want['profiles'][0]} {self.BENCH['path']}\n" in sudo and f" {DS}\n" in sudo
        assert script.index(self.BENCH["sha256"]) < script.index("install -m 0644"), "checked before it is placed"

    def test_a_host_with_the_scanner_and_the_same_content_needs_neither(self, config):
        placed = f"oscap yes\nplaced {self.BENCH['path']} {self.BENCH['sha256']}\n"
        seen = onboarding.facts(SEEN_NEW + placed)
        assert not any(
            "OpenSCAP" in t or "place " in t for t in onboarding.changes(onboarding.desired(config), seen, self.BENCH)
        )

    def test_host_values_are_checked(self):
        seen = onboarding.facts(
            "placed /etc/shadow " + "a" * 64 + "\nplacement x\nplatform Debian|12;rm|x\noscap yes\n"
        )
        assert seen["placed"] == {} and "platform" not in seen and seen["oscap"] is True

    def test_the_placed_content_goes_only_into_roots_own_folders(self, tmp_path):
        part = onboarding.SCRIPT_CONTENT.format(
            name="ssg-x-ds.xml", sha256="0" * 64, folder="/var/lib/crowdsentinel-ssg"
        )
        assert '[ -L "$d" ]' in part and 'stat -c %u "$d")" != 0' in part and "posture-new" in part
        (tmp_path / "ssg-x-ds.xml").write_text("other")
        ran = subprocess.run(["bash", "-c", "set -euo pipefail\n" + part], cwd=tmp_path, capture_output=True, text=True)
        assert ran.returncode == 3 and "not the approved one" in ran.stderr, "nothing placed from another file"

    def test_apply_sends_exactly_the_approved_content(self, monkeypatch):
        from src.posture.remediation import apply

        data = b"<datastream/>"
        bench = {**self.BENCH, "sha256": __import__("hashlib").sha256(data).hexdigest()}

        class Store:
            def member(self, pack, name):
                return data

        monkeypatch.setattr("src.posture.service.content_store", lambda ctx: Store())
        entry = {"name": "h1", "script": "#!/bin/bash\n", "script_sha256": "s", "benchmark": bench}
        playbook, extravars, inputs = apply._batch_run([entry], {}, "onboard")
        assert extravars["posture_onboarding_benchmark"] == {"h1": bench["name"]} and inputs[bench["name"]] == data
        with pytest.raises(apply.PostureError, match="not the one the plan approved"):
            apply._batch_run([{**entry, "benchmark": {**bench, "sha256": "0" * 64}}], {}, "onboard")


def test_the_pinned_release_is_read_once_per_platform(monkeypatch):
    reads = []

    class Store:
        def member(self, pack, name):
            reads.append(name)
            return b"<ds/>"

        def version(self, pack):
            return "0.1.82"

    monkeypatch.setattr("src.posture.service.content_store", lambda ctx: Store())
    cache: dict = {}
    for _host in range(5):
        bench, why = onboarding.benchmark_for(None, "Ubuntu|24|24.04", cache)
    assert reads == ["ssg-ubuntu2404-ds.xml"] and bench["path"] == f"{onboarding.PLACED_DIR}/ssg-ubuntu2404-ds.xml"
    assert not onboarding.PLACED_DIR.startswith("/var/lib/crowdsentinel/"), "never the controller's own home"


def test_a_folder_or_link_at_the_datastreams_name_is_refused(tmp_path):
    import hashlib

    data = b"<ds/>"
    (tmp_path / "ssg-x-ds.xml").write_bytes(data)
    folder = tmp_path / "placed"
    (folder / "ssg-x-ds.xml").mkdir(parents=True)
    part = onboarding.SCRIPT_CONTENT.format(name="ssg-x-ds.xml", sha256=hashlib.sha256(data).hexdigest(), folder=folder)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in {"stat": "echo 0", "install": "exit 0"}.items():  # root's own folder, as the host would say
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_dir / name).chmod(0o755)
    ran = subprocess.run(["bash", "-c", "set -euo pipefail\n" + part], cwd=tmp_path, capture_output=True, text=True,
                         env={"PATH": f"{bin_dir}:/usr/bin:/bin"})  # fmt: skip
    assert ran.returncode == 3 and "not a plain file" in ran.stderr

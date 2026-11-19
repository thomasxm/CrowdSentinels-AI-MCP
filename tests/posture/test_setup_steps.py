"""Setup steps against a real posture home: real files and modes, a real local HTTP
mirror for the pinned tools, the real ssh-keygen. Only the Claude Code CLI is a stand-in, so the
operator's own client configuration is never touched by the tests.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from tests.posture.test_toolstore import BINARY, _lock_all_platforms, _publish, _tarball, mirror  # noqa: F401

from src.posture.config.loader import load_scope
from src.posture.ledger import read_entries
from src.posture.scope import ScopeGuard, ScopeStatus
from src.posture.setup.answers import load_answers, resolve_settings
from src.posture.setup.engine import (
    EXIT_CHECK_PENDING,
    EXIT_FAILED,
    EXIT_MANUAL,
    EXIT_OK,
    SetupContext,
    run_command,
    run_setup,
)
from src.posture.setup.steps import STEPS
from src.posture.setup.steps.config import KNOWN_HOSTS_BEGIN, KNOWN_HOSTS_END

pytestmark = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs ssh-keygen")

FAKE_CLAUDE = "/opt/fake/bin/claude"
ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


@pytest.fixture
def env(tmp_path, mirror, write_yaml, make_scope):  # noqa: F811 - pytest fixture injection
    """Builds setup contexts for one controller: a posture home (not created yet), a user home,
    a mirror serving one bundled tool, and a scope valid now."""
    user_home = tmp_path / "user"
    user_home.mkdir()
    sha = _publish(mirror, "scanner-a", "1.2.3", "scanner-a.tar.gz", _tarball({"scanner": BINARY}))
    lock = _lock_all_platforms({"scanner-a": ("scanner-a.tar.gz", sha)})
    scope = write_yaml(tmp_path / "operator" / "scope.yaml", make_scope(datetime.now(timezone.utc)))

    class Env:
        home = tmp_path / "ph"
        user = user_home
        scope_file = scope
        release_lock = lock
        calls: list[list[str]] = []
        failing_adds = 0  # the next N add-json calls fail (as the real CLI can)

        def answers(self, **posture) -> Path:
            data = {
                "setup_version": 1,
                "posture": {"tools": {"mirror": mirror.url}, "mcp_clients": ["none"], **posture},
            }
            return write_yaml(tmp_path / "operator" / "setup.answers.yaml", data)

        def ctx(
            self, check: bool = False, claude: bool = False, lock_override=None, lock_request=None, **posture
        ) -> SetupContext:
            path = self.answers(**posture)
            environ = {"HOME": str(user_home), "CROWDSENTINEL_POSTURE_HOME": str(self.home)}
            settings = resolve_settings(load_answers(path), answers_dir=path.parent, env=environ)

            def which(name: str) -> str | None:
                if name == "claude":
                    return FAKE_CLAUDE if claude else None
                return shutil.which(name)

            return SetupContext.create(
                settings,
                check=check,
                actor="tester@controller",
                lock=lock_override or lock,
                lock_request=lock_request,
                which=which,
                run=self.fake_run,
            )

        def fake_run(self, argv, timeout=120):
            if argv[0] != FAKE_CLAUDE:
                return run_command(argv, timeout=timeout)
            self.calls.append(list(argv[1:]))
            config = user_home / ".claude.json"
            data = json.loads(config.read_text()) if config.exists() else {}
            servers = dict(data.get("mcpServers", {}))
            if argv[2] == "remove":
                if servers.pop(argv[-1], None) is None:
                    return subprocess.CompletedProcess(argv, 1, "", f'No MCP server named "{argv[-1]}"')
            elif argv[2] == "add-json":
                if self.failing_adds:
                    self.failing_adds -= 1
                    return subprocess.CompletedProcess(argv, 1, "", "simulated failure")
                if argv[-2] in servers:  # like the real CLI: add-json never overwrites
                    return subprocess.CompletedProcess(argv, 1, "", f"MCP server {argv[-2]} already exists")
                servers[argv[-2]] = json.loads(argv[-1])
            config.write_text(json.dumps({**data, "mcpServers": servers}))
            return subprocess.CompletedProcess(argv, 0, "", "")

    return Env()


def _statuses(report):
    return {step["id"]: step["status"] for step in report["steps"]}


def _step(report, step_id):
    return next(step for step in report["steps"] if step["id"] == step_id)


def _only(*ids):
    return frozenset({"preflight", "dirs", *ids})


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


class TestFreshController:
    def test_check_on_a_fresh_host_changes_nothing_and_exits_10(self, env):
        report = run_setup(env.ctx(check=True, scope_file=str(env.scope_file)), STEPS)
        assert report["exit_code"] == EXIT_CHECK_PENDING, report
        statuses = _statuses(report)
        assert statuses["preflight"] == "ok"
        assert {statuses[s] for s in ("dirs", "config", "scope", "ansible_config", "tool_store", "identities")} == {
            "pending"
        }
        assert not env.home.exists() and report["log"] is None

    def test_install_converges_and_a_second_run_changes_nothing(self, env):
        first = run_setup(env.ctx(scope_file=str(env.scope_file)), STEPS)
        assert first["exit_code"] == EXIT_OK, json.dumps(first, indent=1)
        assert first["changed"] >= 6 and first["failed"] == 0
        home = env.home
        assert _mode(home) == 0o700 and _mode(home / "secrets") == 0o700 and _mode(home / "ssh") == 0o700
        config = yaml.safe_load((home / "config" / "posture.yaml").read_text())
        assert config["tool_store"]["mirror"].startswith("http://127.0.0.1:")
        assert _mode(home / "config" / "posture.yaml") == 0o600
        assert _mode(home / "config" / "scope.yaml") == 0o600
        assert any(e["action"] == "scope_imported" for e in read_entries(home / "state" / "ledger.jsonl"))
        assert any(e["action"] == "tool_installed" for e in read_entries(home / "state" / "ledger.jsonl"))
        assert "host_key_checking = True" in (home / "ansible" / "ansible.cfg").read_text()
        assert _mode(home / "ssh" / "id_ed25519_scan-linux") == 0o600
        assert (home / "config" / "scope.yaml.example").is_file()

        second = run_setup(env.ctx(scope_file=str(env.scope_file)), STEPS)
        assert second["exit_code"] == EXIT_OK and second["changed"] == 0, json.dumps(second, indent=1)
        assert set(_statuses(second).values()) <= {"ok", "skipped"}

        check = run_setup(env.ctx(check=True, scope_file=str(env.scope_file)), STEPS)
        assert check["exit_code"] == EXIT_OK and check["pending"] == 0

    def test_without_a_scope_setup_exits_4_and_installs_only_an_example(self, env):
        report = run_setup(env.ctx(), STEPS)
        assert report["exit_code"] == EXIT_MANUAL, json.dumps(report, indent=1)
        scope = _step(report, "scope")
        assert scope["status"] == "manual"
        assert any(c["manual"] and "every target is refused" in c["detail"] for c in scope["changes"])
        assert _step(report, "doctor")["status"] == "manual"
        assert not (env.home / "config" / "scope.yaml").exists()
        example = load_scope(env.home / "config" / "scope.yaml.example")  # schema-valid ...
        assert ScopeGuard(example).status() is ScopeStatus.EXPIRED  # ... but cannot be used as it is
        again = run_setup(env.ctx(), STEPS)
        assert again["exit_code"] == EXIT_MANUAL and again["changed"] == 0


class TestConfig:
    def test_answers_change_a_setup_owned_file_after_a_backup(self, env):
        run_setup(env.ctx(remediation_enabled=False), STEPS, only=_only("config"))
        report = run_setup(env.ctx(remediation_enabled=True), STEPS, only=_only("config"))
        assert _step(report, "config")["status"] == "changed"
        assert _step(report, "config")["changes"][0]["action"] == "update"
        config = yaml.safe_load((env.home / "config" / "posture.yaml").read_text())
        assert config["remediation"]["enabled"] is True
        backups = list((env.home / "state" / "backups").glob("*/posture.yaml"))
        assert len(backups) == 1 and "enabled: false" in backups[0].read_text()

    def test_operator_edits_are_never_overwritten(self, env):
        run_setup(env.ctx(remediation_enabled=False), STEPS, only=_only("config"))
        path = env.home / "config" / "posture.yaml"
        edited = path.read_text() + "tenant: acme  # set by the operator\n"
        path.write_text(edited)
        report = run_setup(env.ctx(remediation_enabled=True), STEPS, only=_only("config"))
        step = _step(report, "config")
        assert step["status"] == "manual" and report["exit_code"] == EXIT_MANUAL
        assert path.read_text() == edited
        proposed = yaml.safe_load((env.home / "config" / "posture.yaml.new").read_text())
        assert proposed["tenant"] == "acme" and proposed["remediation"]["enabled"] is True
        review = next(c for c in step["changes"] if c["action"] == "review")
        assert "+  enabled: true" in review["diff"] and "local edits" in review["detail"]
        again = run_setup(env.ctx(remediation_enabled=True), STEPS, only=_only("config"))
        assert _step(again, "config")["status"] == "manual" and again["changed"] == 0

    def test_installed_values_are_kept_when_the_answers_do_not_mention_them(self, env, write_yaml, tmp_path):
        env.home.mkdir(mode=0o700)
        inventory = write_yaml(tmp_path / "inv.yml", {"all": {"hosts": {}}})
        path = write_yaml(
            env.home / "config" / "posture.yaml", {"config_version": 1, "inventory": {"sources": [str(inventory)]}}
        )
        before = path.read_text()
        report = run_setup(env.ctx(), STEPS, only=_only("config"))
        assert _step(report, "config")["status"] == "manual"
        assert path.read_text() == before  # written by the operator, so never rewritten
        proposed = yaml.safe_load((env.home / "config" / "posture.yaml.new").read_text())
        assert proposed["inventory"]["sources"] == [str(inventory)]  # installed value kept
        assert proposed["tool_store"]["mirror"].startswith("http://127.0.0.1:")  # the answer added

    def test_an_operator_file_that_already_matches_is_left_alone(self, env, write_yaml):
        env.home.mkdir(mode=0o700)
        path = env.home / "config" / "posture.yaml"
        run_setup(env.ctx(), STEPS, only=_only("config"))
        mirror_url = yaml.safe_load(path.read_text())["tool_store"]["mirror"]
        path.unlink()
        write_yaml(path, {"config_version": 1, "tenant": "acme", "tool_store": {"mirror": mirror_url}})
        report = run_setup(env.ctx(), STEPS, only=_only("config"))
        assert _step(report, "config")["status"] == "ok" and not path.with_name("posture.yaml.new").exists()

    def test_an_invalid_posture_yaml_fails_and_is_not_rewritten(self, env):
        (env.home / "config").mkdir(parents=True, mode=0o700)
        path = env.home / "config" / "posture.yaml"
        path.write_text("config_version: 1\nexecutor: {default: semaphore}\n")
        report = run_setup(env.ctx(), STEPS, only=_only("config"))
        step = _step(report, "config")
        assert step["status"] == "failed" and "never rewrites an invalid file" in step["detail"]
        assert path.read_text() == "config_version: 1\nexecutor: {default: semaphore}\n"


class TestDirs:
    def test_loose_modes_are_tightened(self, env):
        run_setup(env.ctx(), STEPS, only=_only())
        (env.home / "logs").chmod(0o775)
        report = run_setup(env.ctx(), STEPS, only=_only())
        assert _step(report, "dirs")["status"] == "changed" and _mode(env.home / "logs") == 0o700

    def test_a_symlinked_subdirectory_is_refused(self, env, tmp_path):
        env.home.mkdir(mode=0o700)
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (env.home / "secrets").symlink_to(elsewhere)
        report = run_setup(env.ctx(), STEPS, only=_only("secrets"))
        assert _step(report, "dirs")["status"] == "failed" and "symlink" in _step(report, "dirs")["detail"]
        assert _step(report, "secrets")["status"] == "blocked"
        assert report["exit_code"] == EXIT_FAILED


class TestScope:
    def test_an_expired_scope_file_fails_the_step(self, env, write_yaml, make_scope, tmp_path):
        expired = write_yaml(tmp_path / "old.yaml", make_scope(datetime.now(timezone.utc) - timedelta(days=90)))
        report = run_setup(env.ctx(scope_file=str(expired)), STEPS, only=_only("scope"))
        assert _step(report, "scope")["status"] == "failed" and "expired" in _step(report, "scope")["detail"]
        assert not (env.home / "config" / "scope.yaml").exists()

    def test_a_scope_edited_outside_import_is_a_manual_action(self, env):
        run_setup(env.ctx(scope_file=str(env.scope_file)), STEPS, only=_only("scope"))
        installed = env.home / "config" / "scope.yaml"
        installed.write_text(installed.read_text().replace("192.0.2.0/24", "198.51.100.0/24"))
        report = run_setup(env.ctx(), STEPS, only=_only("scope"))
        step = _step(report, "scope")
        assert step["status"] == "manual" and "not the scope recorded" in step["changes"][0]["detail"]

    def test_a_changed_scope_file_is_imported_again(self, env, write_yaml, make_scope):
        run_setup(env.ctx(scope_file=str(env.scope_file)), STEPS, only=_only("scope"))
        write_yaml(env.scope_file, make_scope(datetime.now(timezone.utc), authorised_by="CISO (renewed)"))
        report = run_setup(env.ctx(scope_file=str(env.scope_file)), STEPS, only=_only("scope"))
        assert _step(report, "scope")["status"] == "changed"
        assert "CISO (renewed)" in _step(report, "scope")["detail"]
        imports = [e for e in read_entries(env.home / "state" / "ledger.jsonl") if e["action"] == "scope_imported"]
        assert len(imports) == 2


class TestAnsibleConfig:
    def test_ansible_cfg_keeps_runs_under_the_posture_home(self, env):
        run_setup(env.ctx(), STEPS, only=_only("config", "ansible_config"))
        cfg = (env.home / "ansible" / "ansible.cfg").read_text()
        assert "host_key_checking = True" in cfg and "retry_files_enabled = False" in cfg
        assert f"local_tmp = {env.home / 'ansible' / 'tmp'}" in cfg and "forks = 10" in cfg  # the measured default

    def test_known_hosts_block_is_managed_and_operator_lines_are_kept(self, env, tmp_path):
        source = tmp_path / "org_known_hosts"
        source.write_text(f"# organisation host keys\nweb01.corp.example,192.0.2.10 {ED25519} web01\n")
        posture = {"ssh": {"known_hosts": {"source": "file", "file": str(source)}}}
        run_setup(env.ctx(**posture), STEPS, only=_only("config", "ansible_config"))
        known = env.home / "ssh" / "known_hosts"
        known.write_text(f"db01.corp.example {ED25519}\n" + known.read_text())
        source.write_text(source.read_text() + f"web02.corp.example {ED25519}\n")
        report = run_setup(env.ctx(**posture), STEPS, only=_only("config", "ansible_config"))
        assert _step(report, "ansible_config")["status"] == "changed"
        text = known.read_text()
        assert text.startswith(f"db01.corp.example {ED25519}\n")
        block = text.split(KNOWN_HOSTS_BEGIN)[1].split(KNOWN_HOSTS_END)[0]
        assert f"web01.corp.example,192.0.2.10 {ED25519}" in block and f"web02.corp.example {ED25519}" in block
        assert "web01\n" not in block  # comments on entries are dropped
        again = run_setup(env.ctx(**posture), STEPS, only=_only("config", "ansible_config"))
        assert again["changed"] == 0

    def test_a_bad_known_hosts_line_fails_without_echoing_it(self, env, tmp_path):
        source = tmp_path / "bad_known_hosts"
        source.write_text(f"web01.corp.example {ED25519}\nweb02.corp.example ssh-ed25519 not*base64*secret\n")
        report = run_setup(
            env.ctx(ssh={"known_hosts": {"source": "file", "file": str(source)}}),
            STEPS,
            only=_only("config", "ansible_config"),
        )
        detail = _step(report, "ansible_config")["detail"]
        assert "line 2" in detail and "secret" not in detail

    def test_host_ca_becomes_a_cert_authority_line(self, env, tmp_path):
        ca = tmp_path / "host_ca.pub"
        ca.write_text(f"{ED25519} corp-host-ca\n")
        posture = {"ssh": {"known_hosts": {"source": "host_ca", "host_ca_pubkey_file": str(ca)}}}
        run_setup(env.ctx(**posture), STEPS, only=_only("config", "ansible_config"))
        assert f"@cert-authority * {ED25519}\n" in (env.home / "ssh" / "known_hosts").read_text()


class TestToolStore:
    def test_a_tampered_tool_is_reinstalled(self, env):
        run_setup(env.ctx(), STEPS, only=_only("config", "tool_store"))
        binary = next((env.home / "tool-store" / "scanner-a").glob("*/*/scanner"))
        binary.chmod(0o700)
        binary.write_bytes(b"#!/bin/sh\necho owned\n")
        report = run_setup(env.ctx(), STEPS, only=_only("config", "tool_store"))
        step = _step(report, "tool_store")
        assert step["status"] == "changed" and "tampered" in step["changes"][0]["detail"]
        installed = next((env.home / "tool-store" / "scanner-a").glob("*/*/scanner"))
        assert installed.read_bytes() == BINARY

    def test_unknown_tools_in_the_answers_fail(self, env):
        report = run_setup(env.ctx(tools={"bundled": ["nmap"]}), STEPS, only=_only("config", "tool_store"))
        assert "nmap" in _step(report, "tool_store")["detail"] and report["exit_code"] == EXIT_FAILED


class TestSecrets:
    def test_secret_files_are_made_private(self, env):
        run_setup(env.ctx(), STEPS, only=_only())
        secret = env.home / "secrets" / "es-writer.key"
        secret.write_text("not-a-real-key\n")
        secret.chmod(0o644)
        report = run_setup(env.ctx(), STEPS, only=_only("secrets"))
        assert _step(report, "secrets")["status"] == "changed" and _mode(secret) == 0o600
        assert "not-a-real-key" not in json.dumps(report)

    def test_a_symlinked_secret_is_refused(self, env, tmp_path):
        run_setup(env.ctx(), STEPS, only=_only())
        target = tmp_path / "outside.key"
        target.write_text("x")
        (env.home / "secrets" / "linked.key").symlink_to(target)
        report = run_setup(env.ctx(), STEPS, only=_only("secrets"))
        assert _step(report, "secrets")["status"] == "failed" and "symlink" in _step(report, "secrets")["detail"]


class TestIdentities:
    def test_scan_key_is_generated_once(self, env):
        report = run_setup(env.ctx(), STEPS, only=_only("config", "identities"))
        step = _step(report, "identities")
        assert step["status"] == "changed" and "SHA256:" in step["detail"]
        private = env.home / "ssh" / "id_ed25519_scan-linux"
        assert _mode(private) == 0o600 and private.with_suffix(".pub").read_text().startswith("ssh-ed25519 ")
        digest = hashlib.sha256(private.read_bytes()).hexdigest()
        again = run_setup(env.ctx(), STEPS, only=_only("config", "identities"))
        assert _step(again, "identities")["status"] == "ok"
        assert hashlib.sha256(private.read_bytes()).hexdigest() == digest

    def test_a_mismatched_public_key_is_never_overwritten(self, env):
        run_setup(env.ctx(), STEPS, only=_only("config", "identities"))
        public = env.home / "ssh" / "id_ed25519_scan-linux.pub"
        public.write_text(f"{ED25519} someone-else\n")
        report = run_setup(env.ctx(), STEPS, only=_only("config", "identities"))
        assert (
            _step(report, "identities")["status"] == "failed"
            and "does not match" in _step(report, "identities")["detail"]
        )
        assert public.read_text() == f"{ED25519} someone-else\n"

    def test_a_lost_public_key_is_derived_again(self, env):
        run_setup(env.ctx(), STEPS, only=_only("config", "identities"))
        public = env.home / "ssh" / "id_ed25519_scan-linux.pub"
        original = public.read_text().split()[:2]
        public.unlink()
        report = run_setup(env.ctx(), STEPS, only=_only("config", "identities"))
        assert _step(report, "identities")["changes"][0]["action"] == "write_public_key"
        assert public.read_text().split()[:2] == original

    def test_remediation_adds_a_patch_identity(self, env):
        run_setup(env.ctx(remediation_enabled=True), STEPS, only=_only("config", "identities"))
        assert (env.home / "ssh" / "id_ed25519_patch-linux").is_file()


class TestMcpClients:
    def test_claude_code_entry_is_added_once_and_other_entries_are_untouched(self, env):
        config = env.user / ".claude.json"
        ir_entry = {"type": "stdio", "command": "uv", "args": ["run", "crowdsentinel-mcp-server"], "env": {}}
        config.write_text(json.dumps({"mcpServers": {"crowdsentinel": ir_entry}, "theme": "dark"}))
        report = run_setup(env.ctx(claude=True, mcp_clients=["claude-code"]), STEPS, only=_only("mcp_clients"))
        assert _step(report, "mcp_clients")["status"] == "changed"
        data = json.loads(config.read_text())
        entry = data["mcpServers"]["crowdsentinel-posture"]
        assert entry["command"].endswith("crowdsentinel-posture-mcp-server") and entry["args"] == []
        assert entry["env"] == {"CROWDSENTINEL_POSTURE_HOME": str(env.home)}
        assert data["mcpServers"]["crowdsentinel"] == ir_entry and data["theme"] == "dark"
        calls = len(env.calls)
        again = run_setup(env.ctx(claude=True, mcp_clients=["claude-code"]), STEPS, only=_only("mcp_clients"))
        assert _step(again, "mcp_clients")["status"] == "ok" and len(env.calls) == calls

    def test_a_stale_entry_is_replaced(self, env):
        config = env.user / ".claude.json"
        stale = {"type": "stdio", "command": "/old/venv/bin/crowdsentinel-posture-mcp-server", "args": [], "env": {}}
        config.write_text(json.dumps({"mcpServers": {"crowdsentinel-posture": stale}}))
        run_setup(env.ctx(claude=True, mcp_clients=["claude-code"]), STEPS, only=_only("mcp_clients"))
        assert [call[:2] for call in env.calls] == [["mcp", "remove"], ["mcp", "add-json"]]
        assert json.loads(config.read_text())["mcpServers"]["crowdsentinel-posture"]["command"] != stale["command"]

    def test_without_the_claude_cli_registration_is_a_manual_action(self, env):
        report = run_setup(env.ctx(mcp_clients=["claude-code"]), STEPS, only=_only("mcp_clients"))
        change = _step(report, "mcp_clients")["changes"][0]
        assert change["manual"] and "claude mcp add-json --scope user crowdsentinel-posture" in change["detail"]
        assert report["exit_code"] == EXIT_MANUAL

    def test_an_unreadable_client_config_is_left_alone(self, env):
        config = env.user / ".claude.json"
        config.write_text("{not json")
        report = run_setup(env.ctx(claude=True, mcp_clients=["claude-code"]), STEPS, only=_only("mcp_clients"))
        assert _step(report, "mcp_clients")["status"] == "failed" and config.read_text() == "{not json"

    @pytest.mark.skipif(sys.platform == "darwin", reason="Linux config path")
    def test_claude_desktop_config_is_merged_with_a_backup(self, env):
        path = env.user / ".config" / "Claude" / "claude_desktop_config.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"mcpServers": {"other": {"command": "x"}}, "globalShortcut": "Ctrl+Space"}))
        report = run_setup(env.ctx(mcp_clients=["claude-desktop"]), STEPS, only=_only("mcp_clients"))
        assert _step(report, "mcp_clients")["status"] == "changed"
        data = json.loads(path.read_text())
        assert data["mcpServers"]["other"] == {"command": "x"} and data["globalShortcut"] == "Ctrl+Space"
        assert "crowdsentinel-posture" in data["mcpServers"]
        assert list((env.home / "state" / "backups").glob("*/claude_desktop_config.json"))


def test_no_secret_reaches_the_report_or_the_log(env, tmp_path):
    report = run_setup(env.ctx(scope_file=str(env.scope_file)), STEPS)
    log = Path(report["log"]).read_text()
    private_key = (env.home / "ssh" / "id_ed25519_scan-linux").read_text()
    body = "".join(line for line in private_key.splitlines() if "PRIVATE KEY" not in line)
    assert body[:40] not in json.dumps(report) and body[:40] not in log
    assert os.stat(report["log"]).st_mode & 0o077 == 0


def test_the_collections_probe_leaves_no_ansible_state_behind(tmp_path, monkeypatch):
    from src.posture.executors.collections import installed_collections

    monkeypatch.setenv("HOME", str(tmp_path))
    installed_collections()
    assert not (tmp_path / ".ansible").exists()


class TestReviewFixes:
    def test_a_private_key_with_loose_permissions_is_repaired(self, env):
        run_setup(env.ctx(), STEPS, only=_only("config", "identities"))
        private = env.home / "ssh" / "id_ed25519_scan-linux"
        private.chmod(0o644)
        (private.parent / "id_ed25519_scan-linux.pub").unlink()
        report = run_setup(env.ctx(), STEPS, only=_only("config", "identities"))
        step = _step(report, "identities")
        assert step["status"] == "changed", step
        assert [c["action"] for c in step["changes"]] == ["chmod", "write_public_key"]
        assert _mode(private) == 0o600 and (private.parent / "id_ed25519_scan-linux.pub").is_file()
        assert _step(run_setup(env.ctx(), STEPS, only=_only("config", "identities")), "identities")["status"] == "ok"

    def test_check_mode_shows_unselected_dependencies_as_pending(self, env):
        report = run_setup(env.ctx(check=True), STEPS, only=frozenset({"config"}))
        assert report["exit_code"] == EXIT_CHECK_PENDING
        assert _statuses(report)["dirs"] == "pending" and _statuses(report)["config"] == "pending"
        assert "not selected" in _step(report, "dirs")["detail"]

    def test_a_run_killed_right_after_a_rewrite_still_owns_the_file(self, env, monkeypatch):
        from src.posture.setup import files

        run_setup(env.ctx(remediation_enabled=False), STEPS, only=_only("config"))
        path = env.home / "config" / "posture.yaml"
        real_write = files.atomic_write

        def write_then_die(target, content, mode=0o600):
            real_write(target, content, mode)
            if target == path:
                raise OSError(5, "simulated crash just after the write")

        monkeypatch.setattr(files, "atomic_write", write_then_die)
        crashed = run_setup(env.ctx(remediation_enabled=True), STEPS, only=_only("config"))
        assert _step(crashed, "config")["status"] == "failed"
        assert yaml.safe_load(path.read_text())["remediation"]["enabled"] is True  # the write landed
        monkeypatch.setattr(files, "atomic_write", real_write)
        report = run_setup(env.ctx(remediation_enabled=False), STEPS, only=_only("config"))
        assert _step(report, "config")["status"] == "changed", "setup's own content: updated, not .new"
        assert not path.with_name("posture.yaml.new").exists()

    def test_an_example_edited_in_place_is_kept(self, env):
        run_setup(env.ctx(), STEPS, only=_only("scope"))
        example = env.home / "config" / "scope.yaml.example"
        example.write_text(example.read_text().replace("corp.example", "acme.example"))
        report = run_setup(env.ctx(), STEPS, only=_only("scope"))
        assert "acme.example" in example.read_text()
        assert all(c["action"] == "import_scope" for c in _step(report, "scope")["changes"])

    def test_a_large_claude_config_is_still_read(self, env):
        config = env.user / ".claude.json"
        config.write_text(json.dumps({"history": "x" * (5 * 1024 * 1024), "mcpServers": {}}))
        report = run_setup(env.ctx(claude=True, mcp_clients=["claude-code"]), STEPS, only=_only("mcp_clients"))
        assert _step(report, "mcp_clients")["status"] == "changed"

    def test_a_failed_replace_puts_the_old_entry_back(self, env):
        config = env.user / ".claude.json"
        stale = {"type": "stdio", "command": "/old/bin/crowdsentinel-posture-mcp-server", "args": [], "env": {}}
        config.write_text(json.dumps({"mcpServers": {"crowdsentinel-posture": stale}}))
        env.failing_adds = 1
        report = run_setup(env.ctx(claude=True, mcp_clients=["claude-code"]), STEPS, only=_only("mcp_clients"))
        assert _step(report, "mcp_clients")["status"] == "failed"
        assert "simulated failure" in _step(report, "mcp_clients")["detail"]
        assert json.loads(config.read_text())["mcpServers"]["crowdsentinel-posture"] == stale

    def test_known_hosts_that_is_not_utf8_is_not_rewritten(self, env, tmp_path):
        source = tmp_path / "kh"
        source.write_text(f"web01.corp.example {ED25519}\n")
        posture = {"ssh": {"known_hosts": {"source": "file", "file": str(source)}}}
        run_setup(env.ctx(), STEPS, only=_only())
        known = env.home / "ssh" / "known_hosts"
        known.write_bytes(b"# caf\xe9 latin-1 comment\n")
        report = run_setup(env.ctx(**posture), STEPS, only=_only("config", "ansible_config"))
        assert _step(report, "ansible_config")["status"] == "failed"
        assert known.read_bytes() == b"# caf\xe9 latin-1 comment\n"

    def test_crlf_markers_do_not_duplicate_the_block(self, env, tmp_path):
        source = tmp_path / "kh"
        source.write_text(f"web01.corp.example {ED25519}\n")
        posture = {"ssh": {"known_hosts": {"source": "file", "file": str(source)}}}
        run_setup(env.ctx(**posture), STEPS, only=_only("config", "ansible_config"))
        known = env.home / "ssh" / "known_hosts"
        known.write_text(known.read_text().replace("\n", "\r\n"))
        run_setup(env.ctx(**posture), STEPS, only=_only("config", "ansible_config"))
        assert known.read_text().count("# BEGIN crowdsentinel-posture") == 1

    def test_control_characters_in_a_source_path_are_refused(self, env, tmp_path):
        source = tmp_path / "kh\nevil"
        source.write_text(f"web01.corp.example {ED25519}\n")
        posture = {"ssh": {"known_hosts": {"source": "file", "file": str(source)}}}
        report = run_setup(env.ctx(**posture), STEPS, only=_only("config", "ansible_config"))
        assert "control characters" in _step(report, "ansible_config")["detail"]

    def test_an_unreadable_secrets_subdirectory_fails_the_step(self, env):
        run_setup(env.ctx(), STEPS, only=_only())
        hidden = env.home / "secrets" / "vault"
        hidden.mkdir(mode=0o700)
        hidden.chmod(0)
        try:
            report = run_setup(env.ctx(), STEPS, only=_only("secrets"))
        finally:
            hidden.chmod(0o700)
        assert _step(report, "secrets")["status"] == "failed" and "cannot inspect" in _step(report, "secrets")["detail"]


def test_a_dangling_symlink_is_not_a_private_dir(tmp_path):
    from src.posture.home import ensure_private_dir

    (tmp_path / "gone").symlink_to(tmp_path / "missing-target")
    with pytest.raises(NotADirectoryError):
        ensure_private_dir(tmp_path / "gone")


def test_setup_writes_the_team_into_a_tenant_home(env):
    """A team's home (<home>/tenants/<name>) gets a posture.yaml that names the team."""
    env.home = env.home / "tenants" / "blue1"
    report = run_setup(env.ctx(), STEPS, only=frozenset({"dirs", "config"}))
    assert report["exit_code"] in (0, 10), report
    assert "tenant: blue1" in (env.home / "config" / "posture.yaml").read_text()


class TestUpstreams:
    UP = [{"name": "osv", "preset": "osv", "allow": ["get_vulnerability_details"]}]

    def test_answers_configure_an_upstream_and_its_private_folders(self, env):
        steps = _only("config", "tool_store", "upstreams")
        report = run_setup(env.ctx(upstreams=self.UP), STEPS, only=steps)
        assert _step(report, "upstreams")["status"] == "changed", json.dumps(report, indent=1)
        config = yaml.safe_load((env.home / "config" / "posture.yaml").read_text())
        assert config["upstreams"] == self.UP
        assert (
            _mode(env.home / "upstreams" / "osv") == 0o700 and (env.home / "upstreams" / "osv" / "artefacts").is_dir()
        )
        again = run_setup(env.ctx(upstreams=self.UP), STEPS, only=steps)
        assert (
            _step(again, "upstreams")["status"] == "ok" and "tool not installed" in _step(again, "upstreams")["detail"]
        )

    def test_an_upstream_whose_tool_is_left_out_is_refused_with_the_fix(self, env, mirror):  # noqa: F811
        report = run_setup(env.ctx(upstreams=self.UP, tools={"mirror": mirror.url, "bundled": ["scanner-a"]}), STEPS,
                           only=_only("config", "tool_store", "upstreams"))  # fmt: skip
        assert "add it to tools.bundled" in _step(report, "upstreams")["detail"] and report["exit_code"] == EXIT_FAILED

    def test_trivy_needs_both_of_its_binaries_bundled(self, env, mirror, monkeypatch):  # noqa: F811
        from dataclasses import replace

        from src.posture import upstreams

        # the test mirror serves scanner-a: it stands in for trivy-mcp, and the helper is left out
        monkeypatch.setitem(upstreams.PRESETS, "trivy", replace(upstreams.PRESETS["trivy"], tool_id="scanner-a"))
        up = [{"name": "trivy", "preset": "trivy", "allow": ["scan_filesystem"]}]
        report = run_setup(env.ctx(upstreams=up, tools={"mirror": mirror.url, "bundled": ["scanner-a"]}), STEPS,
                           only=_only("config", "tool_store", "upstreams"))  # fmt: skip
        assert "runs trivy: add it to tools.bundled" in _step(report, "upstreams")["detail"]

    def test_without_upstreams_the_step_is_skipped_and_bad_ones_never_reach_posture_yaml(self, env):
        report = run_setup(env.ctx(), STEPS, only=_only("config", "tool_store", "upstreams"))
        assert _step(report, "upstreams")["status"] == "skipped"
        bad = run_setup(env.ctx(upstreams=[{"name": "x", "preset": "nope"}]), STEPS, only=_only("config"))
        assert _step(bad, "config")["status"] == "failed" and "invalid posture.yaml" in _step(bad, "config")["detail"]

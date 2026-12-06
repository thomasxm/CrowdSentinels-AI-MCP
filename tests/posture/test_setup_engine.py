"""Setup engine: answers, ordering, check mode, exit codes, run lock and report.

The engine is exercised with small stand-in steps here; tests/posture/test_setup_steps.py runs
the real steps against a real posture home.
"""

from __future__ import annotations

import fcntl
import json
import os
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from src.posture.errors import ConfigError
from src.posture.home import PostureHome
from src.posture.setup.answers import load_answers, resolve_settings
from src.posture.setup.engine import (
    EXIT_CHECK_PENDING,
    EXIT_FAILED,
    EXIT_MANUAL,
    EXIT_OK,
    EXIT_PREFLIGHT,
    Change,
    SetupBusyError,
    SetupContext,
    Step,
    StepError,
    run_setup,
)


def _answers_file(tmp_path: Path, data: dict) -> Path:
    path = tmp_path / "answers" / "setup.answers.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data))
    return path


class TestAnswers:
    def test_minimal_answers_give_documented_defaults(self, tmp_path):
        answers = load_answers(_answers_file(tmp_path, {"setup_version": 1}))
        settings = resolve_settings(answers, env={"HOME": str(tmp_path)})
        assert settings.mode == "user"
        assert settings.home.root == tmp_path / ".crowdsentinel" / "posture"
        assert settings.scope_file is None
        assert settings.bundled_tools == "all"
        assert settings.mcp_clients == ("claude-code",)
        assert settings.config_overrides == ()

    def test_no_answers_file_is_the_same_as_an_empty_one(self, tmp_path):
        settings = resolve_settings(None, env={"HOME": str(tmp_path)})
        assert settings.mode == "user" and settings.scope_file is None

    def test_relative_paths_are_relative_to_the_answers_file(self, tmp_path):
        path = _answers_file(
            tmp_path,
            {
                "setup_version": 1,
                "posture": {"scope_file": "scope.yaml", "inventory_sources": ["inv/hosts.yml"], "home": "ph"},
            },
        )
        settings = resolve_settings(load_answers(path), answers_dir=path.parent, env={"HOME": str(tmp_path)})
        assert settings.scope_file == path.parent / "scope.yaml"
        assert settings.home.root == path.parent / "ph"
        assert (("inventory", "sources"), (str(path.parent / "inv" / "hosts.yml"),)) in settings.config_overrides

    def test_environment_beats_the_answers_file_for_home(self, tmp_path):
        path = _answers_file(tmp_path, {"setup_version": 1, "posture": {"home": "/srv/from-answers"}})
        env = {"HOME": str(tmp_path), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "from-env")}
        settings = resolve_settings(load_answers(path), answers_dir=path.parent, env=env)
        assert settings.home.root == tmp_path / "from-env"

    def test_cli_mode_beats_the_answers_file(self, tmp_path):
        path = _answers_file(tmp_path, {"setup_version": 1, "install": {"mode": "system"}})
        settings = resolve_settings(load_answers(path), mode_flag="user", env={"HOME": str(tmp_path)})
        assert settings.mode == "user"

    def test_claude_code_config_location_follows_claude_config_dir(self, tmp_path):
        moved = resolve_settings(None, env={"HOME": str(tmp_path), "CLAUDE_CONFIG_DIR": str(tmp_path / "cfg")})
        assert moved.claude_config_dir == tmp_path / "cfg"
        assert resolve_settings(None, env={"HOME": str(tmp_path)}).claude_config_dir == tmp_path

    def test_system_mode_uses_the_system_layout(self, tmp_path):
        path = _answers_file(tmp_path, {"setup_version": 1, "install": {"mode": "system", "operators": ["alice"]}})
        settings = resolve_settings(load_answers(path), env={"HOME": "/root"})
        assert settings.mode == "system" and settings.operators == ("alice",)
        assert settings.home.root == Path("/var/lib/crowdsentinel/posture")

    @pytest.mark.parametrize(
        ("answers", "env"),
        [
            ({"setup_version": 1, "posture": {"home": "/srv/posture"}}, {}),
            ({"setup_version": 1}, {"CROWDSENTINEL_POSTURE_HOME": "/srv/posture"}),
        ],
    )
    def test_system_mode_refuses_a_custom_home(self, tmp_path, answers, env):
        with pytest.raises(ConfigError, match="system mode keeps posture data"):
            resolve_settings(
                load_answers(_answers_file(tmp_path, answers)), mode_flag="system", env={"HOME": "/root", **env}
            )

    def test_operator_names_are_validated(self, tmp_path):
        with pytest.raises(ConfigError, match="operators"):
            load_answers(_answers_file(tmp_path, {"setup_version": 1, "install": {"operators": ["alice; rm -rf /"]}}))

    def test_delegated_answers_round_trip_with_absolute_paths(self, tmp_path):
        from src.posture.setup.answers import delegated_answers

        path = _answers_file(
            tmp_path,
            {
                "setup_version": 1,
                "install": {"mode": "system"},
                "posture": {
                    "scope_file": "scope.yaml",
                    "inventory_sources": ["inv.yml"],
                    "remediation_enabled": False,
                    "ssh": {"known_hosts": {"source": "host_ca", "host_ca_pubkey_file": "ca.pub"}},
                    "tools": {"bundled": ["trivy"], "mirror": "https://mirror.corp.example/t"},
                    "mcp_clients": ["claude-code"],
                },
                "network": {"ca_bundle": "ca.pem"},
            },
        )
        system = resolve_settings(load_answers(path), answers_dir=path.parent, env={"HOME": "/root"})
        text = delegated_answers(system)
        child = resolve_settings(load_answers(Path("-"), text.encode()), answers_dir=Path("/"), env={"HOME": "/x"})
        assert child.mode == "user" and child.mcp_clients == ("none",)
        assert child.scope_file == path.parent / "scope.yaml" and child.known_hosts == system.known_hosts
        assert dict(child.config_overrides) == dict(system.config_overrides) and child.bundled_tools == ("trivy",)

    def test_answers_map_onto_posture_yaml_keys(self, tmp_path):
        path = _answers_file(
            tmp_path,
            {
                "setup_version": 1,
                "posture": {"remediation_enabled": False, "tools": {"mirror": "https://mirror.corp.example/tools"}},
                "network": {"ca_bundle": "/etc/pki/corp-ca.pem"},
            },
        )
        settings = resolve_settings(load_answers(path), env={"HOME": str(tmp_path)})
        assert dict(settings.config_overrides) == {
            ("remediation", "enabled"): False,
            ("tool_store", "mirror"): "https://mirror.corp.example/tools",
            ("tool_store", "ca_bundle"): "/etc/pki/corp-ca.pem",
            ("data_sources", "feeds", "ca_bundle"): "/etc/pki/corp-ca.pem",
        }

    @pytest.mark.parametrize(
        ("data", "where"),
        [
            ({"setup_version": 1, "posture": {"password": "hunter2-not-echoed"}}, "posture.password"),
            ({"setup_version": 1, "upstreams": {"fleet": {"enabled": True}}}, "upstreams"),
            ({"setup_version": 2}, "setup_version"),
            ({"posture": {}}, "setup_version"),
            ({"setup_version": 1, "posture": {"mcp_clients": ["vim"]}}, "mcp_clients"),
            ({"setup_version": 1, "posture": {"ssh": {"known_hosts": {"source": "tofu"}}}}, "source"),
            ({"setup_version": 1, "posture": {"ssh": {"known_hosts": {"source": "host_ca"}}}}, "host_ca_pubkey_file"),
            ({"setup_version": 1, "posture": {"ssh": {"known_hosts": {"source": "file"}}}}, "source file needs file"),
        ],
    )
    def test_invalid_answers_are_refused_without_echoing_values(self, tmp_path, data, where):
        with pytest.raises(ConfigError) as caught:
            load_answers(_answers_file(tmp_path, data))
        assert where in str(caught.value)
        assert "hunter2" not in str(caught.value)

    def test_answers_must_be_a_mapping(self, tmp_path):
        path = tmp_path / "a.yaml"
        path.write_text("- just\n- a list\n")
        with pytest.raises(ConfigError, match="mapping"):
            load_answers(path)


# --- engine with stand-in steps -------------------------------------------------------------


@dataclass
class FakeStep(Step):
    """A step whose state is a set of pending change names; apply() removes those it converges."""

    id: str = "fake"
    requires: tuple[str, ...] = ()
    pending: set[str] = field(default_factory=set)
    manual: set[str] = field(default_factory=set)
    sticky: set[str] = field(default_factory=set)  # apply() "succeeds" but these never converge
    explode: str | None = None
    skip: str | None = None
    applied: list[tuple[str, ...]] = field(default_factory=list)

    def skip_reason(self, ctx):
        return self.skip

    def plan(self, ctx):
        if self.explode:
            raise StepError(self.explode)
        return tuple(Change("do", name) for name in sorted(self.pending)) + tuple(
            Change("operator", name, "only a human can", manual=True) for name in sorted(self.manual)
        )

    def apply(self, ctx, changes):
        self.applied.append(tuple(c.target for c in changes))
        self.pending = {name for name in self.pending if name in self.sticky}


@pytest.fixture
def ctx_for(tmp_path):
    def build(check: bool = False) -> SetupContext:
        settings = resolve_settings(
            None, env={"HOME": str(tmp_path), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "h")}
        )
        return SetupContext.create(settings, check=check, actor="tester@controller")

    return build


def _statuses(report: dict) -> dict[str, str]:
    return {step["id"]: step["status"] for step in report["steps"]}


class TestEngine:
    def test_converged_run_changes_nothing_and_exits_0(self, ctx_for):
        steps = (FakeStep(id="preflight"), FakeStep(id="a", requires=("preflight",)))
        report = run_setup(ctx_for(), steps)
        assert report["exit_code"] == EXIT_OK and report["changed"] == 0
        assert _statuses(report) == {"preflight": "ok", "a": "ok"}

    def test_apply_then_verify(self, ctx_for):
        step = FakeStep(id="a", pending={"x", "y"})
        report = run_setup(ctx_for(), (step,))
        assert _statuses(report) == {"a": "changed"} and report["changed"] == 1
        assert step.applied == [("x", "y")]
        assert report["steps"][0]["changes"] == [
            {"action": "do", "target": "x", "detail": "", "manual": False},
            {"action": "do", "target": "y", "detail": "", "manual": False},
        ]

    def test_a_step_that_does_not_converge_fails(self, ctx_for):
        report = run_setup(ctx_for(), (FakeStep(id="a", pending={"x"}, sticky={"x"}),))
        assert _statuses(report) == {"a": "failed"} and report["exit_code"] == EXIT_FAILED
        assert "did not converge" in report["steps"][0]["detail"]

    def test_failure_blocks_dependants_but_not_independent_steps(self, ctx_for):
        steps = (
            FakeStep(id="a", explode="disk on fire"),
            FakeStep(id="b", requires=("a",), pending={"x"}),
            FakeStep(id="c", requires=("b",)),
            FakeStep(id="d", pending={"y"}),
        )
        report = run_setup(ctx_for(), steps)
        assert _statuses(report) == {"a": "failed", "b": "blocked", "c": "blocked", "d": "changed"}
        assert steps[1].applied == []
        assert report["exit_code"] == EXIT_FAILED and report["failed"] == 1 and report["blocked"] == 2

    def test_check_mode_applies_nothing_and_exits_10(self, ctx_for, tmp_path):
        step = FakeStep(id="a", pending={"x"})
        report = run_setup(ctx_for(check=True), (step, FakeStep(id="b", requires=("a",), pending={"z"})))
        assert _statuses(report) == {"a": "pending", "b": "pending"}
        assert step.applied == [] and report["exit_code"] == EXIT_CHECK_PENDING
        assert not (tmp_path / "h").exists(), "check mode must not create anything"

    def test_manual_items_exit_4(self, ctx_for):
        report = run_setup(ctx_for(), (FakeStep(id="a", manual={"sign the scope"}),))
        assert _statuses(report) == {"a": "manual"} and report["exit_code"] == EXIT_MANUAL

    def test_pending_beats_manual_in_check_mode(self, ctx_for):
        report = run_setup(ctx_for(check=True), (FakeStep(id="a", pending={"x"}, manual={"m"}),))
        assert report["exit_code"] == EXIT_CHECK_PENDING

    def test_failed_preflight_exits_3(self, ctx_for):
        steps = (FakeStep(id="preflight", explode="Python too old"), FakeStep(id="a", requires=("preflight",)))
        report = run_setup(ctx_for(), steps)
        assert report["exit_code"] == EXIT_PREFLIGHT and _statuses(report)["a"] == "blocked"

    def test_skipped_steps_do_not_block(self, ctx_for):
        steps = (FakeStep(id="a", skip="not on this platform"), FakeStep(id="b", requires=("a",), pending={"x"}))
        report = run_setup(ctx_for(), steps)
        assert _statuses(report) == {"a": "skipped", "b": "changed"}
        assert report["steps"][0]["detail"] == "not on this platform"

    def test_subset_still_probes_dependencies(self, ctx_for):
        steps = (FakeStep(id="a", pending={"x"}), FakeStep(id="b", requires=("a",), pending={"y"}), FakeStep(id="c"))
        report = run_setup(ctx_for(), steps, only=frozenset({"b"}))
        assert _statuses(report) == {"a": "skipped", "b": "blocked", "c": "skipped"}
        assert "not selected" in report["steps"][0]["detail"] and steps[0].applied == []
        assert report["exit_code"] == EXIT_FAILED

    def test_subset_runs_when_dependencies_are_converged(self, ctx_for):
        steps = (FakeStep(id="a"), FakeStep(id="b", requires=("a",), pending={"y"}))
        report = run_setup(ctx_for(), steps, only=frozenset({"b"}))
        assert _statuses(report) == {"a": "ok", "b": "changed"}

    def test_explicitly_skipped_dependencies_are_not_probed(self, ctx_for):
        steps = (FakeStep(id="a", explode="would fail"), FakeStep(id="b", requires=("a",), pending={"x"}))
        report = run_setup(ctx_for(), steps, only=frozenset({"b"}), skip=frozenset({"a"}))
        assert _statuses(report) == {"a": "skipped", "b": "changed"}

    def test_skip_steps(self, ctx_for):
        steps = (FakeStep(id="a", pending={"x"}), FakeStep(id="b", pending={"y"}))
        report = run_setup(ctx_for(), steps, skip=frozenset({"a"}))
        assert _statuses(report) == {"a": "skipped", "b": "changed"} and steps[0].applied == []

    def test_an_empty_selection_is_a_usage_error(self, ctx_for):
        with pytest.raises(ConfigError, match="no setup step selected"):
            run_setup(ctx_for(), (FakeStep(id="a"),), only=frozenset())

    def test_check_mode_plans_through_unselected_dependencies(self, ctx_for):
        steps = (FakeStep(id="a", pending={"x"}), FakeStep(id="b", requires=("a",), pending={"y"}))
        report = run_setup(ctx_for(check=True), steps, only=frozenset({"b"}))
        assert _statuses(report) == {"a": "pending", "b": "pending"} and report["exit_code"] == EXIT_CHECK_PENDING
        assert steps[0].applied == []

    def test_unknown_step_ids_are_usage_errors(self, ctx_for):
        with pytest.raises(ConfigError, match="unknown setup step"):
            run_setup(ctx_for(), (FakeStep(id="a"),), only=frozenset({"nope"}))

    def test_requirements_must_come_first(self, ctx_for):
        with pytest.raises(ValueError, match="before"):
            run_setup(ctx_for(), (FakeStep(id="b", requires=("a",)), FakeStep(id="a")))

    def test_unexpected_exceptions_fail_the_step_not_the_run(self, ctx_for):
        @dataclass
        class Broken(FakeStep):
            def plan(self, ctx):
                raise OSError(13, "Permission denied")

        report = run_setup(ctx_for(), (Broken(id="a"), FakeStep(id="b", pending={"x"})))
        assert _statuses(report) == {"a": "failed", "b": "changed"}
        assert "Permission denied" in report["steps"][0]["detail"]

    def test_a_second_concurrent_run_is_refused_with_the_holder_pid(self, ctx_for, tmp_path):
        lock_path = tmp_path / "h" / "state" / "setup.lock"
        lock_path.parent.mkdir(parents=True)
        holder = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        os.write(holder, b"4242\n")  # a stale pid in the file: the kernel's lock holder is named, not this
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            with pytest.raises(SetupBusyError, match=rf"pid {os.getpid()}: not a `posture setup` run"):
                run_setup(ctx_for(), (FakeStep(id="a"),))
        finally:
            os.close(holder)
        assert run_setup(ctx_for(), (FakeStep(id="a"),))["exit_code"] == EXIT_OK

    def test_apply_run_writes_a_private_jsonl_log_and_check_mode_does_not(self, ctx_for, tmp_path):
        report = run_setup(ctx_for(), (FakeStep(id="a", pending={"x"}),))
        log = Path(report["log"])
        assert log.parent == tmp_path / "h" / "logs" and log.name.startswith("setup-")
        assert stat.S_IMODE(log.stat().st_mode) == 0o600
        lines = [json.loads(line) for line in log.read_text().splitlines()]
        assert lines[0]["step"] == "a" and lines[0]["status"] == "changed"
        assert lines[-1]["summary"]["changed"] == 1
        logs_before = sorted((tmp_path / "h" / "logs").iterdir())
        assert run_setup(ctx_for(check=True), (FakeStep(id="a"),))["log"] is None
        assert sorted((tmp_path / "h" / "logs").iterdir()) == logs_before

    def test_report_names_the_lockfile_digest_and_mode(self, ctx_for):
        report = run_setup(ctx_for(), (FakeStep(id="a"),))
        assert report["mode"] == "user" and len(report["lock_sha256"]) == 64 and report["check"] is False
        assert report["home"].endswith("/h") and report["run_id"]


def test_home_layout_is_unchanged_by_settings(tmp_path):
    settings = resolve_settings(None, env={"HOME": str(tmp_path), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "x")})
    assert settings.home == PostureHome(tmp_path / "x")


# --- the real CLI ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parents[2]


def _cli(tmp_path: Path, *args: str) -> subprocess.CompletedProcess:
    script = f"import sys; sys.argv = ['crowdsentinel'] + {list(args)!r}; from src.cli.main import main; main()"
    env = {**os.environ, "HOME": str(tmp_path / "user"), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph")}
    return subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=300, env=env, cwd=REPO_ROOT
    )


@pytest.fixture
def cli_answers(tmp_path, write_yaml, make_scope):
    (tmp_path / "user").mkdir()
    scope = write_yaml(tmp_path / "op" / "scope.yaml", make_scope(datetime.now(timezone.utc)))
    data = {"setup_version": 1, "posture": {"scope_file": scope.name, "mcp_clients": ["none"]}}
    return write_yaml(tmp_path / "op" / "setup.answers.yaml", data)


class TestCli:
    def test_check_on_a_fresh_controller_exits_10_and_creates_nothing(self, tmp_path, cli_answers):
        result = _cli(tmp_path, "posture", "setup", "--check", "--non-interactive", "--answers", str(cli_answers))
        assert result.returncode == EXIT_CHECK_PENDING, result.stderr
        report = json.loads(result.stdout)
        assert report["check"] is True and report["pending"] >= 5
        assert not (tmp_path / "ph").exists()

    def test_install_then_rerun_in_every_output_format(self, tmp_path, cli_answers):
        base = (
            "posture",
            "setup",
            "--non-interactive",
            "--answers",
            str(cli_answers),
            "--skip-steps",
            "tool_store,collections",
        )
        first = _cli(tmp_path, *base, "-o", "summary")
        assert first.returncode == EXIT_OK, first.stdout + first.stderr
        assert first.stdout.startswith("Posture setup: converged") and "[changed] scope" in first.stdout
        table = _cli(tmp_path, *base, "-o", "table")
        assert table.returncode == EXIT_OK and "STATUS" in table.stdout and "(exit 0)" in table.stdout
        assert "CHANGED" not in table.stdout
        as_json = _cli(tmp_path, *base, "--json")
        report = json.loads(as_json.stdout)
        assert as_json.returncode == EXIT_OK and report["changed"] == 0
        assert {s["id"]: s["status"] for s in report["steps"]}["tool_store"] == "skipped"

    def test_diff_flag_prints_config_diffs(self, tmp_path, cli_answers, write_yaml):
        base = ("posture", "setup", "--answers", str(cli_answers), "--steps", "dirs,config")
        assert _cli(tmp_path, *base).returncode == EXIT_OK
        posture = tmp_path / "ph" / "config" / "posture.yaml"
        posture.write_text(posture.read_text() + "tenant: acme\n")
        data = yaml.safe_load(cli_answers.read_text())
        write_yaml(cli_answers, {**data, "posture": {**data["posture"], "remediation_enabled": True}})
        result = _cli(tmp_path, *base, "-o", "summary", "--diff")
        assert result.returncode == EXIT_MANUAL, result.stdout + result.stderr
        assert "+remediation:" in result.stdout and "posture.yaml.new" in result.stdout

    @pytest.mark.parametrize(
        ("args", "message"),
        [
            (("--steps", "nope"), "unknown setup step"),
            (("--steps", ""), "name at least one step"),
            (("--mode", "system"), "system mode"),
            (("--answers", "/nonexistent/answers.yaml"), "file not found"),
            (("--rollback",), "nothing to roll back to"),
            (("--rollback", "--upgrade"), "not allowed with argument"),
            (("--uninstall", "--rollback"), "not allowed with argument"),
        ],
    )
    def test_usage_errors_exit_2(self, tmp_path, cli_answers, args, message):
        result = _cli(tmp_path, "posture", "setup", *args)
        assert result.returncode == 2 and message in result.stderr and not result.stdout

    def test_invalid_answers_exit_2_without_echoing_values(self, tmp_path, write_yaml):
        (tmp_path / "user").mkdir()
        bad = write_yaml(tmp_path / "bad.yaml", {"setup_version": 1, "posture": {"api_key": "sk-not-echoed"}})
        result = _cli(tmp_path, "posture", "setup", "--answers", str(bad))
        assert result.returncode == 2 and "posture.api_key" in result.stderr and "sk-not-echoed" not in result.stderr


def test_programs_are_looked_up_when_asked_and_runtimes_hidden_from_tests(tmp_path, monkeypatch):
    """SetupContext's default `which` (find_program) looks up at call time; the posture conftest
    hides podman and docker from every test not marked container_runtime (CI runners have both)."""
    import shutil

    from src.posture.setup.engine import find_program

    assert find_program("podman") is None and find_program("docker") is None
    assert find_program("sh") == shutil.which("sh") is not None
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: f"/stand-in/{name}")
    assert find_program("anything") == "/stand-in/anything"


@pytest.mark.container_runtime
def test_a_marked_test_sees_the_machine_as_it_is(monkeypatch, tmp_path):
    import os
    import shutil

    fake = tmp_path / "podman"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    assert shutil.which("podman") == str(fake)

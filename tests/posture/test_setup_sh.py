"""The bash layer of setup: `./setup.sh --with/--only posture`.

These run the real script. Only check-mode and refusal paths run here, so nothing is installed and
the operator's own configuration is never touched (HOME and the posture home are temporary).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SETUP_SH = REPO_ROOT / "setup.sh"


def _run(tmp_path: Path, *args: str, path: str | None = None) -> subprocess.CompletedProcess:
    env = {
        **os.environ,
        "HOME": str(tmp_path / "user"),
        "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph"),
        **({"PATH": path} if path else {}),
    }
    (tmp_path / "user").mkdir(exist_ok=True)
    return subprocess.run(
        ["bash", str(SETUP_SH), *args],
        capture_output=True,
        text=True,
        timeout=300,
        env=env,
        cwd=tmp_path,
        stdin=subprocess.DEVNULL,
    )


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="needs shellcheck")
def test_setup_sh_is_shellcheck_clean():
    result = subprocess.run(["shellcheck", "-S", "warning", str(SETUP_SH)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("--with", "nope"), "takes one component: posture"),
        (("--only",), "takes one component: posture"),
        (("--non-interactive",), "need --with posture or --only posture"),
        (("--answers", "a.yaml"), "need --with posture or --only posture"),
        (("--with", "posture", "--non-interactive"), "use --only posture for non-interactive"),
        (("--only", "posture", "--bundle", "x.tar"), "not available in this release"),
        (("--only", "posture", "--answers"), "--answers needs a value"),
        (("--only", "posture", "--answers", "--check"), "--answers needs a value"),
        (("--no-such-flag",), "Unknown option"),
    ],
)
def test_usage_errors_exit_2_before_anything_runs(tmp_path, args, message):
    result = _run(tmp_path, *args)
    assert result.returncode == 2, result.stdout + result.stderr
    assert message in result.stdout + result.stderr
    assert not (tmp_path / "ph").exists()


def test_help_documents_posture():
    result = subprocess.run(["bash", str(SETUP_SH), "--help"], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0 and "--only posture" in result.stdout and "10 check found pending" in result.stdout


@pytest.mark.skipif(shutil.which("uv", path="/usr/bin:/bin") is not None, reason="uv is on the minimal PATH")
def test_missing_uv_is_a_preflight_failure(tmp_path):
    result = _run(tmp_path, "--only", "posture", "--non-interactive", path="/usr/bin:/bin")
    assert result.returncode == 3 and "uv not found" in result.stdout + result.stderr


@pytest.fixture
def answers(tmp_path):
    path = tmp_path / "op" / "setup.answers.yaml"
    path.parent.mkdir(parents=True)
    path.write_text(yaml.safe_dump({"setup_version": 1, "posture": {"mcp_clients": ["none"]}}))
    return path


@pytest.mark.skipif(not (REPO_ROOT / ".venv" / "bin" / "crowdsentinel").exists(), reason="needs the checkout venv")
def test_check_hands_over_to_the_engine_and_changes_nothing(tmp_path, answers):
    result = _run(tmp_path, "--only", "posture", "--non-interactive", "--check", "--json", "--answers", str(answers))
    assert result.returncode == 10, result.stdout[-2000:] + result.stderr[-2000:]
    report = json.loads(result.stdout)
    assert report["check"] is True and report["operation"] == "setup"
    assert {step["id"] for step in report["steps"] if step["status"] == "pending"} >= {"dirs", "config"}
    assert not (tmp_path / "ph").exists()
    assert "______" not in result.stdout, "non-interactive runs never print the banner"


@pytest.mark.skipif(not (REPO_ROOT / ".venv" / "bin" / "crowdsentinel").exists(), reason="needs the checkout venv")
def test_dry_run_is_check_and_uninstall_of_nothing_is_ok(tmp_path, answers):
    dry = _run(tmp_path, "--only", "posture", "--non-interactive", "--dry-run", "--answers", str(answers))
    assert dry.returncode == 10 and "Posture setup --check" in dry.stdout
    gone = _run(tmp_path, "--only", "posture", "--non-interactive", "--uninstall")
    assert gone.returncode == 0, gone.stdout + gone.stderr
    assert "Posture uninstall: done" in gone.stdout and not (tmp_path / "ph").exists()


def _bare_checkout(tmp_path: Path, venv: dict[str, str] | None = None) -> Path:
    """A copy of setup.sh beside a uv.lock, optionally with a stand-in .venv."""
    root = tmp_path / "checkout"
    root.mkdir()
    shutil.copy(SETUP_SH, root / "setup.sh")
    (root / "uv.lock").write_text("")
    (root / "pyproject.toml").write_text("")
    for name, body in (venv or {}).items():
        path = root / ".venv" / "bin" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)
    return root


def test_uninstall_without_the_cli_lists_what_is_left_and_exits_4(tmp_path):
    root = _bare_checkout(tmp_path)
    (tmp_path / "ph").mkdir()
    env = {
        **os.environ,
        "HOME": str(tmp_path / "user"),
        "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph"),
        "PATH": "/usr/bin:/bin",
    }
    result = subprocess.run(
        ["bash", str(root / "setup.sh"), "--only", "posture", "--non-interactive", "--uninstall"],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 4, result.stdout + result.stderr
    assert "claude mcp remove --scope user crowdsentinel-posture" in result.stdout
    assert f"rm -rf {tmp_path / 'ph'}" in result.stdout and (tmp_path / "ph").is_dir()


def test_check_with_an_ir_only_venv_reports_pending_json(tmp_path):
    root = _bare_checkout(tmp_path, {"crowdsentinel": "exit 0", "python": "exit 1"})
    if shutil.which("uv") is None:
        pytest.skip("needs uv on PATH")
    env = {**os.environ, "HOME": str(tmp_path / "user"), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph")}
    result = subprocess.run(
        ["bash", str(root / "setup.sh"), "--only", "posture", "--non-interactive", "--check", "--json"],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 10, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["steps"][0]["id"] == "python_env" and report["steps"][0]["status"] == "pending"
    assert not (root / "detection-rules").exists() and not (tmp_path / "ph").exists()


@pytest.mark.parametrize("flag", ["--rollback", "--upgrade"])
def test_rollback_and_upgrade_reach_the_engine(tmp_path, flag):
    root = _bare_checkout(tmp_path, {"crowdsentinel": 'echo "ARGS $*"', "python": "exit 0"})
    if shutil.which("uv") is None:
        pytest.skip("needs uv on PATH")
    env = {**os.environ, "HOME": str(tmp_path / "user"), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph")}
    result = subprocess.run(
        ["bash", str(root / "setup.sh"), "--only", "posture", "--non-interactive", "--check", flag],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == f"ARGS posture setup -o summary --non-interactive {flag} --check"


def _stubbed_install(tmp_path: Path, engine_exit: int, *args: str) -> tuple[Path, subprocess.CompletedProcess]:
    """A real (non-check) `./setup.sh --only posture` over a stand-in venv: the engine prints ENGINE
    and exits engine_exit; the reminder module prints NEXT and the arguments it was given."""
    root = _bare_checkout(tmp_path, {"crowdsentinel": f"echo ENGINE; exit {engine_exit}", "python": 'echo "NEXT $*"'})
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    (stubs / "uv").write_text("#!/bin/sh\nexit 0\n")  # the venv is a stand-in; nothing to sync
    (stubs / "uv").chmod(0o755)
    env = {
        **os.environ,
        "HOME": str(tmp_path / "user"),
        "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph"),
        "PATH": f"{stubs}:/usr/bin:/bin",
    }
    result = subprocess.run(
        ["bash", str(root / "setup.sh"), "--only", "posture", "--non-interactive", *args],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        stdin=subprocess.DEVNULL,
    )
    return root, result


@pytest.mark.parametrize(("engine_exit", "reminded"), [(0, True), (4, True), (1, False)])
def test_the_next_steps_reminder_comes_last_and_keeps_the_exit_code(tmp_path, engine_exit, reminded):
    root, result = _stubbed_install(tmp_path, engine_exit)
    assert result.returncode == engine_exit, result.stdout + result.stderr
    reminder = f"NEXT -I -m src.posture.setup.next_steps --cli {root}/.venv/bin/crowdsentinel --non-interactive"
    if reminded:
        assert result.stdout.strip().splitlines()[-2:] == ["ENGINE", reminder]
    else:
        assert "NEXT" not in result.stdout


def test_the_reminder_gets_the_options_that_choose_the_home(tmp_path):
    answers = tmp_path / "answers.yaml"
    answers.write_text("setup_version: 1\n")
    root, result = _stubbed_install(tmp_path, 0, "--answers", str(answers), "--mode", "user", "--diff")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip().splitlines()[-1] == (
        f"NEXT -I -m src.posture.setup.next_steps --cli {root}/.venv/bin/crowdsentinel "
        f"--non-interactive --answers {answers} --mode user --diff"
    )


@pytest.mark.parametrize("flag", ["--json", "--rollback", "--uninstall", "--dry-run"])
def test_no_reminder_after_json_rollback_uninstall_or_a_dry_run(tmp_path, flag):
    _root, result = _stubbed_install(tmp_path, 0, flag)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ENGINE" in result.stdout and "NEXT" not in result.stdout

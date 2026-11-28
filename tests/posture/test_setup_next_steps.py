"""The reminder `./setup.sh --with/--only posture` prints last: what setup cannot do for the user."""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from src.posture.home import PostureHome
from src.posture.setup import next_steps as module
from src.posture.setup.next_steps import Install, main, next_steps, render

REPO_ROOT = Path(__file__).resolve().parents[2]


def _cli(tmp_path: Path) -> Path:
    return tmp_path / "checkout" / ".venv" / "bin" / "crowdsentinel"


def _key(home: Path, name: str) -> Path:
    key = home / "ssh" / f"id_ed25519_{name}.pub"
    key.parent.mkdir(parents=True, exist_ok=True)
    key.write_text("ssh-ed25519 AAAA test\n")
    return key


def _default_home(tmp_path: Path) -> tuple[Path, Path]:
    user = tmp_path / "user"
    home = user / ".crowdsentinel" / "posture"
    home.mkdir(parents=True)
    return user, home


def test_a_fresh_install_lists_path_the_quickstart_wizard_and_the_scan_key(tmp_path):
    user, home = _default_home(tmp_path)
    key = _key(home, "scan-linux")
    install = Install(home=PostureHome(home), user_home=user, cli_path=_cli(tmp_path))
    text = render(next_steps(install, on_path=False))
    assert "Posture: what is left for you" in text
    assert f"source {_cli(tmp_path).parent / 'activate'}" in text
    assert "every host is refused" in text and "crowdsentinel posture quickstart" in text
    assert str(key) in text and "onboarding plan" in text and "Preparing targets" in text
    assert "crowdsentinel posture check-access all" in text
    assert [line[:5] for line in text.splitlines() if line[2:3].isdigit()] == ["  1. ", "  2. ", "  3. "]


def test_a_configured_home_only_lists_the_keys_in_commands_that_reach_it(configured_home, tmp_path):
    _key(configured_home, "scan-linux")
    _key(configured_home, "patch-linux")
    install = Install(home=PostureHome(configured_home), user_home=tmp_path / "user", cli_path=_cli(tmp_path))
    (step,) = next_steps(install, on_path=True)
    assert "scan-linux" in step and "patch-linux" in step
    assert f"CROWDSENTINEL_POSTURE_HOME={configured_home} crowdsentinel posture check-access all" in step


def test_an_expired_scope_is_still_outstanding(configured_home, tmp_path):
    install = Install(home=PostureHome(configured_home), user_home=tmp_path / "user", cli_path=_cli(tmp_path))
    later = datetime.now(timezone.utc) + timedelta(days=365)
    (step,) = next_steps(install, on_path=True, now=lambda: later)
    assert "expired" in step and "scope import FILE" in step and "quickstart" not in step


def test_a_missing_inventory_alone_points_at_posture_yaml_not_the_wizard(configured_home, tmp_path, write_yaml):
    write_yaml(configured_home / "config" / "posture.yaml", {"config_version": 1})
    install = Install(home=PostureHome(configured_home), user_home=tmp_path / "user", cli_path=_cli(tmp_path))
    (step,) = next_steps(install, on_path=True)
    assert step.startswith("No inventory configured.") and "inventory resolve all" in step
    assert "inventory.sources" in step
    assert "quickstart" not in step and "refused" not in step


def test_an_answers_file_install_is_read_from_its_own_home_and_fixed_in_the_answers(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("CROWDSENTINEL_POSTURE_HOME", raising=False)
    monkeypatch.delenv("CROWDSENTINEL_POSTURE_TENANT", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    home = tmp_path / "srv-ph"
    key = _key(home, "scan-linux")
    answers = tmp_path / "a.yaml"
    answers.write_text(yaml.safe_dump({"setup_version": 1, "posture": {"home": str(home)}}))
    assert main(["--cli", str(_cli(tmp_path)), "--non-interactive", "--answers", str(answers), "--diff"]) == 0
    out = capsys.readouterr().out
    assert str(key) in out and f"CROWDSENTINEL_POSTURE_HOME={home} crowdsentinel posture" in out
    assert f"posture.scope_file and posture.inventory_sources in {answers}" in out
    assert f"setup.sh --only posture --answers {answers}" in out and "quickstart" not in out
    assert "No scope imported, so every host is refused. No inventory configured." in out
    assert "posture scope import" not in out  # the fix for an answers-file install is the answers file


def test_system_mode_and_stdin_answers_print_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("CROWDSENTINEL_POSTURE_HOME", raising=False)
    monkeypatch.delenv("CROWDSENTINEL_POSTURE_TENANT", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    assert main(["--cli", str(_cli(tmp_path)), "--mode", "system"]) == 0
    assert main(["--cli", str(_cli(tmp_path)), "--answers", "-"]) == 0
    assert capsys.readouterr() == ("", "")


def test_a_tenant_home_under_the_default_names_its_tenant(tmp_path):
    user, base = _default_home(tmp_path)
    home = base / "tenants" / "blue"
    _key(home, "scan-linux")
    install = Install(home=PostureHome(home), user_home=user, cli_path=_cli(tmp_path))
    text = render(next_steps(install, on_path=True))
    assert "crowdsentinel posture --tenant blue quickstart" in text
    assert "crowdsentinel posture --tenant blue check-access all" in text


def test_main_only_trusts_the_same_cli_on_path(tmp_path, monkeypatch, capsys):
    user, _home = _default_home(tmp_path)
    monkeypatch.setenv("HOME", str(user))
    monkeypatch.delenv("CROWDSENTINEL_POSTURE_HOME", raising=False)
    monkeypatch.delenv("CROWDSENTINEL_POSTURE_TENANT", raising=False)
    cli = _cli(tmp_path)
    for path in (cli, tmp_path / "other" / "crowdsentinel"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\n")
        path.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path / "other"))  # a different crowdsentinel is a different install
    main(["--cli", str(cli)])
    assert "activate" in capsys.readouterr().out
    monkeypatch.setenv("PATH", str(cli.parent))
    main(["--cli", str(cli)])
    assert "activate" not in capsys.readouterr().out


def test_an_unexpected_error_is_one_line_and_exit_0(tmp_path, monkeypatch, capsys):
    def boom(*_args, **_kwargs):
        raise PermissionError("config: permission denied")

    monkeypatch.setattr(module, "next_steps", boom)
    assert main(["--cli", str(_cli(tmp_path))]) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "posture next steps unavailable: config: permission denied\n"


def test_setup_sh_runs_it_as_a_module(tmp_path):
    user, home = _default_home(tmp_path)
    _key(home, "scan-linux")
    env = {k: v for k, v in os.environ.items() if not k.startswith("CROWDSENTINEL_POSTURE_")}
    result = subprocess.run(
        [sys.executable, "-m", "src.posture.setup.next_steps", "--cli", str(_cli(tmp_path)), "--non-interactive"],
        capture_output=True, text=True, timeout=60, cwd=REPO_ROOT, env={**env, "HOME": str(user)},
    )  # fmt: skip
    assert result.returncode == 0, result.stderr
    assert "Posture: what is left for you" in result.stdout and "id_ed25519_scan-linux.pub" in result.stdout


def test_nothing_left_prints_nothing():
    assert render(()) == ""

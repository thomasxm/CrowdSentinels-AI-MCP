"""The reminder `./setup.sh --with/--only posture` prints last: what setup cannot do for the user."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.posture.home import PostureHome
from src.posture.setup.next_steps import main, next_steps, render


def _home(
    tmp_path: Path, *, scope: bool = False, inventory: str | None = None, keys: tuple[str, ...] = ()
) -> PostureHome:
    home = PostureHome(root=tmp_path / "ph")
    home.config_dir.mkdir(parents=True)
    if scope:
        home.scope_file.write_text("scope: imported\n")
    if inventory is not None:
        home.posture_file.write_text(inventory)
    for name in keys:
        key = home.root / "ssh" / f"id_ed25519_{name}.pub"
        key.parent.mkdir(exist_ok=True)
        key.write_text("ssh-ed25519 AAAA test\n")
    return home


def test_a_fresh_install_lists_path_scope_inventory_and_the_scan_key(tmp_path):
    home = _home(tmp_path, keys=("scan-linux",))
    cli = tmp_path / "checkout" / ".venv" / "bin" / "crowdsentinel"
    text = render(next_steps(home, cli_path=cli, on_path=False))
    assert "Posture: what is left for you" in text
    assert f"source {cli.parent / 'activate'}" in text
    assert "signed scope" in text and "inventory" in text and "every host is refused" in text
    assert "crowdsentinel posture quickstart" in text
    assert str(home.root / "ssh" / "id_ed25519_scan-linux.pub") in text
    assert "crowdsentinel posture check-access all" in text
    assert [line[:5] for line in text.splitlines() if line[2:3].isdigit()] == ["  1. ", "  2. ", "  3. "]


def test_a_configured_install_only_lists_the_keys_to_place(tmp_path):
    home = _home(
        tmp_path, scope=True, inventory="inventory:\n  sources: [/etc/hosts]\n", keys=("scan-linux", "patch-linux")
    )
    steps = next_steps(home, cli_path=tmp_path / "crowdsentinel", on_path=True)
    assert len(steps) == 1
    assert "scan-linux" in steps[0] and "patch-linux" in steps[0]
    assert "quickstart" not in steps[0] and "activate" not in steps[0]


def test_inventory_missing_alone_does_not_claim_hosts_are_refused(tmp_path):
    home = _home(tmp_path, scope=True)
    (step,) = next_steps(home, cli_path=tmp_path / "crowdsentinel", on_path=True)
    assert "inventory" in step and "quickstart" in step
    assert "refused" not in step and "signed scope" not in step


def test_an_unreadable_posture_yaml_points_at_doctor(tmp_path):
    home = _home(tmp_path, scope=True, inventory="inventory: 5\n")
    (step,) = next_steps(home, cli_path=tmp_path / "crowdsentinel", on_path=True)
    assert "posture.yaml" in step and "crowdsentinel posture doctor" in step


def test_main_reads_the_env_home_and_only_trusts_the_same_cli_on_path(tmp_path, monkeypatch, capsys):
    home = _home(tmp_path, keys=("scan-linux",))
    cli = tmp_path / "venv" / "bin" / "crowdsentinel"
    cli.parent.mkdir(parents=True)
    cli.write_text("#!/bin/sh\n")
    cli.chmod(0o755)
    other = tmp_path / "other"
    other.mkdir()
    (other / "crowdsentinel").write_text("#!/bin/sh\n")
    (other / "crowdsentinel").chmod(0o755)
    monkeypatch.setenv("CROWDSENTINEL_POSTURE_HOME", str(home.root))
    monkeypatch.delenv("CROWDSENTINEL_POSTURE_TENANT", raising=False)

    monkeypatch.setenv("PATH", str(other))  # a different crowdsentinel would run a different install
    assert main(["--cli", str(cli)]) == 0
    assert "activate" in capsys.readouterr().out

    monkeypatch.setenv("PATH", str(cli.parent))
    assert main(["--cli", str(cli)]) == 0
    out = capsys.readouterr().out
    assert "activate" not in out and "id_ed25519_scan-linux.pub" in out


def test_main_never_fails_setup_on_a_bad_tenant(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CROWDSENTINEL_POSTURE_HOME", str(tmp_path / "ph"))
    monkeypatch.setenv("CROWDSENTINEL_POSTURE_TENANT", "Bad Tenant!")
    assert main(["--cli", str(tmp_path / "crowdsentinel")]) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and "tenant" in captured.err


@pytest.mark.parametrize("steps", [()])
def test_nothing_left_prints_nothing(steps):
    assert render(steps) == ""


def test_a_tenant_home_names_its_tenant_in_every_command(tmp_path):
    home = PostureHome(root=tmp_path / "ph" / "tenants" / "blue")
    home.config_dir.mkdir(parents=True)
    key = home.root / "ssh" / "id_ed25519_scan-linux.pub"
    key.parent.mkdir()
    key.write_text("ssh-ed25519 AAAA test\n")
    text = render(next_steps(home, cli_path=tmp_path / "crowdsentinel", on_path=True))
    assert "crowdsentinel posture --tenant blue quickstart" in text
    assert "crowdsentinel posture --tenant blue check-access all" in text
    assert "crowdsentinel posture quickstart" not in text

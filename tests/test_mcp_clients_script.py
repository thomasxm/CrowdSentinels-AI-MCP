"""scripts/mcp-clients.sh: add or remove the CrowdSentinel and Posture MCP servers in Codex / Continue.

Runs the real script in a throwaway checkout and HOME: a stub `codex` records its calls, and the
Continue config is a real file, so the user's own configs are never touched.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
MODELS = {"name": "DeepSeek", "version": "1.0.0", "schema": "v1",
          "models": [{"name": "DeepSeek Chat", "provider": "deepseek", "model": "deepseek-chat"}]}  # fmt: skip
CODEX_STUB = """#!/bin/sh
echo "$*" >> "$CODEX_LOG"
if [ "$1 $2" = "mcp get" ]; then grep -qx "$3" "$CODEX_STATE" 2>/dev/null; exit $?; fi
if [ "$1 $2" = "mcp add" ]; then
  if [ "$3" = "${CODEX_FAIL_ADD:-}" ]; then exit 1; fi
  grep -vx "$3" "$CODEX_STATE" > "$CODEX_STATE.new" 2>/dev/null; echo "$3" >> "$CODEX_STATE.new"; mv "$CODEX_STATE.new" "$CODEX_STATE"
fi
if [ "$1 $2" = "mcp remove" ]; then grep -vx "$3" "$CODEX_STATE" > "$CODEX_STATE.new"; mv "$CODEX_STATE.new" "$CODEX_STATE"; fi
exit 0
"""


@pytest.fixture
def box(tmp_path: Path) -> dict[str, Path]:
    """A checkout with the script and stand-in server binaries, a HOME, and a stub codex on PATH."""
    checkout = tmp_path / "checkout"
    (checkout / "scripts").mkdir(parents=True)
    for name in ("mcp-clients.sh", "mcp_clients.py"):
        shutil.copy(REPO / "scripts" / name, checkout / "scripts" / name)
    venv_bin = checkout / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").write_text(f'#!/bin/sh\nexec {sys.executable} "$@"\n')  # keeps its venv
    (venv_bin / "python").chmod(0o755)
    for server in ("crowdsentinel-mcp-server", "crowdsentinel-posture-mcp-server"):
        (venv_bin / server).write_text("#!/bin/sh\n")
        (venv_bin / server).chmod(0o755)
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    (stubs / "codex").write_text(CODEX_STUB)
    (stubs / "codex").chmod(0o755)
    home = tmp_path / "home"
    (home / ".continue").mkdir(parents=True)
    return {"checkout": checkout, "home": home, "stubs": stubs, "log": tmp_path / "codex.log",
            "state": tmp_path / "codex.state"}  # fmt: skip


def _run(box: dict[str, Path], *args: str, env: dict[str, str] | None = None, codex: bool = True):
    keep = {k: v for k, v in os.environ.items() if not k.startswith(("ELASTICSEARCH_", "CROWDSENTINEL_POSTURE_"))}
    path = f"{box['stubs']}:/usr/bin:/bin" if codex else "/usr/bin:/bin"
    full = {**keep, "HOME": str(box["home"]), "PATH": path, "CODEX_LOG": str(box["log"]),
            "CODEX_STATE": str(box["state"]), **(env or {})}  # fmt: skip
    return subprocess.run(["bash", str(box["checkout"] / "scripts" / "mcp-clients.sh"), *args],
                          capture_output=True, text=True, timeout=60, env=full)  # fmt: skip


def _continue_config(box: dict[str, Path], data: dict | None = None) -> Path:
    path = box["home"] / ".continue" / "config.yaml"
    if data is not None:
        path.write_text(yaml.safe_dump(data, sort_keys=False))
        path.chmod(0o600)
    return path


ES = {
    "ELASTICSEARCH_HOSTS": "https://127.0.0.1:9",
    "ELASTICSEARCH_API_KEY": "s3cret-key",
    "VERIFY_CERTS": "true",
}  # pragma: allowlist secret


def test_add_to_codex_registers_both_servers_with_their_env(box):
    result = _run(box, "add", "codex", env=ES)
    assert result.returncode == 0, result.stdout + result.stderr
    calls = box["log"].read_text().splitlines()
    venv = box["checkout"] / ".venv" / "bin"
    posture_home = box["home"] / ".crowdsentinel" / "posture"
    assert (f"mcp add crowdsentinel-posture --env CROWDSENTINEL_POSTURE_HOME={posture_home} "
            f"-- {venv / 'crowdsentinel-posture-mcp-server'}") in calls  # fmt: skip
    ir = next(call for call in calls if call.startswith("mcp add crowdsentinel "))
    assert "--env ELASTICSEARCH_HOSTS=https://127.0.0.1:9" in ir and "--env ELASTICSEARCH_API_KEY=s3cret-key" in ir
    assert ir.endswith(f"-- {venv / 'crowdsentinel-mcp-server'}")
    assert "s3cret-key" not in result.stdout + result.stderr  # secrets are never printed


def test_add_is_idempotent_and_remove_takes_both_out_of_codex(box):
    _run(box, "add", "codex", env=ES)
    _run(box, "add", "codex", env=ES)
    assert sorted(box["state"].read_text().split()) == ["crowdsentinel", "crowdsentinel-posture"]
    result = _run(box, "remove", "codex")
    assert result.returncode == 0, result.stdout + result.stderr
    assert box["state"].read_text().split() == []


def test_without_elasticsearch_settings_only_posture_is_added(box):
    result = _run(box, "add", "codex")
    assert result.returncode == 0, result.stdout + result.stderr
    assert box["state"].read_text().split() == ["crowdsentinel-posture"]
    assert "ELASTICSEARCH_HOSTS" in result.stdout  # says why the IR server was skipped


def test_add_to_continue_keeps_the_users_config_and_backs_it_up(box):
    config = _continue_config(box, {**MODELS, "mcpServers": [{"name": "theirs", "command": "/bin/true"}]})
    result = _run(box, "add", "continue", env=ES)
    assert result.returncode == 0, result.stdout + result.stderr
    data = yaml.safe_load(config.read_text())
    assert data["models"] == MODELS["models"] and data["name"] == "DeepSeek"
    names = [server["name"] for server in data["mcpServers"]]
    assert names == ["theirs", "crowdsentinel", "crowdsentinel-posture"]
    ir = data["mcpServers"][1]
    assert ir["command"] == str(box["checkout"] / ".venv" / "bin" / "crowdsentinel-mcp-server")
    assert ir["env"]["ELASTICSEARCH_API_KEY"] == "s3cret-key"
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    backups = list(config.parent.glob("config.yaml.bak-*"))
    assert len(backups) == 1 and yaml.safe_load(backups[0].read_text())["mcpServers"] == [
        {"name": "theirs", "command": "/bin/true"}
    ]


def test_continue_add_twice_then_remove_leaves_only_the_users_servers(box):
    config = _continue_config(box, {**MODELS, "mcpServers": [{"name": "theirs", "command": "/bin/true"}]})
    _run(box, "add", "continue", env=ES)
    _run(box, "add", "continue", env=ES)
    assert [s["name"] for s in yaml.safe_load(config.read_text())["mcpServers"]].count("crowdsentinel") == 1
    result = _run(box, "remove", "continue")
    assert result.returncode == 0, result.stdout + result.stderr
    assert yaml.safe_load(config.read_text()) == {**MODELS, "mcpServers": [{"name": "theirs", "command": "/bin/true"}]}


def test_remove_drops_an_mcpservers_list_it_emptied(box):
    config = _continue_config(box, MODELS)
    _run(box, "add", "continue")
    _run(box, "remove", "continue")
    assert yaml.safe_load(config.read_text()) == MODELS


def test_both_does_codex_and_continue(box):
    config = _continue_config(box, MODELS)
    result = _run(box, "add", "both", env=ES)
    assert result.returncode == 0, result.stdout + result.stderr
    assert sorted(box["state"].read_text().split()) == ["crowdsentinel", "crowdsentinel-posture"]
    assert len(yaml.safe_load(config.read_text())["mcpServers"]) == 2
    _run(box, "remove", "both")
    assert box["state"].read_text().split() == [] and "mcpServers" not in yaml.safe_load(config.read_text())


def test_a_missing_client_fails_clearly_and_the_other_still_happens(box):
    config = _continue_config(box, MODELS)
    result = _run(box, "add", "both", codex=False)
    assert result.returncode == 1
    assert "codex not found" in result.stdout + result.stderr
    assert [s["name"] for s in yaml.safe_load(config.read_text())["mcpServers"]] == ["crowdsentinel-posture"]


def test_continue_without_a_config_says_how_to_make_one(box):
    result = _run(box, "add", "continue")
    assert result.returncode == 1 and "run `cn` once" in result.stdout + result.stderr
    assert not _continue_config(box).exists()


@pytest.mark.parametrize("args", [(), ("add",), ("add", "vscode"), ("purge", "codex"), ("add", "codex", "extra")])
def test_usage_errors_exit_2(box, args):
    result = _run(box, *args)
    assert result.returncode == 2 and "usage" in (result.stdout + result.stderr).lower()


def test_an_unreachable_elasticsearch_is_warned_about_but_still_added(box):
    result = _run(box, "add", "codex", env=ES)  # nothing listens on 127.0.0.1:9
    assert result.returncode == 0, result.stdout + result.stderr
    assert "not reachable" in result.stdout and "cn -p" in result.stdout
    assert sorted(box["state"].read_text().split()) == ["crowdsentinel", "crowdsentinel-posture"]


def test_a_reachable_elasticsearch_gets_no_warning(box):
    import socket

    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        result = _run(box, "add", "codex", env={**ES, "ELASTICSEARCH_HOSTS": f"https://127.0.0.1:{port}"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert "not reachable" not in result.stdout


def _load_module(box, monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location("mcp_clients_copy", box["checkout"] / "scripts" / "mcp_clients.py")
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)  # dataclasses look their module up here
    spec.loader.exec_module(module)
    return module


def test_a_codex_timeout_names_the_step_but_never_the_secrets(box, monkeypatch, capsys):
    (box["stubs"] / "codex").write_text("#!/bin/sh\nsleep 5\n")
    module = _load_module(box, monkeypatch)
    monkeypatch.setattr(module, "CODEX_TIMEOUT", 1)
    monkeypatch.setenv("PATH", f"{box['stubs']}:/usr/bin:/bin")
    monkeypatch.setenv("HOME", str(box["home"]))
    for key, value in {**ES, "ELASTICSEARCH_PASSWORD": "hunter2"}.items():  # pragma: allowlist secret
        monkeypatch.setenv(key, value)
    assert module.main(["add", "codex"]) == 1
    captured = capsys.readouterr()
    assert "timed out after 1s" in captured.err
    assert "s3cret-key" not in captured.out + captured.err and "hunter2" not in captured.out + captured.err


def test_credentials_in_the_elasticsearch_url_are_never_printed(box):
    result = _run(box, "add", "codex", env={**ES, "ELASTICSEARCH_HOSTS": "https://elastic:changeme@127.0.0.1:9"})
    assert "127.0.0.1:9 is not reachable" in result.stdout
    assert "changeme" not in result.stdout + result.stderr


def test_a_failed_codex_add_keeps_the_previous_entries(box):
    _run(box, "add", "codex", env=ES)
    result = _run(box, "add", "codex", env={**ES, "CODEX_FAIL_ADD": "crowdsentinel"})
    assert result.returncode == 1
    assert "`codex mcp add crowdsentinel` failed" in result.stderr and "(added crowdsentinel-posture)" in result.stderr
    assert sorted(box["state"].read_text().split()) == ["crowdsentinel", "crowdsentinel-posture"]
    assert not any(line.startswith("mcp remove") for line in box["log"].read_text().splitlines())


def test_a_symlinked_continue_config_stays_a_symlink(box, tmp_path):
    real = tmp_path / "dotfiles" / "continue.yaml"
    real.parent.mkdir()
    real.write_text(yaml.safe_dump(MODELS, sort_keys=False))
    real.chmod(0o600)
    link = _continue_config(box)
    link.symlink_to(real)
    result = _run(box, "add", "continue")
    assert result.returncode == 0, result.stdout + result.stderr
    assert link.is_symlink() and link.resolve() == real
    assert [s["name"] for s in yaml.safe_load(real.read_text())["mcpServers"]] == ["crowdsentinel-posture"]
    assert len(list(real.parent.glob("continue.yaml.bak-*"))) == 1


def test_invalid_yaml_names_the_line_but_not_its_content(box):
    config = _continue_config(box)
    config.write_text('name: x\nmodels:\n  - name: m\n    apiKey: "sk-live-ABC123\n')
    result = _run(box, "add", "continue")
    assert result.returncode == 1 and "is not valid YAML (line" in result.stderr
    assert "sk-live" not in result.stdout + result.stderr


def test_remove_with_nothing_of_ours_leaves_the_file_untouched(box):
    config = _continue_config(box)
    text = "# my config\nname: x\nmcpServers: []  # none yet\n"
    config.write_text(text)
    result = _run(box, "remove", "continue")
    assert result.returncode == 0 and "nothing to remove" in result.stdout
    assert config.read_text() == text and not list(config.parent.glob("config.yaml.bak-*"))


def test_a_trailing_comment_is_reported_as_not_kept(box):
    config = _continue_config(box)
    config.write_text("name: x\nmodels: []  # TODO add one\n")
    result = _run(box, "add", "continue")
    assert result.returncode == 0 and "comments and formatting were not kept" in result.stdout

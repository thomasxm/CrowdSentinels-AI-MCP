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
if [ "$1 $2" = "mcp add" ]; then echo "$3" >> "$CODEX_STATE"; fi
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


ES = {"ELASTICSEARCH_HOSTS": "https://127.0.0.1:9", "ELASTICSEARCH_API_KEY": "s3cret-key", "VERIFY_CERTS": "true"}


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

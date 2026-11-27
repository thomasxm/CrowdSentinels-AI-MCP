"""The stdio posture server logs like any MCP stdio server: to stderr and its log file.

Claude Code starts `crowdsentinel-posture-mcp-server` as a child that shares Claude's terminal.
Log lines written to /dev/tty appeared on top of Claude's screen, and with no terminal they went
to fd 1, ahead of the JSON-RPC reply. These tests start the real server as a client would, with
and without a controlling terminal, run a tool call, and check every byte it emits: JSON-RPC on
stdout, plain log lines on stderr, nothing on the terminal.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.suite.mcp_stdio import non_json_lines, reply, run_session, server_env, tool_call

from src.logging_config import LOG_FILE_ENV

linux_only = pytest.mark.skipif(sys.platform != "linux", reason="controlling-terminal setup is Linux-specific")

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL_CALL_ID = 2
STARTUP = "Starting crowdsentinel-posture-mcp-server"


@pytest.mark.parametrize(("argv", "terminal"), [([], False), (["--transport", "streamable-http"], True)])
def test_only_http_asks_for_terminal_logging(posture_home, monkeypatch, argv, terminal):
    import src.posture.server as posture_server

    monkeypatch.setenv(LOG_FILE_ENV, "unset-by-main")  # main() sets it; restored after the test
    calls: list[dict] = []
    monkeypatch.setattr(posture_server, "configure_logging", lambda name, **kwargs: calls.append(kwargs))
    monkeypatch.setattr(posture_server, "build_server", lambda ctx: SimpleNamespace(run=lambda **kwargs: None))
    monkeypatch.setattr(posture_server, "_run_http", lambda mcp, home, args: None)

    posture_server.main(argv)
    assert calls == [{"terminal": terminal}]


@linux_only
@pytest.mark.parametrize("with_terminal", [True, False], ids=["with-terminal", "no-terminal"])
def test_stdio_server_logs_to_stderr_only(tmp_path, with_terminal):
    home = tmp_path / "home"
    session = run_session(
        [sys.executable, "-m", "src.posture.entry"],
        cwd=REPO_ROOT,
        env=server_env(CROWDSENTINEL_POSTURE_HOME=str(home), PYTHONPATH=str(REPO_ROOT)),
        requests=[tool_call(TOOL_CALL_ID, "posture_scope_summary")],
        with_terminal=with_terminal,
    )

    assert session.terminal_bytes == b"", f"wrote to the client's terminal: {session.terminal_bytes[:300]!r}"
    assert non_json_lines(session.stdout_lines) == [], "non-JSON text in the JSON-RPC stream"
    assert reply(session.stdout_lines, TOOL_CALL_ID) is not None, "no reply to the tool call"
    assert session.stderr.count(STARTUP) == 1, "log lines go to stderr once, as for any MCP stdio server"
    assert STARTUP in (home / "logs" / "mcp-server.log").read_text(encoding="utf-8")

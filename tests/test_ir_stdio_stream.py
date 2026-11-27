"""The stdio IR server logs like any MCP stdio server, during tool calls too.

Each tool call used to write `>>> CALL` / `<<< DONE` lines straight to fd 1, between the JSON-RPC
replies; a concurrent call could split a large reply in two. This test starts the real server as
a client would (with and without a controlling terminal), runs a tool that needs no
Elasticsearch, and checks every byte it emits: JSON-RPC on stdout, plain log lines on stderr,
nothing on the terminal. The search client skips its connection check so the server starts
without a cluster.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from tests.suite.mcp_stdio import non_json_lines, reply, run_session, server_env, tool_call

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="controlling-terminal setup is Linux-specific")

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOL = "get_kill_chain_overview"
TOOL_CALL_ID = 2
LAUNCH = (
    "import src.server as ir\n"
    "from src.clients import create_search_client\n"
    "ir.create_search_client = lambda engine: create_search_client(engine, verify_connection=False)\n"
    "ir.run_search_server('elasticsearch', 'stdio', '127.0.0.1', 8000, '/mcp/')\n"
)


@pytest.mark.parametrize("with_terminal", [True, False], ids=["with-terminal", "no-terminal"])
def test_stdio_ir_server_logs_to_stderr_only(tmp_path, with_terminal):
    log_file = tmp_path / "ir.log"
    session = run_session(
        [sys.executable, "-c", LAUNCH],
        cwd=REPO_ROOT,
        env=server_env(CROWDSENTINEL_LOG_FILE=str(log_file), PYTHONPATH=str(REPO_ROOT)),
        requests=[tool_call(TOOL_CALL_ID, TOOL)],
        with_terminal=with_terminal,
    )

    assert session.terminal_bytes == b"", f"wrote to the client's terminal: {session.terminal_bytes[:300]!r}"
    assert non_json_lines(session.stdout_lines) == [], "non-JSON text in the JSON-RPC stream"
    assert "result" in reply(session.stdout_lines, TOOL_CALL_ID), f"no result for {TOOL}"
    for line in (f">>> CALL: {TOOL}", f"<<< DONE: {TOOL}"):
        assert session.stderr.count(line) == 1, f"{line!r} once on stderr"
        assert line in log_file.read_text(encoding="utf-8"), f"{line!r} in the log file"

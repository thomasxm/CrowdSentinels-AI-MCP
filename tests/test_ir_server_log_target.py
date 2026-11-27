"""The IR server asks for terminal logging only on its HTTP transports.

Over stdio its stdout is the JSON-RPC channel and its terminal is the MCP client's screen, so
`configure_logging` must be told to keep to stderr and the log file.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import src.server as ir_server

REPO_ROOT = Path(__file__).resolve().parents[1]
START_TIMEOUT_S = 120


def test_a_bad_argument_is_reported_on_stderr():
    result = subprocess.run(
        [sys.executable, "-m", "src.server"],
        cwd=REPO_ROOT,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(REPO_ROOT), "HOME": str(Path.home())},
        capture_output=True,
        text=True,
        timeout=START_TIMEOUT_S,
    )
    assert result.returncode == 1
    assert result.stdout == ""
    assert "First argument must be" in result.stderr


class _StopAfterLogging(Exception):
    """Raised by the stubbed search client so `__init__` stops once logging is set up."""


@pytest.fixture
def logging_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    calls: list[dict] = []
    monkeypatch.setattr(ir_server, "configure_logging", lambda name, **kwargs: calls.append(kwargs))

    def no_search_client(engine_type):
        raise _StopAfterLogging

    monkeypatch.setattr(ir_server, "create_search_client", no_search_client)
    return calls


@pytest.mark.parametrize(("kwargs", "terminal"), [({}, False), ({"terminal": True}, True)])
def test_server_passes_the_terminal_choice_to_logging(logging_calls, kwargs, terminal):
    with pytest.raises(_StopAfterLogging):
        ir_server.SearchMCPServer(engine_type="elasticsearch", **kwargs)
    assert logging_calls == [{"terminal": terminal}]


@pytest.mark.parametrize(("transport", "terminal"), [("stdio", False), ("streamable-http", True), ("sse", True)])
def test_only_http_transports_log_to_the_terminal(monkeypatch, transport, terminal):
    built: list[dict] = []

    class FakeServer:
        def __init__(self, engine_type, **kwargs):
            built.append(kwargs)
            self.name = "fake"
            self.logger = SimpleNamespace(info=lambda *args, **kw: None)
            self.mcp = SimpleNamespace(run=lambda **kw: None)

    monkeypatch.setattr(ir_server, "SearchMCPServer", FakeServer)
    ir_server.run_search_server("elasticsearch", transport, "127.0.0.1", 8000, "/mcp")
    assert built == [{"terminal": terminal}]

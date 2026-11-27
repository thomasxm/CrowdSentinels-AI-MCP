"""Where `configure_logging` sends log lines, per transport.

stdio (the default): the log file and stderr, as any MCP stdio server logs. The client that
started the server captures stderr; it owns stdout as the JSON-RPC channel and shares its own
terminal with the server, so a write to fd 1 lands in the protocol stream and a write to /dev/tty
paints over the client's screen. Neither may happen.

HTTP (`terminal=True`): the log file and the terminal the person started the server in.
"""

from __future__ import annotations

import io
import logging
import re
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from src import logging_config
from src.clients.exceptions import _log_tool_call
from src.logging_config import DirectStdoutHandler, TTYHandler, configure_logging

ANSI_CODE = re.compile(r"\x1b\[[0-9;]*m")
TOOL = "get_kill_chain_overview"


@pytest.fixture
def log_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "server.log"
    monkeypatch.setenv(logging_config.LOG_FILE_ENV, str(path))
    return path


@pytest.fixture
def tty_opens(monkeypatch: pytest.MonkeyPatch) -> list[io.StringIO]:
    """Stand in for /dev/tty; records each time the code opens the terminal."""
    opened: list[io.StringIO] = []

    def fake_tty() -> io.StringIO:
        stream = io.StringIO()
        opened.append(stream)
        return stream

    monkeypatch.setattr(logging_config, "_get_tty_stream", fake_tty)
    return opened


def _reset(name: str) -> None:
    for handler in logging.getLogger(name).handlers:
        handler.close()
    logging.getLogger(name).handlers.clear()


@pytest.fixture
def logger_name(request: pytest.FixtureRequest) -> Iterator[str]:
    name = f"cs-logging-test.{request.node.name}"
    yield name
    _reset(name)


@pytest.fixture
def ir_logger() -> Iterator[str]:
    """The IR server's logger, which the tool-call log lines propagate to."""
    yield "crowdsentinel"
    _reset("crowdsentinel")


def _flush(logger: logging.Logger) -> None:
    for handler in logger.handlers:
        handler.flush()


def test_stdio_logs_to_the_file_and_stderr(log_file, tty_opens, logger_name, capfd):
    logger = configure_logging(logger_name)
    logger.info("startup line")
    _flush(logger)

    assert tty_opens == [], "a stdio server must not open the client's terminal"
    assert [type(handler) for handler in logger.handlers] == [logging.FileHandler, logging.StreamHandler]
    assert logger.handlers[1].stream is sys.stderr
    captured = capfd.readouterr()
    assert captured.out == "", "a stdio server must not write logs into the JSON-RPC stream"
    assert "startup line" in captured.err
    assert ANSI_CODE.search(captured.err) is None, "stderr lines are plain text, for the client's log"
    assert "startup line" in log_file.read_text(encoding="utf-8")


def test_stdio_logs_each_tool_call_once_on_stderr(log_file, tty_opens, ir_logger, capfd):
    logger = configure_logging(ir_logger)
    _log_tool_call(TOOL, {})
    _flush(logger)

    captured = capfd.readouterr()
    assert captured.out == ""
    assert captured.err.count(f">>> CALL: {TOOL}") == 1
    assert f">>> CALL: {TOOL}" in log_file.read_text(encoding="utf-8")


def test_terminal_logging_uses_the_tty_when_there_is_one(log_file, tty_opens, logger_name, capfd):
    logger = configure_logging(logger_name, terminal=True)
    logger.info("visible line")
    _flush(logger)

    assert len(tty_opens) == 1
    assert any(isinstance(handler, TTYHandler) for handler in logger.handlers)
    assert "visible line" in tty_opens[0].getvalue()
    captured = capfd.readouterr()
    assert captured.out == ""
    assert "visible line" not in captured.err, "HTTP mode shows each line once, in the terminal"
    assert "visible line" in log_file.read_text(encoding="utf-8")


def test_http_terminal_shows_each_tool_call_once(log_file, tty_opens, ir_logger, capfd):
    logger = configure_logging(ir_logger, terminal=True)
    _log_tool_call(TOOL, {})
    _flush(logger)

    shown = ANSI_CODE.sub("", tty_opens[0].getvalue())
    assert shown.count(f">>> CALL: {TOOL}") == 1
    captured = capfd.readouterr()
    assert captured.out == ""
    assert f">>> CALL: {TOOL}" not in captured.err


def test_terminal_logging_falls_back_to_stdout_without_a_tty(log_file, monkeypatch, logger_name, capfd):
    monkeypatch.setattr(logging_config, "_get_tty_stream", lambda: None)
    logger = configure_logging(logger_name, terminal=True)
    logger.info("http line")
    _flush(logger)

    assert any(isinstance(handler, DirectStdoutHandler) for handler in logger.handlers)
    assert "http line" in capfd.readouterr().out

"""Raw MCP-over-stdio client for tests that check every byte a server emits.

A stdio server's stdout is the JSON-RPC channel, and its controlling terminal is the MCP client's
own screen (Claude Code starts servers that share its terminal). `run_session` starts a server the
way a client does, optionally with a pty as its controlling terminal, holds one conversation
(`initialize`, then each request in turn) and returns every stdout line, the stderr log, and every
byte that reached the terminal. Linux only: the controlling-terminal setup relies on Linux
semantics.
"""

from __future__ import annotations

import json
import os
import select
import subprocess
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPLY_TIMEOUT_S = 60
EXIT_TIMEOUT_S = 30
READ_CHUNK = 65536
STDERR_TAIL = 2000
PROTOCOL_VERSION = "2025-06-18"
INITIALIZE_ID = 1
# Settings a developer may have exported that move or filter the logs the tests read.
DEVELOPER_ENV = (
    "CROWDSENTINEL_LOG_FILE",
    "CROWDSENTINEL_LOG_LEVEL",
    "CROWDSENTINEL_LOG_TO_TTY",
    "CROWDSENTINEL_POSTURE_LOG_FILE",
    "CROWDSENTINEL_POSTURE_TENANT",
)


@dataclass(frozen=True)
class StdioSession:
    stdout_lines: tuple[str, ...]
    terminal_bytes: bytes
    stderr: str


def server_env(**overrides: str) -> dict[str, str]:
    """This process's environment without `DEVELOPER_ENV`, plus `overrides`."""
    return {**{k: v for k, v in os.environ.items() if k not in DEVELOPER_ENV}, **overrides}


def tool_call(request_id: int, name: str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": dict(arguments or {})},
    }


def _script(requests: Sequence[Mapping[str, Any]]) -> Iterator[tuple[Mapping[str, Any], int | None]]:
    """Each message to send, with the id whose reply to wait for (None for a notification)."""
    client = {"name": "stdio-test", "version": "0"}
    params = {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": client}
    yield {"jsonrpc": "2.0", "id": INITIALIZE_ID, "method": "initialize", "params": params}, INITIALIZE_ID
    yield {"jsonrpc": "2.0", "method": "notifications/initialized"}, None
    for request in requests:
        yield request, request["id"]


def _start(argv: Sequence[str], cwd: Path, env: Mapping[str, str], terminal: str | None) -> subprocess.Popen:
    def take_terminal() -> None:
        if terminal is not None:
            os.open(terminal, os.O_RDWR)  # a session leader's first terminal open makes it the controlling tty

    return subprocess.Popen(
        list(argv),
        cwd=cwd,
        env=dict(env),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        preexec_fn=take_terminal,  # noqa: PLW1509 - tests start servers from one thread
    )


def reply(lines: Sequence[str], request_id: int) -> dict[str, Any] | None:
    for line in lines:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if isinstance(message, dict) and message.get("id") == request_id:
            return message
    return None


def non_json_lines(lines: Sequence[str]) -> list[str]:
    bad = []
    for line in lines:
        try:
            json.loads(line)
        except ValueError:
            bad.append(line)
    return bad


def _lines(data: bytes) -> list[str]:
    return data.decode("utf-8", "replace").splitlines()


def _failure(process: subprocess.Popen, what: str, stderr: bytes) -> AssertionError:
    state = "still running" if process.poll() is None else f"exited {process.returncode}"
    tail = stderr.decode("utf-8", "replace")[-STDERR_TAIL:]
    return AssertionError(f"{what} (server {state}); its stderr ends:\n{tail}")


def _read_until_reply(process: subprocess.Popen, request_id: int, buffers: Mapping[int, bytearray]) -> None:
    """Read every stream (stdout, stderr, the terminal) so none fills, until the reply arrives."""
    live = dict(buffers)
    stdout = buffers[process.stdout.fileno()]
    deadline = time.monotonic() + REPLY_TIMEOUT_S
    while live and reply(_lines(bytes(stdout)), request_id) is None and time.monotonic() < deadline:
        ready, _, _ = select.select(list(live), [], [], 1)
        for fd in ready:
            try:
                chunk = os.read(fd, READ_CHUNK)
            except OSError:
                chunk = b""
            if chunk:
                live[fd].extend(chunk)
            else:
                del live[fd]
    if reply(_lines(bytes(stdout)), request_id) is None:
        raise _failure(process, f"no reply to request {request_id}", bytes(buffers[process.stderr.fileno()]))


def _send(process: subprocess.Popen, message: Mapping[str, Any], stderr: bytearray) -> None:
    try:
        process.stdin.write((json.dumps(message) + "\n").encode())
        process.stdin.flush()
    except BrokenPipeError:
        process.wait(timeout=EXIT_TIMEOUT_S)
        raise _failure(process, "the server stopped reading", bytes(stderr) + process.stderr.read()) from None


def _converse(
    process: subprocess.Popen, requests: Sequence[Mapping[str, Any]], terminal: int | None
) -> tuple[bytes, bytes, bytes]:
    out, err, shown = bytearray(), bytearray(), bytearray()
    buffers = {process.stdout.fileno(): out, process.stderr.fileno(): err}
    if terminal is not None:
        buffers[terminal] = shown
    for message, request_id in _script(requests):
        _send(process, message, err)
        if request_id is not None:
            _read_until_reply(process, request_id, buffers)
    try:
        rest_out, rest_err = process.communicate(timeout=EXIT_TIMEOUT_S)  # closes stdin: the server sees EOF
    except subprocess.TimeoutExpired:
        process.kill()
        _, rest_err = process.communicate()  # what the timed-out call had already read
        what = f"no exit within {EXIT_TIMEOUT_S}s of stdin closing, so killed"
        raise _failure(process, what, bytes(err) + rest_err) from None
    return bytes(out) + rest_out, bytes(err) + rest_err, bytes(shown)


def _drain(master: int) -> bytes:
    os.set_blocking(master, False)
    leaked = bytearray()
    while True:
        try:
            chunk = os.read(master, READ_CHUNK)
        except OSError:  # BlockingIOError: nothing left; EIO: the terminal's last user is gone
            return bytes(leaked)
        if not chunk:
            return bytes(leaked)
        leaked.extend(chunk)


def run_session(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    requests: Sequence[Mapping[str, Any]] = (),
    with_terminal: bool,
) -> StdioSession:
    """Run one client conversation with the server; the server is always killed afterwards."""
    master, slave = os.openpty() if with_terminal else (None, None)
    try:
        process = _start(argv, cwd, env, os.ttyname(slave) if slave is not None else None)
        try:
            stdout, stderr, shown = _converse(process, requests, master)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        leaked = shown + (_drain(master) if master is not None else b"")
    finally:
        for fd in (slave, master):
            if fd is not None:
                os.close(fd)
    return StdioSession(tuple(_lines(stdout)), leaked, stderr.decode("utf-8", "replace"))

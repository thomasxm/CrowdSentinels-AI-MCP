"""`crowdsentinel watch` and `crowdsentinel posture watch`: every MCP tool call, live.

Both servers log each tool call as a pair of lines (src/toolcalls.py):

    2026-12-08 21:19:08 | INFO | crowdsentinel-posture.toolcalls | >>> tool=posture_runs caller=- args={...}
    2026-12-08 21:19:08 | INFO | crowdsentinel-posture.toolcalls | <<< tool=posture_runs status=ok elapsed_ms=64 ...

This follows a server's log the way `tail -F log | grep tool=` does (as scripts/posture-mcp.sh watch
does for posture): the last few calls first, then each new one as it is written, through the file
being created later, truncated or rotated. Only those call lines are shown: not the per-request
"MCP exchange" lines or the client-side ">>> CALL:" lines. Colour, as in posture-mcp.sh, only on a
terminal and without NO_COLOR. Standard library only.
"""

from __future__ import annotations

import os
import re
import sys
import time
from collections import deque
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import TextIO

DEFAULT_LAST = 20
POLL_SECONDS = 0.5

CALL = re.compile(r"(?:>>>|<<<) tool=")
_OFF, _BOLD, _DIM, _RED, _GREEN, _CYAN = "\x1b[0m", "\x1b[1m", "\x1b[2m", "\x1b[31m", "\x1b[32m", "\x1b[36m"
_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2} [0-9:]{8})")
_CALLED = re.compile(r">>> tool=(\w+)")
_OK = re.compile(r"<<< tool=(\w+) status=ok")
_ERROR = re.compile(r"<<< tool=(\w+) status=error(.*)$")


def add_arguments(parser, default_log: str) -> None:
    """--last and --log, for both `watch` commands."""
    parser.add_argument("--last", type=int, default=DEFAULT_LAST, metavar="N",
                        help=f"show the last N calls already logged first (default {DEFAULT_LAST}; 0: none)")  # fmt: skip
    parser.add_argument("--log", type=Path, metavar="PATH", help=f"the log to follow (default: {default_log})")


def is_tool_call(line: str) -> bool:
    """True for a `>>> tool=` (call) or `<<< tool=` (result) line."""
    return CALL.search(line) is not None


def paint(line: str) -> str:
    """The line in colour: the time dim, a call cyan, an ok result green, an error red, the tool bold."""
    line = _TIME.sub(f"{_DIM}\\1{_OFF}", line)
    line = _CALLED.sub(f"{_CYAN}>>>{_OFF} tool={_BOLD}\\1{_OFF}", line)
    line = _OK.sub(f"{_GREEN}<<<{_OFF} tool={_BOLD}\\1{_OFF} {_GREEN}status=ok{_OFF}", line)
    return _ERROR.sub(f"{_RED}<<<{_OFF} tool={_BOLD}\\1{_OFF} {_RED}status=error\\2{_OFF}", line)


def wants_colour(stream: TextIO, env: dict[str, str] | os._Environ[str]) -> bool:
    """Colour only on a terminal, and never with NO_COLOR set."""
    return stream.isatty() and not env.get("NO_COLOR")


def last_calls(path: Path, count: int) -> list[str]:
    """The last `count` tool-call lines already in the log (none when it does not exist yet)."""
    if count <= 0:
        return []
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            return list(deque((ln.rstrip("\n") for ln in handle if is_tool_call(ln)), maxlen=count))
    except FileNotFoundError:
        return []


def new_lines(
    path: Path, start_at_end: bool, stop: Callable[[], bool], sleep: Callable[[float], None] = time.sleep
) -> Iterator[str]:
    """Each complete line appended to `path` from now on, until `stop()` says so.

    Waits for the file when it does not exist yet; reads a file that is replaced (rotated) or cut
    short (truncated) again from its start. A line still being written is held back until its end.
    """
    handle, inode, position = None, None, 0
    pending = ""
    try:
        while not stop():
            if handle is None:
                try:
                    handle = path.open(encoding="utf-8", errors="replace")
                except FileNotFoundError:
                    sleep(POLL_SECONDS)
                    continue
                inode = os.fstat(handle.fileno()).st_ino
                if start_at_end:
                    handle.seek(0, os.SEEK_END)
                start_at_end = False  # a file that appears or replaces this one is read from its start
                position, pending = handle.tell(), ""
            chunk = handle.readline()
            if chunk:
                position = handle.tell()
                pending += chunk
                if pending.endswith("\n"):
                    yield pending.rstrip("\n")
                    pending = ""
                continue
            try:
                now = os.stat(path)
            except FileNotFoundError:
                now = None
            if now is None or now.st_ino != inode or now.st_size < position:
                handle.close()  # rotated, removed or truncated: start again with the file at `path`
                handle = None
                continue
            sleep(POLL_SECONDS)
    finally:
        if handle is not None:
            handle.close()


def follow(
    path: Path,
    out: TextIO,
    colour: bool,
    last: int = DEFAULT_LAST,
    stop: Callable[[], bool] = lambda: False,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Write the last `last` tool calls, then every new one as the server logs it."""

    def show(line: str) -> None:
        out.write((paint(line) if colour else line) + "\n")
        out.flush()

    for line in last_calls(path, last):
        show(line)
    for line in new_lines(path, start_at_end=path.exists(), stop=stop, sleep=sleep):
        if is_tool_call(line):
            show(line)


def run(path: Path, server: str, last: int = DEFAULT_LAST) -> int:
    """`crowdsentinel [posture] watch`: follow `path` until Ctrl+C (the CLI then exits 130)."""
    try:
        os.set_blocking(sys.stdout.fileno(), True)  # a terminal left non-blocking would fail a write
    except (AttributeError, OSError, ValueError):
        pass
    print(f"every {server} MCP tool call on this machine, live; Ctrl+C stops watching", file=sys.stderr)
    print(f"log: {path}{'' if path.exists() else ' (not there yet: waiting for the server to start)'}", file=sys.stderr)
    try:
        follow(path, sys.stdout, wants_colour(sys.stdout, os.environ), last=last)
    except KeyboardInterrupt:
        return 0
    except BrokenPipeError:  # whatever read us (head, a closed pager) stopped reading
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    return 0

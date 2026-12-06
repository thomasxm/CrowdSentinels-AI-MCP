"""The optional tools of an install: what each one does, whether it is installed, and how to add it.

`crowdsentinel setup` offers each one that is missing (asked only at a terminal, default no) and
`crowdsentinel doctor` lists them, so a user learns they exist without reading the docs. A source
checkout is pointed at ./setup.sh, which asks the same questions and installs from uv.lock.

IR code: this module never imports posture (tests/posture/test_boundaries.py).
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import os
import shlex
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DIST = "crowdsentinel-mcp-server"
_SOURCE_TREE = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Tool:
    extra: str
    name: str
    what: str
    modules: tuple[str, ...]  # all importable once the extra is installed
    min_python: tuple[int, int] = (3, 10)


# The threat-hunting server's own add-ons first, then posture, the second server (set up after it).
TOOLS = (
    Tool(
        "velociraptor",
        "Velociraptor",
        "25 live endpoint-forensics tools (needs a Velociraptor server)",
        ("pyvelociraptor",),
    ),  # fmt: skip
    # fmt: skip
    Tool(
        "posture",
        "Security posture",
        "finds missing updates, weak configuration and Active Directory exposures on hosts you put in "
        "scope, and fixes them once a person approves (its own CLI and MCP server)",
        ("ansible_runner", "pypsrp"),
        (3, 11),
    ),
)


def installed(tool: Tool) -> bool:
    return all(importlib.util.find_spec(module) is not None for module in tool.modules)


def supported(tool: Tool) -> bool:
    return sys.version_info[:2] >= tool.min_python


def from_source() -> bool:
    """Running from a source checkout (setup.sh's uv.lock), not an installed package."""
    return (_SOURCE_TREE / "pyproject.toml").is_file() and (_SOURCE_TREE / "setup.sh").is_file()


def _version() -> str | None:
    try:
        return importlib.metadata.version(DIST)
    except importlib.metadata.PackageNotFoundError:
        return None


def install_command(tool: Tool) -> list[str]:
    """The command that adds `tool` to this Python at the installed version: pip when this
    environment has it, else uv (a uv-made environment has no pip); [] when neither is there."""
    version = _version()
    spec = f"{DIST}[{tool.extra}]" + (f"=={version}" if version else "")
    if importlib.util.find_spec("pip") is not None:
        return [sys.executable, "-m", "pip", "install", spec]
    if uv := shutil.which("uv"):
        return [uv, "pip", "install", "--python", sys.executable, spec]
    return []


def how_to_add(tool: Tool) -> str:
    """One line a person can run to add `tool`."""
    if from_source():
        return f"./setup.sh (it asks), or: uv sync --inexact --extra {tool.extra}"
    command = install_command(tool)
    return shlex.join(command) if command else f"pip install '{DIST}[{tool.extra}]'"


def status() -> list[dict[str, Any]]:
    """Each optional tool for `doctor`: installed or not, and how to add it."""
    found = []
    for tool in TOOLS:
        row: dict[str, Any] = {"tool": tool.extra, "name": tool.name, "installed": installed(tool)}
        if row["installed"] and tool.extra == "velociraptor":
            from src.clients import velociraptor_setup

            server = velociraptor_setup.status()
            row["server"] = server.get("api") if server["configured"] else (server.get("error") or server.get("how"))
        if not row["installed"]:
            row["add"] = (
                how_to_add(tool) if supported(tool) else f"needs Python {'.'.join(map(str, tool.min_python))} or newer"
            )
        found.append(row)
    return found


def posture_set_up() -> bool:
    """Whether posture has a config here (user mode: $CROWDSENTINEL_POSTURE_HOME or ~/.crowdsentinel/posture)."""
    home = Path(os.environ.get("CROWDSENTINEL_POSTURE_HOME") or Path.home() / ".crowdsentinel" / "posture")
    return (home / "config" / "posture.yaml").is_file()


def ask(question: str) -> bool:
    try:
        return input(f"{question} [y/N]: ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _run(command: list[str]) -> int:
    print(f"  $ {shlex.join(command)}", flush=True)
    return subprocess.run(command, check=False).returncode  # noqa: S603 - a fixed installer command


def _cli() -> list[str]:
    script = Path(sys.executable).parent / "crowdsentinel"
    return [str(script)] if script.is_file() else [sys.executable, "-m", "src.cli.main"]


def ask_path(question: str) -> str:
    try:
        return input(question).strip()
    except EOFError:
        return ""


def _offer_velociraptor_connect(interactive: bool, ask_path_: Callable[[str], str]) -> None:
    """Velociraptor installed: connect it to the user's server (usually a remote IR host)."""
    from src.clients import velociraptor_setup

    importlib.invalidate_caches()  # an install a moment ago in this process
    current = velociraptor_setup.status()
    if current["configured"]:
        print(f"      connected: {current['api']} ({current['config']})")
        return
    how = "crowdsentinel velociraptor connect /path/to/api_client.yaml (made on your Velociraptor server)"
    path = (
        ask_path_("    Path to the api_client.yaml from your Velociraptor server (Enter to skip): ")
        if interactive
        else ""
    )
    if not path:
        print(f"      not connected yet; to connect it: {how}")
        return
    result = velociraptor_setup.connect(path)
    if not result.get("stored"):
        print(f"      not connected: {result.get('error')}; to try again: {how}")
    elif result.get("verified"):
        print(f"      connected to {result['api']}: {result['clients']} client(s) enrolled. {result['next']}")
    else:
        print(f"      stored, but {result['api']} did not answer ({result.get('error')}): {result['next']}")


def offer(
    interactive: bool,
    ask_: Callable[[str], bool] = ask,
    run: Callable[[list[str]], int] = _run,
    ask_path_: Callable[[str], str] = ask_path,
) -> None:
    """End of `crowdsentinel setup`: each optional tool, installed or not; at a terminal, each missing one
    is offered (default no); Velociraptor, once installed, is offered a connection to the user's
    server, and posture its one-time setup."""
    print("\nOptional tools (not installed unless you say yes; each can be added later):")
    for tool in TOOLS:
        print(f"  - {tool.name}: {tool.what}")
        if installed(tool):
            print("      installed")
            if tool.extra == "posture":
                _offer_posture_setup(interactive, ask_, run)
            elif tool.extra == "velociraptor":
                _offer_velociraptor_connect(interactive, ask_path_)
            continue
        if not supported(tool):
            print(f"      needs Python {'.'.join(map(str, tool.min_python))} or newer (this is "
                  f"{sys.version_info.major}.{sys.version_info.minor})")  # fmt: skip
            continue
        command = [] if from_source() else install_command(tool)
        if not (interactive and command and ask_(f"    Install {tool.name} now?")):
            print(f"      to add it: {how_to_add(tool)}")
            continue
        if run(command) != 0:
            print(f"      the install failed (see above); to add it later: {how_to_add(tool)}")
        elif tool.extra == "posture":
            _offer_posture_setup(interactive, ask_, run)
        elif tool.extra == "velociraptor":
            _offer_velociraptor_connect(interactive, ask_path_)


def _offer_posture_setup(interactive: bool, ask_: Callable[[str], bool], run: Callable[[list[str]], int]) -> None:
    if posture_set_up():
        return
    quickstart = [*_cli(), "posture", "quickstart"]
    if interactive and ask_("    Set posture up now (a few questions: what it may scan, and how it logs in)?"):
        run(quickstart)
    else:
        print("      to set it up: crowdsentinel posture quickstart")

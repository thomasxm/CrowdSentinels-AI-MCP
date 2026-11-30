"""velociraptor_collect_artifact names the parameters Velociraptor dropped.

Velociraptor silently drops a parameter its artifact does not declare and runs with defaults, so
an empty result looked like "nothing found" (seen live: SearchFilesGlob sent to
Windows.Search.FileFinder, which takes Glob). The flow's specs echo the env Velociraptor kept.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

from src.tools.velociraptor_tools import VelociraptorTools, _dropped_parameters


def _flow(*kept: tuple[str, str]) -> dict:
    env = [{"key": k, "value": v, "comment": ""} for k, v in kept]
    return {"flow_id": "F.X", "artifacts": ["Windows.Search.FileFinder"],
            "specs": {"artifact": "Windows.Search.FileFinder", "parameters": {"env": env}}}  # fmt: skip


def test_a_parameter_the_artifact_dropped_is_named():
    sent = r"SearchFilesGlob=C:\{ProgramData\**,Temp\*},Calculate_Hash=Y"
    assert _dropped_parameters(sent, _flow(("Calculate_Hash", "Y"))) == ["SearchFilesGlob"]


def test_nothing_dropped_gives_nothing():
    assert _dropped_parameters(r"Glob=C:\Temp\*", _flow(("Glob", r"C:\Temp\*"))) == []
    assert _dropped_parameters("", _flow()) == []


def test_a_flow_without_specs_makes_no_claim():
    assert _dropped_parameters("Glob=x", {"flow_id": "F.X"}) == []
    assert _dropped_parameters("Glob=x", {"specs": {"parameters": None}}) == []


def _collect(flow: dict, parameters: str) -> dict:
    tools = VelociraptorTools()
    client = MagicMock()
    client.start_collection = AsyncMock(return_value=[flow])
    tools._get_client = lambda: client
    registered = {}
    mcp = MagicMock()
    mcp.tool = lambda: lambda fn: registered.setdefault(fn.__name__, fn)
    mcp.resource = lambda *a, **k: lambda fn: fn
    tools.register_tools(mcp)
    return asyncio.run(registered["velociraptor_collect_artifact"]("C.abc", "Windows.Search.FileFinder", parameters))


def test_the_tool_warns_and_still_returns_the_flow():
    out = _collect(_flow(("Calculate_Hash", "Y")), r"SearchFilesGlob=C:\Temp\*,Calculate_Hash=Y")
    assert out["flow_id"] == "F.X"
    assert "SearchFilesGlob" in out["warning"] and "Glob" in out["warning"]


def test_the_tool_returns_the_flow_unchanged_when_nothing_was_dropped():
    flow = _flow(("Glob", r"C:\Temp\*"))
    assert _collect(flow, r"Glob=C:\Temp\*") == flow


def test_the_tool_help_shows_the_windows_parameter_name():
    import inspect

    src = inspect.getsource(VelociraptorTools.register_tools)
    doc = src.split("async def velociraptor_collect_artifact(", 1)[1].split('"""', 2)[1]
    assert "Windows.Search.FileFinder takes Glob" in doc
    assert 'Windows.Search.FileFinder: "Glob=' in doc

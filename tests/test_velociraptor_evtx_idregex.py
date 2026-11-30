"""velociraptor_evtx must pass the artifact's real filter param name `IDRegex`.

Regression: the tool sent `env=dict(IdRegex='...')`, but the
`Windows.EventLogs.Evtx` artifact's event-ID filter parameter is `IDRegex`
(capital D). The wrong casing was an unknown env var, so the artifact kept its
default `.` and returned every event (an ~80 MB unfiltered dump).

Verified live: `IDRegex='4624'` filters to exactly EventID 4624; `IdRegex` does not.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))


def _register_and_get(tool_name: str):
    """Register the VR tools against a mock mcp and return (tools, tool_func)."""
    from src.tools.velociraptor_tools import VelociraptorTools

    tools = VelociraptorTools()
    registered: dict = {}

    def mock_tool():
        def decorator(func):
            registered[func.__name__] = func
            return func

        return decorator

    mcp = MagicMock()
    mcp.tool = mock_tool
    tools.register_tools(mcp)
    return tools, registered[tool_name]


def _run_evtx(id_regex_kwargs: dict) -> dict:
    tools, evtx = _register_and_get("velociraptor_evtx")
    captured: dict = {}

    async def fake_collect_realtime(client_id, artifact, parameters, fields, *a, **k):
        captured["artifact"] = artifact
        captured["parameters"] = parameters
        return []

    mock_client = MagicMock()
    mock_client.collect_realtime = fake_collect_realtime
    tools._get_client = MagicMock(return_value=mock_client)
    tools._wrap_results = lambda results, *a, **k: {"events": results}  # isolate capture logic

    asyncio.run(evtx(client_id="C.abc", **id_regex_kwargs))
    return captured


def test_evtx_sends_capital_IDRegex_not_IdRegex():
    captured = _run_evtx({"IdRegex": "4698|1102|7045"})
    assert captured["artifact"] == "Windows.EventLogs.Evtx"
    params = captured["parameters"]
    assert params.startswith("IDRegex="), params
    assert "IdRegex=" not in params  # the ignored (wrong-case) name must be gone
    assert "4698|1102|7045" in params


def test_evtx_default_regex_sends_no_filter():
    # default IdRegex="." means "all events" -> no env parameter at all
    captured = _run_evtx({})
    assert captured["parameters"] == ""

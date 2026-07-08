"""detect_schema_for_index must recognise an ECS-NORMALISED winlogbeat feed.

Live-confirmed on the range (2026-07-08): winlogbeat Sysmon process_create docs
have `process.command_line` populated (ECS, via the winlogbeat modules + the
winlogbeat-*-routing pipeline) while the raw `winlog.event_data.CommandLine` is
0%. The original triage read that as a "message-only feed" and steered to
message full-text — wrong. The structured data is in ECS `process.*`.

The tool now probes the ECS field before concluding message-only: if ECS is
populated it recommends the ECS schema/fields; only if BOTH the raw sysmon field
and the ECS field are empty does it fall back to the message-only warning.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.tools.schema_resources import SchemaTools  # noqa: E402


def _pop(field: str, populated: bool, ratio: float) -> dict:
    return {
        "field": field,
        "docs_with_field": int(ratio * 100),
        "docs_total": 100,
        "ratio": ratio,
        "populated": populated,
    }


def _tools_with_probe(mapping: dict[str, dict]) -> SchemaTools:
    """SchemaTools whose _field_population is stubbed from field -> population dict."""
    tools = SchemaTools()
    tools._field_population = lambda index, field, event_filter=None: mapping.get(field)
    return tools


ECS_NORMALISED = {
    "winlog.event_data.CommandLine": _pop("winlog.event_data.CommandLine", False, 0.0),
    "process.command_line": _pop("process.command_line", True, 0.45),
}
TRULY_MESSAGE_ONLY = {
    "winlog.event_data.CommandLine": _pop("winlog.event_data.CommandLine", False, 0.0),
    "process.command_line": _pop("process.command_line", False, 0.0),
}


# --- the ECS-normalisation probe -----------------------------------------


def test_ecs_normalization_detected():
    tools = _tools_with_probe(ECS_NORMALISED)
    out = tools._ecs_normalization("winlogbeat-*", {"term": {"event.code": "1"}})
    assert out is not None
    assert out["ecs_normalized"] is True
    assert out["recommended_schema"] == "ecs"
    assert out["recommended_fields"]["command_line"] == "process.command_line"
    assert "ECS-NORMALISED" in out["hint"]


def test_ecs_normalization_returns_none_when_ecs_also_empty():
    tools = _tools_with_probe(TRULY_MESSAGE_ONLY)
    assert tools._ecs_normalization("winlogbeat-*", {"term": {"event.code": "1"}}) is None


# --- integration through detect_schema_for_index --------------------------


def _detect_tool(tools: SchemaTools):
    """Register the schema tools against a mock mcp and return detect_schema_for_index."""
    registered: dict = {}

    class _MockMCP:
        def tool(self, *a, **k):
            def deco(fn):
                registered[fn.__name__] = fn
                return fn

            return deco

        def resource(self, *a, **k):
            def deco(fn):
                return fn

            return deco

    tools.register_tools(_MockMCP())
    return registered["detect_schema_for_index"]


def test_detect_steers_to_ecs_when_normalized():
    detect = _detect_tool(_tools_with_probe(ECS_NORMALISED))
    res = detect("winlogbeat-*")
    assert res["detected"] is True
    assert res["structured_fields_populated"] is False
    assert res.get("ecs_normalized") is True
    assert res.get("recommended_schema") == "ecs"
    # must NOT emit the misleading message-only fallback
    assert "recommended_fallback" not in res


def test_detect_falls_back_to_message_when_truly_empty():
    detect = _detect_tool(_tools_with_probe(TRULY_MESSAGE_ONLY))
    res = detect("winlogbeat-*")
    assert res["structured_fields_populated"] is False
    assert res.get("ecs_normalized") is None
    assert "recommended_fallback" in res  # message-only warning preserved


def test_detect_reports_populated_when_raw_field_present():
    tools = _tools_with_probe({"winlog.event_data.CommandLine": _pop("winlog.event_data.CommandLine", True, 0.9)})
    res = _detect_tool(tools)("winlogbeat-*")
    assert res["structured_fields_populated"] is True
    assert "ecs_normalized" not in res

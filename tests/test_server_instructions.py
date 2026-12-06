"""The instructions the MCP server sends on connect: every tool they name exists, and the server
actually sends them (clients that defer tool schemas still show these to the model)."""

from __future__ import annotations

import re
from pathlib import Path

from src.server_instructions import SERVER_INSTRUCTIONS

REPO = Path(__file__).resolve().parents[1]


def _defined_tool_names() -> set[str]:
    """Functions registered as MCP tools (decorated with @mcp.tool()), not every helper."""
    names: set[str] = set()
    for path in (REPO / "src" / "tools").glob("*.py"):
        names.update(
            re.findall(
                r"@mcp\.tool\([^)]*\)\s*\n\s*(?:async )?def ([a-z][a-z0-9_]+)\(", path.read_text(encoding="utf-8")
            )
        )
    return names


def test_every_tool_the_instructions_name_exists():
    named = set(re.findall(r"\b[a-z]+(?:_[a-z0-9]+)+\b", SERVER_INSTRUCTIONS))
    missing = sorted(named - _defined_tool_names())
    assert not missing, f"instructions name tools that do not exist: {missing}"


def test_the_instructions_require_the_three_frameworks_from_the_tools():
    for tool in ("analyze_search_results", "map_events_to_kill_chain", "get_kill_chain_overview", "get_pyramid_of_pain_guide",
                 "get_diamond_model_guide", "generate_investigation_report"):  # fmt: skip
        assert tool in SERVER_INSTRUCTIONS, tool
    text = " ".join(SERVER_INSTRUCTIONS.split())
    assert "must include the ATT&CK mapping, the Pyramid of Pain ranking, the Diamond Model" in text


def test_the_summary_links_each_ioc_to_its_technique_stage_and_pyramid_level():
    """2026-12-05 range run: a plain 'quick threat hunt' answer gave the kill chain one sentence and
    listed IoCs apart from the techniques and stages they belong to."""
    text = " ".join(SERVER_INSTRUCTIONS.split())
    assert "the kill chain (every stage reached, each with its evidence and time)" in text
    assert "a table linking each IoC to its ATT&CK technique, kill-chain stage and Pyramid of Pain level" in text


def test_the_server_sends_them_to_every_client():
    server = (REPO / "src" / "server.py").read_text(encoding="utf-8")
    assert "FastMCP(self.name, instructions=SERVER_INSTRUCTIONS)" in server


def test_a_quick_hunt_still_runs_every_step():
    assert "a quick one included, runs all seven steps" in SERVER_INSTRUCTIONS
    assert "fewer queries per step, never fewer steps" in SERVER_INSTRUCTIONS
    for tool in ("suggest_rules_for_data", "execute_multiple_rules", "correlate_siem_with_endpoint"):
        assert tool in SERVER_INSTRUCTIONS, tool


def test_a_step_without_its_tools_is_skipped_and_reported_not_stalled_on():
    text = " ".join(SERVER_INSTRUCTIONS.split())
    assert "Skip a step only when this server does not offer its tools" in text
    assert "say so in the summary" in text
    assert "or the osquery tools" in text


def test_the_guide_tools_are_described_as_references_not_case_results():
    text = " ".join(SERVER_INSTRUCTIONS.split())
    assert "get_diamond_model_guide are reference guides" in text
    assert "generate_investigation_report builds the Pyramid of Pain ranking and the Diamond Model" in text


def test_threat_intel_enrichment_is_a_step_and_a_missing_key_is_asked_for():
    """2026-12-05: no step named the threat-intel tools, so hunts ended without a reputation lookup,
    and a missing VirusTotal key was never asked for. Enrichment is a step; a missing key means
    asking the user and storing it with set_threat_intel_key."""
    text = " ".join(SERVER_INSTRUCTIONS.split())
    assert "enrich_iocs" in text and "set_threat_intel_key" in text
    assert "for lack of an API key, ask the user for that key" in text
    assert "threat-intel verdicts" in text


def test_detection_test_runs_the_rules_on_the_hunts_window():
    """2026-12-05 range run: 22 suggested rules ran and none fired; suggest_rules_for_data now
    test-runs every rule that fits and lists the ones that fire, on the hunt's time window."""
    text = " ".join(SERVER_INSTRUCTIONS.split())
    assert "suggest_rules_for_data for each index in scope, over the hunt's time window" in text
    assert "lists the ones that fire" in text

"""A2 — analyze_kill_chain_stage becomes ATT&CK-aware.

The IoC-type heuristic maps a bare IP to [C2, Reconnaissance], so SSH brute-force
(an IP IoC) gets mislabelled "Command & Control". When the caller passes the
technique IDs it already extracted (e.g. T1110 Brute Force), technique evidence
must outweigh the IP heuristic and the real MITRE tactic must surface.
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))


# --- attack_mapping reverse lookup -----------------------------------------


def test_tactics_for_technique_exact_and_subtechnique():
    from src.clients.common.attack_mapping import tactics_for_technique

    assert "Credential Access" in tactics_for_technique("T1110")  # 4625 Brute Force
    assert "Execution" in tactics_for_technique("T1059.001")  # PowerShell sub-technique
    # parent ID should pick up sub-technique tactics too
    assert "Execution" in tactics_for_technique("T1059")
    assert tactics_for_technique("T9999") == []  # unknown -> empty, no crash


# --- client weighting ------------------------------------------------------


def _C():
    from src.clients.common.cyber_kill_chain import CyberKillChainClient

    return CyberKillChainClient


def test_ip_only_heuristic_still_mislabels_c2():
    """Baseline: the legacy path is exactly the bug we are fixing."""
    base = _C().identify_stage_from_iocs([{"type": "ip", "value": "203.0.113.5"}])
    assert base["most_likely_stage"] == "COMMAND_AND_CONTROL"


def test_identify_stage_no_techniques_matches_legacy():
    iocs = [{"type": "ip", "value": "203.0.113.5"}]
    assert _C().identify_stage(iocs) == _C().identify_stage_from_iocs(iocs)


def test_technique_overrides_ip_c2_heuristic():
    iocs = [{"type": "ip", "value": "203.0.113.5"}]
    res = _C().identify_stage(iocs, techniques=["T1110"])
    assert "Credential Access" in res["mitre_tactics"]
    assert "T1110" in res["mitre_techniques"]
    assert res["most_likely_stage"] != "COMMAND_AND_CONTROL", "IP->C2 heuristic must be demoted"


# --- tool wiring -----------------------------------------------------------


def _register_kill_chain_tool():
    from src.tools.ioc_analysis import IoCAnalysisTools

    tools = IoCAnalysisTools(search_client=MagicMock())
    captured: dict = {}

    def mock_tool(*a, **k):
        def deco(func):
            captured[func.__name__] = func
            return func

        return deco

    mcp = MagicMock()
    mcp.tool = mock_tool
    tools.register_tools(mcp)
    return captured["analyze_kill_chain_stage"]


def test_tool_accepts_techniques_and_surfaces_tactics():
    fn = _register_kill_chain_tool()
    out = fn(iocs=[{"type": "ip", "value": "203.0.113.5"}], techniques=["T1110"])
    ka = out["kill_chain_analysis"]
    assert "Credential Access" in ka.get("mitre_tactics", [])
    assert ka["most_likely_stage"] != "COMMAND_AND_CONTROL"

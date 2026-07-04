"""hunt_adjacent_stages / hunt_by_kill_chain_stage on Linux: platform-aware ECS queries
plus the nested-"response" hit parsing.

Before: the kill-chain hunt queries were Windows/Sysmon-only (winword.exe, powershell,
*IEX*, destination.ip|stats) so they matched nothing in auditbeat ECS, AND the runners
read total_hits from the top level while search_with_lucene nests it under "response" —
so Linux adjacency hunts always returned 0/0.
"""

from unittest.mock import MagicMock, patch

from src.clients.common.cyber_kill_chain import CyberKillChainClient, KillChainStage
from src.tools.threat_hunting import (
    ThreatHuntingTools,
    _lucene_hits_events,
    _platform_for_index,
)

ALL_STAGES = list(KillChainStage)

LINUX_STAGES = [
    KillChainStage.RECONNAISSANCE,
    KillChainStage.DELIVERY,
    KillChainStage.EXPLOITATION,
    KillChainStage.INSTALLATION,
    KillChainStage.COMMAND_AND_CONTROL,
    KillChainStage.ACTIONS_ON_OBJECTIVES,
]


def test_linux_queries_are_ecs_auditd():
    for stage in LINUX_STAGES:
        q = CyberKillChainClient.get_hunting_queries_for_stage(stage, platform="linux")
        assert q, f"no linux queries for {stage}"
        assert all("event.module:auditd" in v for v in q.values()), f"{stage} not ECS-auditd"
        # No Windows artefacts leaked into the Linux set.
        assert not any("winword.exe" in v or "powershell.exe" in v for v in q.values())


def test_installation_has_persistence_write():
    q = CyberKillChainClient.get_hunting_queries_for_stage(KillChainStage.INSTALLATION, platform="linux")
    assert "persistence_write" in q
    assert "/etc/cron" in q["persistence_write"] or "cron" in q["persistence_write"]


def test_windows_is_default_and_unchanged():
    q = CyberKillChainClient.get_hunting_queries_for_stage(KillChainStage.EXPLOITATION)  # default windows
    blob = " ".join(q.values()).lower()
    assert "winword.exe" in blob or "powershell" in blob or "process.command_line" in blob
    assert "event.module:auditd" not in blob


def test_platform_for_index():
    assert _platform_for_index("auditbeat-*") == "linux"
    assert _platform_for_index(".ds-auditbeat-8.15.3-2026.06.14-000001") == "linux"
    assert _platform_for_index("winlogbeat-*") == "windows"
    assert _platform_for_index("") == "windows"


def test_lucene_hits_events_parses_both_shapes():
    nested = {"response": {"total_hits": 7, "events": [{"a": 1}]}, "metadata": {}}
    assert _lucene_hits_events(nested) == (7, [{"a": 1}])
    flat = {"total_hits": 3, "events": [{"b": 2}]}
    assert _lucene_hits_events(flat) == (3, [{"b": 2}])
    assert _lucene_hits_events({}) == (0, [])


# ---------------------------------------------------------------------------
# Bug B regression: wmi_lateral_movement Lucene query must be parse-safe.
# Unescaped "*/node:*" 400s in ES ("Failed to parse query") because ':' opens a
# nested field selector and '/' starts a regexp. Escape both as "*\/node\:*".
# ---------------------------------------------------------------------------


def test_wmi_lateral_movement_query_is_parse_safe():
    q = CyberKillChainClient.get_hunting_queries_for_stage(KillChainStage.ACTIONS_ON_OBJECTIVES)
    wmi = q["wmi_lateral_movement"]
    assert "*/node:*" not in wmi, "unescaped */node:* re-introduced — this 400s in ES"
    assert "\\/node\\:" in wmi, "expected the escaped \\/node\\: form"


def test_no_windows_hunting_query_has_unescaped_node_colon():
    """Guard every Windows stage against the same class of unescaped ':' in a wildcard group."""
    for stage in ALL_STAGES:
        for name, query in CyberKillChainClient.get_hunting_queries_for_stage(stage).items():
            assert "/node:*" not in query, f"{stage.name}/{name} has an unescaped '/node:*'"


# ---------------------------------------------------------------------------
# Bug A regression: _hunt_stage is count-only, so its sub-queries must request
# size=0. Pulling size=100 full docs per sub-query produced 100s-of-KB..>1MB
# responses that tripped the size limiter — for data that was then discarded.
# ---------------------------------------------------------------------------


def _register_threat_hunting(search_client):
    tools = ThreatHuntingTools(search_client)
    captured: dict = {}

    def mock_tool(*a, **k):
        def deco(func):
            captured[func.__name__] = func
            return func

        return deco

    mcp = MagicMock()
    mcp.tool = mock_tool
    tools.register_tools(mcp)
    return captured


def test_hunt_adjacent_stages_subqueries_request_size_zero():
    search_client = MagicMock()
    # Minimal valid search_with_lucene shape (nested under "response").
    search_client.search_with_lucene.return_value = {"response": {"total_hits": 0, "events": []}}

    captured = _register_threat_hunting(search_client)
    hunt_adjacent_stages = captured["hunt_adjacent_stages"]

    with patch(
        "src.tools.threat_hunting.auto_capture_elasticsearch_results",
        side_effect=lambda results, **_: results,
    ):
        hunt_adjacent_stages(
            index="winlogbeat-*",
            current_stage="COMMAND_AND_CONTROL",
            timeframe_minutes=1440,
            host="EC2AMAZ-KJ9L0H6",
        )

    assert search_client.search_with_lucene.call_count > 0, "no sub-queries ran"
    for call in search_client.search_with_lucene.call_args_list:
        assert call.kwargs.get("size") == 0, f"sub-query fetched docs (size={call.kwargs.get('size')}); must be size=0"

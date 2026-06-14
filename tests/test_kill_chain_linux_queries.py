"""hunt_adjacent_stages / hunt_by_kill_chain_stage on Linux: platform-aware ECS queries
plus the nested-"response" hit parsing.

Before: the kill-chain hunt queries were Windows/Sysmon-only (winword.exe, powershell,
*IEX*, destination.ip|stats) so they matched nothing in auditbeat ECS, AND the runners
read total_hits from the top level while search_with_lucene nests it under "response" —
so Linux adjacency hunts always returned 0/0.
"""

from src.clients.common.cyber_kill_chain import CyberKillChainClient, KillChainStage
from src.tools.threat_hunting import _lucene_hits_events, _platform_for_index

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

"""Phase 2 — VR timeline extraction, collect_realtime timeout, new artefact tools."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.storage.models import Severity, SourceType, TimelineEvent
from src.storage.smart_extractor import SmartExtractor

# ---------------------------------------------------------------------------
# C. VR timeline extractor
# ---------------------------------------------------------------------------


def test_prefetch_array_yields_one_event_per_timestamp():
    ex = SmartExtractor()
    events = [{"Name": "EVIL.EXE-1234.pf",
              "LastRunTimes": ["2026-06-10T10:00:00Z", "2026-06-10T11:00:00Z"]}]
    out = ex.extract_timeline_events_from_velociraptor(events, "velociraptor_prefetch",
                                                       "Windows.Forensics.Prefetch")
    assert len(out) == 2
    assert all(isinstance(e, TimelineEvent) for e in out)
    assert all(e.source == SourceType.VELOCIRAPTOR for e in out)
    # Prefetch -> execution evidence (T1059 via ARTEFACT_TO_TECHNIQUE)
    assert out[0].mitre_technique == "T1059"


def test_taskscheduler_persistence_event_with_technique():
    ex = SmartExtractor()
    events = [{"Name": "EvilTask", "Mtime": "2026-06-10T09:30:00Z"}]
    out = ex.extract_timeline_events_from_velociraptor(events, "velociraptor_scheduled_tasks",
                                                       "Windows.System.TaskScheduler")
    assert len(out) == 1
    assert out[0].mitre_technique == "T1053.005"
    assert out[0].event_type == "Windows.System.TaskScheduler"


def test_unknown_artefact_returns_empty():
    ex = SmartExtractor()
    assert ex.extract_timeline_events_from_velociraptor([{"X": "y"}], "t", "Not.An.Artefact") == []


def test_missing_timestamp_skipped_no_crash():
    ex = SmartExtractor()
    out = ex.extract_timeline_events_from_velociraptor(
        [{"Name": "x"}], "t", "Windows.System.TaskScheduler"
    )
    assert out == []


# ---------------------------------------------------------------------------
# A. collect_realtime timeout kwarg
# ---------------------------------------------------------------------------


def _vr_client():
    from src.clients.velociraptor_client import VelociraptorClient

    return VelociraptorClient("/nonexistent/api_client.yaml")


def test_collect_realtime_timeout_returns_gracefully():
    client = _vr_client()

    async def slow_vql(_vql):
        await asyncio.sleep(5)
        return [{"should": "not reach"}]

    client.run_vql = slow_vql
    result = asyncio.run(
        client.collect_realtime("C.123", "Windows.System.Pslist", timeout=0.1)
    )
    assert result == []


def test_collect_realtime_no_timeout_returns_rows():
    client = _vr_client()

    async def fast_vql(_vql):
        return [{"Name": "proc.exe"}]

    client.run_vql = fast_vql
    result = asyncio.run(client.collect_realtime("C.123", "Windows.System.Pslist"))
    assert result == [{"Name": "proc.exe"}]


# ---------------------------------------------------------------------------
# B. New artefact tools call the correct artefact
# ---------------------------------------------------------------------------


def _register_and_capture():
    """Register VR tools on a capturing mock; return {name: func}."""
    from src.tools.velociraptor_tools import VelociraptorTools

    tools = VelociraptorTools()
    captured: dict = {}

    def mock_tool(*a, **k):
        def deco(func):
            captured[func.__name__] = func
            return func

        return deco

    mcp = MagicMock()
    mcp.tool = mock_tool
    mcp.resource = lambda *a, **k: (lambda f: f)
    tools.register_tools(mcp)
    return tools, captured


@pytest.mark.parametrize(
    "tool_name,expected_artefact",
    [
        ("velociraptor_autoruns", "Windows.Sysinternals.Autoruns"),
        ("velociraptor_lnk", "Windows.Forensics.Lnk"),
        ("velociraptor_evtx", "Windows.EventLogs.Evtx"),
        ("velociraptor_srum", "Windows.Forensics.SRUM"),
    ],
)
def test_new_artefact_tool_calls_right_artefact(tool_name, expected_artefact):
    tools, captured = _register_and_capture()
    assert tool_name in captured, f"{tool_name} not registered"

    mock_client = MagicMock()
    mock_client.collect_realtime = AsyncMock(return_value=[{"Name": "x"}])
    with (
        patch.object(tools, "_get_client", return_value=mock_client),
        patch("src.tools.velociraptor_tools.auto_capture_velociraptor_results",
              side_effect=lambda results, *a, **k: results),
    ):
        asyncio.run(captured[tool_name](client_id="C.123"))

    called_artefact = mock_client.collect_realtime.call_args[0][1]
    assert called_artefact == expected_artefact


# ---------------------------------------------------------------------------
# D. add_findings routes VR artefacts to the VR timeline extractor
# ---------------------------------------------------------------------------


def test_detect_vr_artefact_by_timestamp_column():
    ex = SmartExtractor()
    assert ex.detect_vr_artefact([{"Mtime": "2026-06-10T09:30:00Z", "Name": "T"}]) == \
        "Windows.System.TaskScheduler"
    assert ex.detect_vr_artefact([{"LastRunTimes": ["2026-06-10T10:00:00Z"]}]) == \
        "Windows.Forensics.Prefetch"
    assert ex.detect_vr_artefact([{"event": {"code": "4688"}}]) is None


def test_add_findings_uses_vr_timeline_for_velociraptor(tmp_path):
    from src.storage.config import StorageConfig
    from src.storage.investigation_state import InvestigationStateClient

    cfg = StorageConfig(base_path=tmp_path / "store")
    cfg.ensure_directories()
    client = InvestigationStateClient(config=cfg)
    client.create_investigation(name="vr", description="vr timeline", severity=Severity.MEDIUM)

    results = {"events": [{"Name": "EvilTask", "Mtime": "2026-06-10T09:30:00Z"}],
               "tool": "velociraptor_scheduled_tasks"}
    summary = client.add_findings(SourceType.VELOCIRAPTOR, "velociraptor_scheduled_tasks", results)
    assert summary["timeline_events_added"] >= 1
    inv = client.active_investigation
    vr_events = [e for e in inv.timeline if e.source == SourceType.VELOCIRAPTOR]
    assert vr_events and vr_events[0].mitre_technique == "T1053.005"

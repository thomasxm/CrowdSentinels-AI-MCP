"""build_unified_timeline must not let benign VR forensic events bury the ES chronology.

Regression (OBS17): bulk VR artefacts (AppCompatCache/TaskScheduler) emit hundreds of
info-severity timeline rows; serializing them all buried the handful of real ES events
(seen live: 212 VR vs 14 ES). Keep every non-benign event and cap the benign VR rows.
"""

import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.storage.config import StorageConfig, set_config


def _fresh_client(tmp):
    set_config(StorageConfig(base_path=Path(tmp)))
    import src.storage.auto_capture as am

    am._client = None
    from src.storage.auto_capture import get_client

    return get_client()


def _build_timeline_tool():
    from src.tools.cross_correlation import CrossCorrelationTools

    tools = CrossCorrelationTools(search_client=MagicMock())
    cap = {}

    def mock_tool(*a, **k):
        def deco(f):
            cap[f.__name__] = f
            return f

        return deco

    mcp = MagicMock()
    mcp.tool = mock_tool
    tools.register_tools(mcp)
    return cap["build_unified_timeline"]


def test_benign_vr_flood_capped_signal_kept():
    from src.storage.models import Severity, SourceType, TimelineEvent

    tmp = tempfile.mkdtemp(prefix="obs17-")
    try:
        c = _fresh_client(tmp)
        c.create_investigation(name="T", description="", severity=Severity.HIGH)
        inv = c.active_investigation
        base = datetime(2026, 7, 4, 10, 0, 0, tzinfo=timezone.utc)
        # 100 benign VR info-severity forensic rows
        for i in range(100):
            inv.add_timeline_event(
                TimelineEvent(
                    timestamp=base.replace(second=i % 60, minute=i // 60),
                    event_type="Windows.Registry.AppCompatCache",
                    source=SourceType.VELOCIRAPTOR,
                    tool="velociraptor_shimcache",
                    summary=f"execution: prog{i}.exe",
                    severity=Severity.INFO,
                )
            )
        # 3 real ES events (higher severity) that must survive
        for i, code in enumerate(["4688", "4625", "1"]):
            inv.add_timeline_event(
                TimelineEvent(
                    timestamp=base.replace(minute=30 + i),
                    event_type=code,
                    source=SourceType.ELASTICSEARCH,
                    tool="threat_hunt_search",
                    summary=f"Event {code} attacker activity",
                    severity=Severity.HIGH,
                    host="WIN-01",
                )
            )

        out = _build_timeline_tool()(investigation_id=inv.manifest.id)
        assert out["total_events"] == 103
        assert out["benign_vr_suppressed"] == 70, out.get("benign_vr_suppressed")  # 100 - 30 cap
        shown = out["events"]
        es_shown = [e for e in shown if e["source"] == "elasticsearch"]
        assert len(es_shown) == 3, "all real ES events must survive the de-noise"
        vr_shown = [e for e in shown if e["source"] == "velociraptor"]
        assert len(vr_shown) == 30, "benign VR rows capped at 30"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

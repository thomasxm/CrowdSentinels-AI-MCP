"""generate_investigation_report must cap the benign VR timeline flood (OBS21).

VR bulk-artefact timeline rows (scheduled tasks / shimcache) are emitted at info severity
with a technique tag, so _is_noise_timeline_event keeps them and they flood the report
timeline (Windows Defender/UPnP tasks tagged T1053.005). Cap them; keep all ES/high-signal.
"""

import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.storage.config import StorageConfig, set_config


def _fresh_client(tmp):
    set_config(StorageConfig(base_path=Path(tmp)))
    import src.storage.auto_capture as am

    am._client = None
    from src.storage.auto_capture import get_client

    return get_client()


def test_suppressed_vr_rows_techniques_not_in_report():
    # A technique carried ONLY by benign VR rows that get suppressed by the cap must not
    # appear in the report's techniques (else it inflates severity) — Codex re-review P2.
    from src.clients import create_search_client
    from src.storage.models import Severity, SourceType, TimelineEvent

    tmp = tempfile.mkdtemp(prefix="obs21t-")
    try:
        c = _fresh_client(tmp)
        c.create_investigation(name="T", description="", severity=Severity.HIGH)
        inv = c.active_investigation
        base = datetime(2026, 7, 4, 10, 0, 0, tzinfo=timezone.utc)
        # First 15 kept benign VR rows carry T1053.005; rows 16..25 (suppressed) carry T1547.001.
        for i in range(25):
            tech = "T1053.005" if i < 15 else "T1547.001"
            inv.add_timeline_event(
                TimelineEvent(
                    timestamp=base.replace(minute=i),
                    event_type="Windows.System.TaskScheduler",
                    source=SourceType.VELOCIRAPTOR,
                    tool="velociraptor_scheduled_tasks",
                    summary=f"persistence: t{i}",
                    severity=Severity.INFO,
                    mitre_technique=tech,
                )
            )
        sc = create_search_client("elasticsearch", verify_connection=False)
        report = sc.generate_investigation_report([], "technique rollup", investigation_id=inv.manifest.id)
        tids = {t.get("technique_id") for t in report.get("all_techniques", [])}
        assert "T1053.005" in tids, "kept-row technique should be present"
        assert "T1547.001" not in tids, "suppressed-only technique must NOT be rolled up"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_report_caps_benign_vr_timeline_keeps_es():
    from src.clients import create_search_client
    from src.storage.models import Severity, SourceType, TimelineEvent

    tmp = tempfile.mkdtemp(prefix="obs21-")
    try:
        c = _fresh_client(tmp)
        c.create_investigation(name="R", description="", severity=Severity.HIGH)
        inv = c.active_investigation
        base = datetime(2026, 7, 4, 10, 0, 0, tzinfo=timezone.utc)
        # 40 benign VR scheduled-task rows (info severity, tagged like persistence)
        for i in range(40):
            inv.add_timeline_event(
                TimelineEvent(
                    timestamp=base.replace(minute=i % 60, hour=10 + i // 60),
                    event_type="Windows.System.TaskScheduler",
                    source=SourceType.VELOCIRAPTOR,
                    tool="velociraptor_scheduled_tasks",
                    summary=f"persistence: BenignTask{i}",
                    severity=Severity.INFO,
                    mitre_technique="T1053.005",
                )
            )
        # 3 real ES events must all survive
        for i, code in enumerate(["4688", "1", "4624"]):
            inv.add_timeline_event(
                TimelineEvent(
                    timestamp=base.replace(hour=12, minute=i),
                    event_type=code,
                    source=SourceType.ELASTICSEARCH,
                    tool="threat_hunt_search",
                    summary=f"Event {code} attacker",
                    severity=Severity.HIGH,
                    host="WIN-01",
                    user="jdoe",
                )
            )

        sc = create_search_client("elasticsearch", verify_connection=False)
        report = sc.generate_investigation_report([], "OBS21 test", investigation_id=inv.manifest.id)

        vr = [e for e in report["timeline"] if e["source"] == "velociraptor"]
        es = [e for e in report["timeline"] if e["source"] == "elasticsearch"]
        assert len(es) == 3, "all ES events must survive"
        assert len(vr) == 15, f"benign VR capped at 15, got {len(vr)}"
        assert report.get("benign_vr_timeline_suppressed") == 25
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

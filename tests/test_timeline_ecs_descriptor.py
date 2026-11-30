"""extract_timeline_events must describe Linux/ECS events, not just Windows codes.

Regression (OBS24): build_unified_timeline rendered auditbeat events as a wall of
"Event unknown on unknown" — the extractor only understood Windows event.code /
winlog.* fields and never unwrapped raw ES hits (_source), so host, user,
event_type and summary all came back empty for Linux process telemetry.
"""

from src.storage.models import Severity, SourceType
from src.storage.smart_extractor import SmartExtractor


def _extract(events):
    return SmartExtractor().extract_timeline_events(events, SourceType.ELASTICSEARCH, "threat_hunt_search")


def test_auditbeat_process_event_gets_real_summary_not_unknown():
    events = [
        {
            "@timestamp": "2026-07-04T10:00:00Z",
            "event": {"action": "executed", "category": ["process"]},
            "process": {"name": "curl", "args": ["curl", "-s", "http://10.50.1.99/x"]},
            "host": {"name": "range-linux"},
            "user": {"name": "root"},
        }
    ]
    tl = _extract(events)
    assert len(tl) == 1
    ev = tl[0]
    assert ev.event_type == "executed"
    assert ev.host == "range-linux"
    assert ev.user == "root"
    assert "curl" in ev.summary
    assert "http://10.50.1.99/x" in ev.summary
    assert "unknown" not in ev.summary


def test_raw_es_hit_with_source_wrapper_is_unwrapped():
    # results.hits.hits shape — the document is nested under _source.
    events = [
        {
            "_index": "auditbeat-000001",
            "_source": {
                "@timestamp": "2026-07-04T10:01:00Z",
                "event": {"action": "process_started"},
                "process": {"name": "base64"},
                "host": {"name": "range-linux"},
                "user": {"name": "svc"},
            },
        }
    ]
    tl = _extract(events)
    assert len(tl) == 1
    assert tl[0].host == "range-linux"
    assert tl[0].user == "svc"
    assert tl[0].event_type == "process_started"
    assert tl[0].details["original_index"] == "auditbeat-000001"


def test_simplified_short_keys_unknown_but_full_source_resolves():
    # Why threat_hunt_search must feed the timeline extractor the FULL _source, not its
    # simplified sample_events: _simplify_hit collapses host.name->name / event.code->code,
    # so short-key events resolve to "unknown on unknown" (the live build_unified_timeline
    # symptom); the full doc resolves correctly.
    simplified = {"@timestamp": "2026-07-04T10:00:00Z", "code": "4688", "name": "jdoe", "action": "created"}
    full = {
        "@timestamp": "2026-07-04T10:00:00Z",
        "event": {"code": "4688"},
        "host": {"name": "WIN-01"},
        "process": {"name": "cmd.exe"},
    }
    s = _extract([simplified])[0]
    f = _extract([full])[0]
    assert s.event_type == "unknown" and s.host == "unknown"
    assert f.event_type == "4688" and f.host == "WIN-01" and "unknown" not in f.summary


def test_windows_event_code_path_unchanged():
    events = [
        {
            "@timestamp": "2026-07-04T10:02:00Z",
            "event": {"code": "4625"},
            "host": {"name": "WIN-DC01"},
            "winlog": {"event_data": {"TargetUserName": "admin"}},
        }
    ]
    tl = _extract(events)
    assert tl[0].event_type == "4625"
    assert tl[0].severity == Severity.HIGH
    assert tl[0].host == "WIN-DC01"
    assert tl[0].user == "admin"
    assert "4625" in tl[0].summary
    assert tl[0].mitre_technique is not None

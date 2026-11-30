"""Regression tests for the response-size handler.

The summarizer used to assume every event was an Elasticsearch hit and projected a
fixed ECS field set; non-ES rows (Velociraptor/osquery) collapsed to an empty _source,
silently destroying forensic data. And when slimmed events still exceeded the budget it
hard-truncated the JSON into an unparseable string. Both are guarded here.
"""

import json

from src.utils.response_handler import (
    MAX_RESPONSE_CHARS,
    is_report_response,
    limit_response_size,
    slim_event,
    summarize_events_response,
    summarize_report_response,
)


def test_slim_event_preserves_velociraptor_row():
    """A flat VR row (no _source) must survive verbatim, not collapse to empty _source."""
    row = {"EntryName": "evil.exe", "EntryPath": r"C:\Users\Public\evil.exe", "SHA1": "a" * 40}
    out = slim_event(row)
    assert out["EntryPath"] == r"C:\Users\Public\evil.exe"
    assert out["SHA1"] == "a" * 40
    assert out.get("_source") in (None,) or "EntryPath" in out  # not reshaped into an ES hit


def test_slim_event_still_slims_real_es_hit():
    """An actual ES hit (carries _source) still gets the ECS projection."""
    hit = {
        "_index": "winlogbeat-x",
        "_id": "1",
        "_source": {"@timestamp": "2026-01-01T00:00:00Z", "event": {"code": "4688"}, "junk": "x" * 5000},
    }
    out = slim_event(hit)
    assert out["_index"] == "winlogbeat-x"
    assert out["_source"]["event.code"] == "4688"
    assert "junk" not in out["_source"]  # bulky non-essential field dropped


def test_summarize_events_response_keeps_vr_content():
    resp = {"total_hits": 3, "events": [{"EntryPath": f"C:/p{i}.exe", "SHA1": str(i)} for i in range(3)]}
    out = summarize_events_response(resp, max_events=50)
    assert out["events"][0]["EntryPath"] == "C:/p0.exe"


def test_large_vr_response_stays_structured_not_string():
    """A large VR result must return structured events (capped), never a truncated string."""
    big = {
        "total_hits": 2000,
        "events": [
            {"EntryPath": f"C:/path/{i}/binary.exe", "SHA1": str(i) * 8, "OriginalFileName": f"binary{i}.exe"}
            for i in range(2000)
        ],
    }
    wrapped = limit_response_size(big, max_chars=MAX_RESPONSE_CHARS)
    inner = wrapped["response"]
    assert isinstance(inner, dict), "response collapsed to a string — rows unparseable"
    assert isinstance(inner["events"], list) and inner["events"], "events dropped"
    # the kept rows still carry real content
    assert inner["events"][0]["EntryPath"].startswith("C:/path/")
    assert wrapped["metadata"]["total_events"] == 2000


def test_small_response_passes_through_untouched():
    small = {"events": [{"EntryPath": "C:/a.exe"}], "total_hits": 1}
    wrapped = limit_response_size(small, max_chars=MAX_RESPONSE_CHARS)
    assert wrapped["metadata"]["truncated"] is False
    assert wrapped["response"] == small


def _big_report() -> dict:
    """A report whose bulky timeline blows the size budget (mirrors the live 57KB case)."""
    return {
        "report_id": "IR-20260704-174639",
        "generated_at": "2026-07-04T17:46:39Z",
        "investigation_context": "ctx",
        "executive_summary": "This CRITICAL investigation " + ("detail " * 40),
        "total_queries_executed": 1,
        "all_iocs": [{"type": "file_path", "value": f"C:/Windows/System32/Tasks/task{i}"} for i in range(120)],
        "all_techniques": [{"technique_id": "T1105", "technique_name": "Ingress Tool Transfer", "count": 50}],
        "affected_hosts": ["EC2AMAZ-V7PO3ME"],
        "affected_users": ["SYSTEM"],
        "timeline": [
            {
                "timestamp": f"2026-07-02T13:25:{i % 60:02d}Z",
                "source": "velociraptor",
                "tool": "velociraptor_scheduled_tasks",
                "event_type": "Windows.System.TaskScheduler",
                "summary": f"persistence: C:/Windows/System32/Tasks/Microsoft/Windows/Task{i}",
                "host": None,
                "user": None,
                "mitre_technique": "T1053.005",
            }
            for i in range(300)
        ],
        "severity": "critical",
        "recommendations": [{"action": "Validate host EC2AMAZ-V7PO3ME", "priority": "high"}],
    }


def test_is_report_response_detects_report_shape():
    assert is_report_response(_big_report()) is True
    assert is_report_response({"events": [], "report_id": "x"}) is False  # no timeline list
    assert is_report_response({"hits": {}}) is False


def test_large_report_stays_structured_and_preserves_headline_fields():
    """A large report must return trimmed-but-STRUCTURED JSON, never a truncated string,
    and must keep severity + recommendations (which sit after `timeline` and used to be
    silently dropped by hard truncation)."""
    wrapped = limit_response_size(_big_report(), max_chars=MAX_RESPONSE_CHARS)
    inner = wrapped["response"]

    assert isinstance(inner, dict), "report collapsed to a string — JSON unparseable"
    # Round-trips as valid JSON.
    json.loads(json.dumps(inner, default=str))
    # Headline fields survive.
    assert inner["severity"] == "critical"
    assert inner["recommendations"][0]["priority"] == "high"
    assert inner["executive_summary"].startswith("This CRITICAL")
    assert inner["report_id"] == "IR-20260704-174639"
    # Bulky arrays trimmed and flagged, still within budget.
    assert inner["timeline_truncated"] is True
    assert inner["timeline_total"] == 300
    assert len(inner["timeline"]) <= 25
    assert inner["all_iocs_truncated"] is True
    assert inner["all_iocs_total"] == 120
    assert len(json.dumps(inner, default=str)) <= MAX_RESPONSE_CHARS


def test_summarize_report_keeps_most_recent_timeline_rows():
    """Timeline is time-sorted ascending, so the trimmed tail must be the LATEST rows."""
    out = summarize_report_response(_big_report(), max_timeline=10, max_iocs=10)
    assert len(out["timeline"]) == 10
    # Row 299 is the last (latest) row of the source timeline.
    assert out["timeline"][-1]["summary"].endswith("Task299")


def test_small_report_passes_through_untouched():
    small = {
        "report_id": "IR-1",
        "executive_summary": "ok",
        "timeline": [{"summary": "one"}],
        "all_iocs": [{"type": "ip", "value": "10.0.0.1"}],
        "severity": "low",
        "recommendations": [],
    }
    wrapped = limit_response_size(small, max_chars=MAX_RESPONSE_CHARS)
    assert wrapped["metadata"]["truncated"] is False
    assert wrapped["response"] == small

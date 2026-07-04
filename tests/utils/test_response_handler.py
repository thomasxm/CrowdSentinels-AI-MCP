"""Regression tests for the response-size handler.

The summarizer used to assume every event was an Elasticsearch hit and projected a
fixed ECS field set; non-ES rows (Velociraptor/osquery) collapsed to an empty _source,
silently destroying forensic data. And when slimmed events still exceeded the budget it
hard-truncated the JSON into an unparseable string. Both are guarded here.
"""

from src.utils.response_handler import (
    MAX_RESPONSE_CHARS,
    limit_response_size,
    slim_event,
    summarize_events_response,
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
    big = {"total_hits": 2000, "events": [{"EntryPath": f"C:/path/{i}/binary.exe", "SHA1": str(i) * 8,
                                           "OriginalFileName": f"binary{i}.exe"} for i in range(2000)]}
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

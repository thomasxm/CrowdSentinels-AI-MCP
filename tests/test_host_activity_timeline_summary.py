"""get_host_activity_timeline must summarize, not dump raw ES docs.

Regression (OBS8): it returned every hit (1000+) with the _index/_id/_score/sort
envelope under a "timeline" key, hard-truncating a 425KB response to 32KB and burying
the security-relevant rows. Auto-capture (extract_timeline=True) also captured 0 IoCs
and 0 timeline events because it reads results["events"], not "timeline".
"""

import logging

from src.clients.common.threat_hunting import ThreatHuntingClient, _summarize_host_timeline


class _FakeES:
    def __init__(self, hits):
        self._hits = hits

    def search(self, index, body):
        return {"hits": {"total": {"value": len(self._hits)}, "hits": self._hits}}


def _client(hits):
    c = ThreatHuntingClient.__new__(ThreatHuntingClient)
    c.logger = logging.getLogger("test")
    c.client = _FakeES(hits)
    return c


def _hit(ts, code, proc, user):
    return {
        "_index": "winlogbeat-000001",
        "_id": ts,
        "_score": 1.0,
        "sort": [ts],
        "_source": {
            "@timestamp": ts,
            "event": {"code": code},
            "process": {"name": proc},
            "user": {"name": user},
        },
    }


def test_events_carry_scoped_hostname_for_timeline():
    # the hunt is scoped to one host — events (which lack host in _source here) must be
    # stamped with it so timeline extraction doesn't record host "unknown" (Codex re-review).
    hits = [_hit("2026-07-04T10:00:00Z", "4688", "powershell.exe", "jdoe")]
    out = _client(hits).get_host_activity_timeline("winlogbeat-*", "WIN-DC01", "now-1h")
    assert out["events"][0]["host"]["name"] == "WIN-DC01"


def test_returns_summary_and_events_not_raw_timeline():
    hits = [
        _hit("2026-07-04T10:00:00Z", "4688", "powershell.exe", "jdoe"),
        _hit("2026-07-04T10:05:00Z", "4688", "powershell.exe", "jdoe"),
        _hit("2026-07-04T10:10:00Z", "4624", "-", "admin"),
    ]
    out = _client(hits).get_host_activity_timeline("winlogbeat-*", "WIN-01", "now-1h")
    assert "timeline" not in out, "raw ES-doc dump key must be gone"
    assert "events" in out, "events key needed for IoC + timeline capture"
    assert "_index" not in out["events"][0], "envelope must be stripped"
    s = out["summary"]
    assert s["event_count"] == 3
    assert s["time_span"] == {"first": "2026-07-04T10:00:00Z", "last": "2026-07-04T10:10:00Z"}
    types = {t["value"]: t["count"] for t in s["by_event_type"]}
    assert types.get("4688") == 2 and types.get("4624") == 1


def test_summary_time_span_empty_when_no_timestamps():
    s = _summarize_host_timeline([{"process": {"name": "x"}}])
    assert s["time_span"] == {}
    assert s["event_count"] == 1

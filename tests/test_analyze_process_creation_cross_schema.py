"""analyze_process_creation must see Linux (auditbeat/ECS) process creation, not just 4688.

Regression (OBS22/OBS5): the query hardcoded event.code:4688 + winlog.event_data.*, so
it returned 0 on auditbeat even during a live intrusion, and it dumped raw ES _source
docs (envelope + all hits) instead of an aggregated summary. Auto-capture also read 0
IoCs because the events were under a "processes" key, not "events".
"""

import logging

from src.clients.common.threat_hunting import (
    ThreatHuntingClient,
    _dig,
    _summarize_process_events,
)


class _FakeES:
    def __init__(self, hits):
        self._hits = hits
        self.last_body = None

    def search(self, index, body):
        self.last_body = body
        return {"hits": {"total": {"value": len(self._hits)}, "hits": self._hits}}


def _client(hits):
    c = ThreatHuntingClient.__new__(ThreatHuntingClient)
    c.logger = logging.getLogger("test")
    c.client = _FakeES(hits)
    return c


def _auditbeat_hit(name, args):
    return {
        "_index": "auditbeat-000001",
        "_id": "abc",
        "_score": 1.0,
        "sort": [123],
        "_source": {
            "@timestamp": "2026-07-04T10:00:00Z",
            "event": {"category": ["process"], "type": ["start"], "action": "executed"},
            "process": {"name": name, "args": args},
            "host": {"name": "range-linux"},
            "user": {"name": "root"},
        },
    }


def test_query_matches_ecs_process_start_not_only_4688():
    c = _client([_auditbeat_hit("curl", ["curl", "http://10.50.1.99/x"])])
    c.analyze_process_creation("auditbeat-*", timeframe_minutes=60)
    body = c.client.last_body
    # the creation matcher must be a should across schemas, containing an ECS clause
    must = body["query"]["bool"]["must"]
    creation = next(m for m in must if "bool" in m and "should" in m["bool"])
    dumped = str(creation)
    assert "process" in dumped and "start" in dumped, "ECS event.category/type clause missing"
    assert "executed" in dumped, "auditd execve clause missing"


def test_returns_summary_and_events_not_raw_processes():
    hits = [
        _auditbeat_hit("curl", ["curl", "http://10.50.1.99/x"]),
        _auditbeat_hit("curl", ["curl", "http://10.50.1.99/y"]),
        _auditbeat_hit("base64", ["base64", "-d"]),
    ]
    out = _client(hits).analyze_process_creation("auditbeat-*")
    assert "processes" not in out, "raw ES-doc dump key must be gone"
    assert "events" in out, "events key needed for IoC auto-capture"
    # envelope stripped
    assert "_index" not in out["events"][0] and "_score" not in out["events"][0]
    # aggregated signal present
    procs = {p["value"]: p["count"] for p in out["summary"]["top_processes"]}
    assert procs.get("curl") == 2
    assert "base64" in procs
    assert out["summary"]["hosts"][0]["value"] == "range-linux"


def test_dig_reads_both_schemas():
    win = {"winlog": {"event_data": {"NewProcessName": "C:\\Windows\\System32\\cmd.exe"}}}
    ecs = {"process": {"name": "curl"}}
    assert _dig(win, "process.name", "winlog.event_data.NewProcessName") == "C:\\Windows\\System32\\cmd.exe"
    assert _dig(ecs, "process.name", "winlog.event_data.NewProcessName") == "curl"
    assert _dig({}, "process.name") is None


def test_summarize_empty_is_safe():
    s = _summarize_process_events([])
    assert s["event_count"] == 0
    assert s["top_processes"] == []

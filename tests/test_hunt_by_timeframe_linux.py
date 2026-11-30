"""hunt_by_timeframe process/command patterns must match Linux (auditbeat), not just Windows.

Regression (OBS26): every attack pattern's process/indicator clause queried only
winlog.event_data.* fields, so process-based hunts (suspicious_process, encoded_commands,
credential_access) returned 0 on auditbeat even during a live Linux intrusion.
"""

import json
import logging

from src.clients.common.threat_hunting import ThreatHuntingClient


class _FakeES:
    def __init__(self, hits=None):
        self.bodies = []
        self._hits = hits or []

    def search(self, index, body):
        self.bodies.append(body)
        return {"hits": {"total": {"value": len(self._hits)}, "hits": self._hits}}


def _client():
    c = ThreatHuntingClient.__new__(ThreatHuntingClient)
    c.logger = logging.getLogger("test")
    c.client = _FakeES()
    return c


def test_process_pattern_queries_ecs_and_winlog_fields():
    c = _client()
    c.hunt_by_timeframe("auditbeat-*", ["suspicious_process"], "now-1h")
    body = c.client.bodies[0]
    dumped = json.dumps(body)
    # Windows field still present (back-compat) AND ECS fields now included
    assert "winlog.event_data.NewProcessName" in dumped
    assert "process.name" in dumped
    assert "process.executable" in dumped


def test_indicator_pattern_queries_ecs_args():
    c = _client()
    c.hunt_by_timeframe("auditbeat-*", ["encoded_commands"], "now-1h")
    dumped = json.dumps(c.client.bodies[0])
    assert "winlog.event_data.CommandLine" in dumped
    assert "process.command_line" in dumped
    assert "process.args" in dumped


def test_process_clause_matches_the_process_value():
    c = _client()
    c.hunt_by_timeframe("auditbeat-*", ["credential_access"], "now-1h")
    dumped = json.dumps(c.client.bodies[0])
    # lsass/mimikatz/procdump are the credential_access processes; a wildcard for one
    # must target an ECS field, proving Linux reachability
    assert '"process.name": "*mimikatz*"' in dumped or '"process.name": "*lsass.exe*"' in dumped


def test_result_is_summarized_not_raw_dumped():
    # OBS27: a busy pattern's raw hits, nested under attack_patterns, can't be structurally
    # slimmed by limit_response_size -> hard-truncated to an unparseable string (575KB live).
    # Summarize + slim sample instead, keeping the response a compact valid dict.
    hits = [
        {
            "_index": "winlogbeat-x",
            "_id": str(i),
            "_score": 1.0,
            "sort": [i],
            "_source": {
                "@timestamp": "2026-07-04T10:00:00Z",
                "process": {"name": "powershell.exe"},
                "host": {"name": "WIN-01"},
                "user": {"name": "jdoe"},
                "winlog": {"event_data": {"CommandLine": "powershell -enc " + "A" * 500}},
            },
        }
        for i in range(400)
    ]
    c = ThreatHuntingClient.__new__(ThreatHuntingClient)
    c.logger = logging.getLogger("test")
    c.client = _FakeES(hits)
    out = c.hunt_by_timeframe("winlogbeat-*", ["suspicious_process"], "now-1h")
    resp = out.get("response", out)
    assert isinstance(resp, dict), "response must stay a parseable dict, not a truncated string"
    ap = resp["attack_patterns"]["suspicious_process"]
    assert ap["total_hits"] == 400
    assert "events" not in ap, "raw hits key must be gone"
    assert ap["summary"]["top_processes"][0]["value"] == "powershell.exe"
    assert len(ap["sample_events"]) == 10  # bounded sample
    assert "_index" not in ap["sample_events"][0]  # envelope stripped
    assert len(ap["sample_events"][0]["command_line"]) <= 200  # command line capped

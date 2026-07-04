"""hunt_by_timeframe process/command patterns must match Linux (auditbeat), not just Windows.

Regression (OBS26): every attack pattern's process/indicator clause queried only
winlog.event_data.* fields, so process-based hunts (suspicious_process, encoded_commands,
credential_access) returned 0 on auditbeat even during a live Linux intrusion.
"""
import json
import logging

from src.clients.common.threat_hunting import ThreatHuntingClient


class _FakeES:
    def __init__(self):
        self.bodies = []

    def search(self, index, body):
        self.bodies.append(body)
        return {"hits": {"total": {"value": 0}, "hits": []}}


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

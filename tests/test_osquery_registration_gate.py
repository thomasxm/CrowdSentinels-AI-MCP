"""Codex P2 fix: osquery tools must only be registered when they can ACTUALLY run.

The Fleet live-query path is unimplemented, so a Fleet-only configuration
(OSQUERY_FLEET_URL + OSQUERY_FLEET_TOKEN set, but no local osqueryi binary) must NOT
advertise osquery tools — every call would return "Fleet live query not implemented".
The server registration gate keys off OsqueryClient.can_execute, exercised here.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.clients.common.osquery_client import OsqueryClient


def _no_binary(monkeypatch):
    monkeypatch.setattr("src.clients.common.osquery_client.shutil.which", lambda _n: None)


def _has_binary(monkeypatch):
    monkeypatch.setattr(
        "src.clients.common.osquery_client.shutil.which", lambda _n: "/usr/bin/osqueryi"
    )


def test_fleet_only_is_configured_but_not_executable(monkeypatch):
    monkeypatch.setenv("OSQUERY_FLEET_URL", "https://fleet.example:8080")
    monkeypatch.setenv("OSQUERY_FLEET_TOKEN", "tok")
    _no_binary(monkeypatch)
    c = OsqueryClient()
    assert c.fleet_configured is True
    assert c.can_execute is False  # Fleet path unimplemented -> gate must NOT register
    assert c.mode == "fleet"


def test_fleet_only_live_query_reports_not_implemented(monkeypatch):
    monkeypatch.setenv("OSQUERY_FLEET_URL", "https://fleet.example:8080")
    monkeypatch.setenv("OSQUERY_FLEET_TOKEN", "tok")
    _no_binary(monkeypatch)
    c = OsqueryClient()
    res = c.live_query("SELECT pid FROM processes")
    assert res["success"] is False
    assert "not implemented" in res["error"].lower()


def test_local_binary_is_executable(monkeypatch):
    monkeypatch.delenv("OSQUERY_FLEET_URL", raising=False)
    monkeypatch.delenv("OSQUERY_FLEET_TOKEN", raising=False)
    _has_binary(monkeypatch)
    c = OsqueryClient()
    assert c.can_execute is True
    assert c.fleet_configured is False


def test_nothing_configured_is_not_executable(monkeypatch):
    monkeypatch.delenv("OSQUERY_FLEET_URL", raising=False)
    monkeypatch.delenv("OSQUERY_FLEET_TOKEN", raising=False)
    _no_binary(monkeypatch)
    c = OsqueryClient()
    assert c.can_execute is False
    assert c.fleet_configured is False

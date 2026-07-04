"""WS-1b — osquery auto-capture host-gate.

osqueryi runs on the analyst workstation, not the investigated (remote) victim.
A live IR captured ~88 of the analyst box's own accounts into a remote-host case.
Auto-capture is now gated: it proceeds only when the local box is confirmed to be
the investigation target (manifest.host matches the execution host) OR the operator
opts in via CROWDSENTINEL_OSQUERY_AUTOCAPTURE=1. The full results are always returned
to the caller; only the silent IoC-store capture is gated.
"""
from unittest.mock import MagicMock, patch

from src.storage.auto_capture import auto_capture_osquery_results


def _client(host=None):
    c = MagicMock()
    c.active_investigation = MagicMock()
    c.active_investigation.manifest.host = host
    c.active_investigation.manifest.name = "case"
    c.active_investigation_id = "INV-1"
    c.active_investigation.iocs.total_count = 5
    c.add_findings.return_value = {"iocs_added": 5}
    return c


def test_local_osquery_not_captured_into_unscoped_investigation(monkeypatch):
    monkeypatch.delenv("CROWDSENTINEL_OSQUERY_AUTOCAPTURE", raising=False)
    client = _client(host=None)
    with patch("src.storage.auto_capture.get_client", return_value=client):
        out = auto_capture_osquery_results({"data": [{"username": "kali"}]}, "osquery_users", execution_host="kali")
    assert out["capture_info"]["captured"] is False
    assert "analyst workstation" in out["capture_info"]["reason"]
    client.add_findings.assert_not_called()


def test_host_mismatch_not_captured(monkeypatch):
    monkeypatch.delenv("CROWDSENTINEL_OSQUERY_AUTOCAPTURE", raising=False)
    client = _client(host="ip-10-50-1-204")  # remote victim, not the local box
    with patch("src.storage.auto_capture.get_client", return_value=client):
        out = auto_capture_osquery_results({"data": [{"username": "kali"}]}, "osquery_users", execution_host="kali")
    assert out["capture_info"]["captured"] is False
    client.add_findings.assert_not_called()


def test_opt_in_flag_allows_capture(monkeypatch):
    monkeypatch.setenv("CROWDSENTINEL_OSQUERY_AUTOCAPTURE", "1")
    client = _client(host=None)
    with patch("src.storage.auto_capture.get_client", return_value=client):
        out = auto_capture_osquery_results({"data": [{"username": "kali"}]}, "osquery_users", execution_host="kali")
    assert out["capture_info"]["captured"] is True
    client.add_findings.assert_called_once()


def test_host_match_allows_capture(monkeypatch):
    monkeypatch.delenv("CROWDSENTINEL_OSQUERY_AUTOCAPTURE", raising=False)
    client = _client(host="kali")  # the local box IS the investigation target
    with patch("src.storage.auto_capture.get_client", return_value=client):
        out = auto_capture_osquery_results({"data": [{"username": "kali"}]}, "osquery_users", execution_host="kali")
    assert out["capture_info"]["captured"] is True
    client.add_findings.assert_called_once()


def test_no_active_investigation_unchanged():
    client = MagicMock()
    client.active_investigation = None
    with patch("src.storage.auto_capture.get_client", return_value=client):
        out = auto_capture_osquery_results({"data": []}, "osquery_users", execution_host="kali")
    assert out["capture_info"]["captured"] is False
    assert "No active investigation" in out["capture_info"]["reason"]


def test_real_manifest_carries_host_so_gate_matches_in_production(monkeypatch):
    """Codex P3 regression: InvestigationManifest previously had NO ``host`` field, so
    ``getattr(manifest, 'host', None)`` was always None outside MagicMock tests and the
    host-match branch was dead code. Prove the field now exists on a REAL manifest and
    that Investigation.create threads it, so same-host auto-capture actually fires."""
    monkeypatch.delenv("CROWDSENTINEL_OSQUERY_AUTOCAPTURE", raising=False)
    from src.storage.models import Investigation

    inv = Investigation.create(name="local box case", host="kali")
    assert inv.manifest.host == "kali"  # real pydantic field, not a mock artefact

    client = MagicMock()
    client.active_investigation = inv  # a REAL Investigation, not a MagicMock manifest
    client.active_investigation_id = inv.manifest.id
    client.add_findings.return_value = {"iocs_added": 1}
    with patch("src.storage.auto_capture.get_client", return_value=client):
        out = auto_capture_osquery_results(
            {"data": [{"username": "kali"}]}, "osquery_users", execution_host="kali"
        )
    assert out["capture_info"]["captured"] is True
    client.add_findings.assert_called_once()

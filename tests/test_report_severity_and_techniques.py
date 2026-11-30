"""Red #2 (severity floor) + Red #4 (techniques + timeline) for generate_investigation_report.

Before: a report built from investigation_id alone (no analysis_results) reported LOW severity
and all_techniques == [], with a timeline full of "Event unknown on unknown" heartbeat rows.
"""

from datetime import datetime, timezone
from types import SimpleNamespace

import src.storage.auto_capture as auto_capture
from src.clients.common.ioc_analysis import IoCAnalysisClient


def _client() -> IoCAnalysisClient:
    return object.__new__(IoCAnalysisClient)


def _mock_inv(monkeypatch, *, timeline=None, iocs=None, severity="high"):
    inv = SimpleNamespace(
        timeline=timeline or [],
        iocs=SimpleNamespace(iocs=iocs or []),
        manifest=SimpleNamespace(severity=SimpleNamespace(value=severity)),
    )
    monkeypatch.setattr(auto_capture, "get_client", lambda: SimpleNamespace(_get_investigation=lambda _id: inv))
    return inv


def _ioc(ioc_type, value, tags=None, context=None):
    return SimpleNamespace(type=SimpleNamespace(value=ioc_type), value=value, tags=tags or [], context=context or {})


def _tl(event_type, summary, host, technique=None, user=None):
    return SimpleNamespace(
        timestamp=datetime(2026, 6, 14, 18, 0, 0, tzinfo=timezone.utc),
        source="elasticsearch",
        tool="threat_hunt_search",
        event_type=event_type,
        summary=summary,
        host=host,
        user=user,
        mitre_technique=technique,
    )


# ---- Red #2: severity floor -------------------------------------------------


def test_severity_never_below_investigation_floor(monkeypatch):
    _mock_inv(monkeypatch, severity="high")
    report = _client().generate_investigation_report([], "ctx", investigation_id="INV-1")
    assert report["severity"] == "high"  # not "low"


def test_severity_floor_critical(monkeypatch):
    _mock_inv(monkeypatch, severity="critical")
    report = _client().generate_investigation_report([], "ctx", investigation_id="INV-2")
    assert report["severity"] == "critical"


def test_credential_access_technique_escalates_even_with_low_floor(monkeypatch):
    iocs = [_ioc("commandline", "reg save sam", tags=["T1003.002"])]
    _mock_inv(monkeypatch, iocs=iocs, severity="low")
    report = _client().generate_investigation_report([], "ctx", investigation_id="INV-3")
    # T1003.x credential dumping pushes the technique-derived severity to >= high, so the
    # report no longer reports LOW even though the case floor is "low" (the original bug).
    assert IoCAnalysisClient._severity_rank(report["severity"]) >= IoCAnalysisClient._severity_rank("high")


# ---- Red #4: techniques recovered from state --------------------------------


def test_techniques_recovered_from_ioc_tags(monkeypatch):
    iocs = [
        _ioc("commandline", "findstr /si pass", tags=["credential-access", "T1552.001"]),
        _ioc("file_path", "/opt/x", tags=["persistence"], context={"note": "maps to T1547.001"}),
    ]
    _mock_inv(monkeypatch, iocs=iocs, severity="high")
    report = _client().generate_investigation_report([], "ctx", investigation_id="INV-4")
    tids = {t["technique_id"] for t in report["all_techniques"]}
    assert {"T1552.001", "T1547.001"} <= tids  # recovered from tags AND context text
    by_id = {t["technique_id"]: t for t in report["all_techniques"]}
    # Every recovered technique carries a tactic key (resolved via the ATT&CK map; may be
    # "Unknown" for sub-techniques absent from the catalog — that is a catalog gap, not a bug).
    assert "tactic" in by_id["T1547.001"]
    assert by_id["T1547.001"]["tactic"] not in ("", "Unknown")  # T1547.001 IS in the catalog


def test_techniques_recovered_from_timeline(monkeypatch):
    tl = [_tl("process_create", "powershell ran", "victim01", technique="T1059.001", user="SYSTEM")]
    _mock_inv(monkeypatch, timeline=tl, severity="high")
    report = _client().generate_investigation_report([], "ctx", investigation_id="INV-5")
    assert any(t["technique_id"] == "T1059.001" for t in report["all_techniques"])


# ---- Red #4: timeline noise filter ------------------------------------------


def test_noise_timeline_rows_are_filtered(monkeypatch):
    noise = _tl("unknown", "Event unknown on unknown", "unknown")
    real = _tl("process_create", "powershell.exe ran", "victim01", technique="T1059.001", user="SYSTEM")
    _mock_inv(monkeypatch, timeline=[noise, real], severity="high")
    report = _client().generate_investigation_report([], "ctx", investigation_id="INV-6")
    summaries = [e["summary"] for e in report["timeline"]]
    assert "powershell.exe ran" in summaries
    assert "Event unknown on unknown" not in summaries


def test_noise_rows_do_not_pollute_scope(monkeypatch):
    # A pure-noise heartbeat row (unknown/unknown) is dropped AND does not add "unknown"
    # to affected_hosts; a real row's host/user are still counted.
    noise = _tl("unknown", "Event unknown on unknown", "unknown")
    real = _tl("process_create", "real ran", "victim01", technique="T1059.001", user="SYSTEM")
    _mock_inv(monkeypatch, timeline=[noise, real], severity="medium")
    report = _client().generate_investigation_report([], "ctx", investigation_id="INV-7")
    assert [e["summary"] for e in report["timeline"]] == ["real ran"]
    assert "unknown" not in report["affected_hosts"]
    assert "victim01" in report["affected_hosts"]
    assert "SYSTEM" in report["affected_users"]

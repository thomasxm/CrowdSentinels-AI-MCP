"""A3 — generate_investigation_report stops dropping inputs.

Before: string/untagged techniques became tactic "Unknown", the timeline stayed
empty, and recommendations were only echoed (never synthesized). The field report
showed "MITRE ATT&CK Tactics: Unknown" + empty timeline despite techniques passed.
"""
from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from src.clients.common.ioc_analysis import IoCAnalysisClient


def _client() -> IoCAnalysisClient:
    return object.__new__(IoCAnalysisClient)


def test_string_technique_resolves_real_tactic_not_unknown():
    analysis = {
        "iocs_found": [{"type": "ip", "value": "203.0.113.5"}],
        "mitre_attack_techniques": ["T1110"],  # bare string -> used to become "Unknown"
        "severity_assessment": "high",
    }
    report = _client().generate_investigation_report([analysis], "brute force")
    tactics = {t.get("tactic") for t in report["all_techniques"]}
    assert "Credential Access" in tactics
    assert "Unknown" not in report["executive_summary"]


def test_untagged_dict_technique_gets_tactic_backfilled():
    analysis = {"mitre_attack_techniques": [{"technique_id": "T1059.001", "count": 2}]}  # no tactic
    report = _client().generate_investigation_report([analysis], "ctx")
    t = next(t for t in report["all_techniques"] if t.get("technique_id") == "T1059.001")
    assert t.get("tactic") == "Execution"


def _fake_investigation_with_timeline():
    from src.storage.models import Severity, SourceType, TimelineEvent

    ev = TimelineEvent(
        timestamp=datetime(2026, 6, 12, 10, 0, tzinfo=timezone.utc),
        event_type="process",
        source=SourceType.ELASTICSEARCH,
        tool="threat_hunt_search",
        summary="sshd brute force",
        severity=Severity.HIGH,
        host="ip-10-50-1-111",
        user="root",
        mitre_technique="T1110",
    )
    inv = MagicMock()
    inv.manifest.id = "INV-1"
    inv.manifest.name = "range"
    inv.timeline = [ev]
    return inv


def test_investigation_id_merges_timeline_and_synthesizes_recs():
    inv = _fake_investigation_with_timeline()
    state = MagicMock()
    state._get_investigation.return_value = inv
    with patch("src.storage.auto_capture.get_client", return_value=state):
        report = _client().generate_investigation_report(
            [{"mitre_attack_techniques": ["T1110"]}], "ctx", investigation_id="INV-1"
        )
    assert report["timeline"], "investigation.timeline must be merged into the report"
    assert report["timeline"][0]["host"] == "ip-10-50-1-111"
    assert report["recommendations"], "recommendations must be synthesized when none supplied"
    assert "ip-10-50-1-111" in report["affected_hosts"]


def test_no_args_still_errors_gracefully_is_callable_without_investigation():
    # Backward-compat: analysis-only path unchanged.
    report = _client().generate_investigation_report(
        [{"severity_assessment": "low"}], "ctx"
    )
    assert report["timeline"] == []


# ---------------------------------------------------------------------------
# WS-1c — report de-noise: drop dict-ish/unknown identities, cap per-type floods
# ---------------------------------------------------------------------------


def test_report_drops_dictish_user_and_caps_volume():
    analysis = {
        "iocs_found": (
            [{"type": "user", "value": "{'selinux': {'user': 'snap.amazon-ssm-agent'}}"}]
            + [{"type": "user", "value": "unknown"}]
            + [{"type": "user", "value": "root"}]
            + [{"type": "registry_key", "value": f"HKLM\\Run\\k{i}"} for i in range(40)]
        ),
    }
    report = _client().generate_investigation_report([analysis], "ctx")

    users = [i["value"] for i in report["all_iocs"] if i["type"] == "user"]
    assert users == ["root"]  # dict-ish + "unknown" dropped, real user kept

    regs = [i for i in report["all_iocs"] if i["type"] == "registry_key"]
    assert len(regs) == 25  # per-type cap
    assert report["ioc_caps"]["registry_key"] == {"shown": 25, "total": 40}

    # affected_users must not carry the junk identities
    assert all("{" not in u and u.lower() != "unknown" for u in report["affected_users"])
    # capping is disclosed in the executive summary
    assert "capped" in report["executive_summary"]

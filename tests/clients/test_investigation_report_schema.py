"""Regression tests for generate_investigation_report schema tolerance.

Before the fix, generate_investigation_report only understood the canonical
analyze_search_results schema (iocs_found / mitre_attack_techniques /
severity_assessment / recommended_followup). Passing the condensed
threat_hunt_search output (iocs grouped-by-type / mitre_techniques /
summary.severity / recommended_followups) produced an empty, LOW-severity report.
"""

from src.clients.common.ioc_analysis import IoCAnalysisClient


def _client() -> IoCAnalysisClient:
    # Report generation is pure logic; skip __init__ (no Elasticsearch needed).
    return object.__new__(IoCAnalysisClient)


def test_condensed_hunt_schema_is_understood():
    hunt_output = {
        "summary": {"total_hits": 10000, "analyzed": 100, "severity": "critical"},
        "iocs": {
            "ip": [{"value": "218.38.121.33", "count": 5}],
            "hostname": [{"value": "EC2AMAZ-39RCJI1", "count": 200}],
            "user": [{"value": "SYSTEM", "count": 24}],
        },
        "mitre_techniques": [
            {"technique_id": "T1003.001", "technique_name": "LSASS Memory", "tactic": "Credential Access", "count": 3},
            "T1218.011",
        ],
        "recommended_followups": ["Isolate host", "Rotate creds"],
    }
    report = _client().generate_investigation_report([hunt_output], "Windows hunt")

    assert report["severity"] == "critical"
    assert len(report["all_iocs"]) == 3
    assert len(report["all_techniques"]) == 2
    assert "EC2AMAZ-39RCJI1" in report["affected_hosts"]
    assert report["recommendations"] == ["Isolate host", "Rotate creds"]
    assert report["executive_summary"]  # non-empty


def test_canonical_schema_still_works():
    canonical = {
        "iocs_found": [{"type": "ip", "value": "10.0.0.1"}],
        "mitre_attack_techniques": [{"technique_id": "T1059.001", "count": 2}],  # no "tactic" key
        "severity_assessment": "high",
        "recommended_followup": ["check X"],
    }
    report = _client().generate_investigation_report([canonical], "ctx")

    assert report["severity"] == "high"
    assert len(report["all_iocs"]) == 1
    assert report["executive_summary"]  # must not KeyError on missing "tactic"


def test_malformed_inputs_do_not_crash():
    hunt_output = {"summary": {"severity": "critical"}, "iocs": {"ip": [{"value": "1.1.1.1"}]}}
    report = _client().generate_investigation_report([hunt_output, None, "garbage", {}], "mixed")
    assert report["severity"] == "critical"


def test_coerce_ioc_list_handles_both_shapes():
    flat = IoCAnalysisClient._coerce_ioc_list([{"type": "ip", "value": "1.1.1.1"}, "2.2.2.2"])
    assert {"type": "ip", "value": "1.1.1.1"} in flat
    assert {"type": "unknown", "value": "2.2.2.2"} in flat

    grouped = IoCAnalysisClient._coerce_ioc_list({"hostname": [{"value": "h1"}], "user": ["u1"]})
    assert {"value": "h1", "type": "hostname"} in grouped
    assert {"type": "user", "value": "u1"} in grouped

    assert IoCAnalysisClient._coerce_ioc_list(None) == []


def test_investigation_id_merges_full_stored_ioc_set(monkeypatch):
    """With investigation_id, the report aggregates the investigation's FULL stored IoC set —
    not just the IoCs passed in analysis_results (fixes "5 in report vs N stored")."""
    from types import SimpleNamespace

    import src.storage.auto_capture as auto_capture

    stored = [
        SimpleNamespace(type=SimpleNamespace(value="ip"), value="9.9.9.9"),
        SimpleNamespace(type=SimpleNamespace(value="hostname"), value="victim01"),
        SimpleNamespace(type=SimpleNamespace(value="user"), value="root"),
    ]
    fake_inv = SimpleNamespace(timeline=[], iocs=SimpleNamespace(iocs=stored))
    monkeypatch.setattr(
        auto_capture,
        "get_client",
        lambda: SimpleNamespace(_get_investigation=lambda _id: fake_inv),
    )

    canonical = {"iocs_found": [{"type": "ip", "value": "1.1.1.1"}], "severity_assessment": "high"}
    report = _client().generate_investigation_report([canonical], "ctx", investigation_id="INV-X")

    values = {i["value"] for i in report["all_iocs"]}
    assert {"1.1.1.1", "9.9.9.9", "victim01", "root"} <= values  # analysis + stored, merged + deduped
    assert "victim01" in report["affected_hosts"]
    assert "root" in report["affected_users"]


def test_executive_summary_is_prose_and_headline_retained():
    """executive_summary is multi-sentence prose; the one-line structured form is kept as headline."""
    canonical = {
        "iocs_found": [{"type": "ip", "value": "1.1.1.1"}, {"type": "hostname", "value": "h1"}],
        "mitre_attack_techniques": [{"technique_id": "T1059.004", "tactic": "Execution"}],
        "severity_assessment": "high",
        "recommended_followup": ["isolate h1"],
    }
    report = _client().generate_investigation_report([canonical], "Linux intrusion on h1")

    es = report["executive_summary"]
    assert es.count(".") >= 2  # prose, multiple sentences — not a one-liner
    assert "HIGH" in es.upper()
    assert "T1059.004" in es
    assert report["headline"].startswith("SEVERITY:")  # structured one-liner retained

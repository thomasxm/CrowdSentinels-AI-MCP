"""Every investigation report carries a Pyramid of Pain ranking and a Diamond Model, built from
its own evidence (a live hunt wrote them by hand instead of from the case data)."""

from __future__ import annotations

import pytest

from src.clients.common.ioc_analysis import IoCAnalysisClient
from src.clients.common.report_frameworks import MAX_VALUES, diamond_model, pyramid_of_pain

IOCS = [
    {"type": "hash", "value": "a" * 64},
    {"type": "ip", "value": "104.20.23.154"},
    {"type": "ip", "value": "10.50.1.100"},
    {"type": "domain", "value": "telemetry-123456.example.com"},
    {"type": "file_path", "value": r"C:\ProgramData\Microsoft\Windows\Caches\SysCacheSvc.exe"},
    {"type": "process", "value": "bitsadmin.exe"},
    {"type": "commandline", "value": "powershell -enc SQBFAFgA"},
    {"type": "hostname", "value": "EC2AMAZ-2IQ6IDI"},
    {"type": "user", "value": "SYSTEM"},
]
TECHNIQUES = [
    {"technique_id": "T1059.001", "technique_name": "PowerShell", "tactic": "Execution"},
    {"technique_id": "T1197", "technique_name": "BITS Jobs", "tactic": "Defense Evasion"},
]


def _levels(ranking):
    return {r["name"]: r for r in ranking}


def test_the_pyramid_ranks_highest_pain_first_with_techniques_at_the_top():
    ranking = pyramid_of_pain(IOCS, TECHNIQUES)["ranking"]
    assert [r["level"] for r in ranking] == [6, 5, 4, 3, 2, 1]
    assert ranking[0]["name"] == "TTPs" and "T1059.001 PowerShell" in ranking[0]["examples"]
    assert ranking[-1] == {"level": 1, "name": "Hash values", "difficulty": "Trivial", "count": 1,
                           "examples": ["a" * 64]}  # fmt: skip


def test_the_cases_own_hosts_and_users_are_not_adversary_indicators():
    artifacts = _levels(pyramid_of_pain(IOCS, TECHNIQUES)["ranking"])["Network/host artifacts"]
    assert artifacts["count"] == 1 and "EC2AMAZ-2IQ6IDI" not in artifacts["examples"]


def test_untyped_iocs_are_placed_only_when_their_shape_is_unambiguous():
    untyped = [{"type": "unknown", "value": "185.220.101.4"}, {"type": "unknown", "value": r"C:\Users\Public\evil.exe"},
               {"type": "other", "value": "http://bad.example.net/x"}]  # fmt: skip
    levels = _levels(pyramid_of_pain(untyped, [])["ranking"])
    assert levels["IP addresses"]["examples"] == ["185.220.101.4"]
    assert levels["Network/host artifacts"]["examples"] == [r"C:\Users\Public\evil.exe"]
    assert levels["Domain names"]["examples"] == ["http://bad.example.net/x"]  # a URL ranks with domains
    d = diamond_model(untyped, [], [], [])
    assert d["infrastructure"]["public"]["values"] == ["185.220.101.4", "http://bad.example.net/x"]


@pytest.mark.parametrize("value", ["lsass.dmp", "ntds.dit", "shell.php", "invoice.docm", "john.smith", "web01.prod",
                                   "evil.zip", "e" * 64, "/api/login", "//evil.com/x", "SysCacheSvc as SYSTEM"])  # fmt: skip
def test_ambiguous_untyped_values_are_unclassified_not_guessed(value):
    result = pyramid_of_pain([{"type": "unknown", "value": value}], [])
    assert result["ranking"] == [] and result["unclassified"]["examples"] == [value]
    assert diamond_model([{"type": "unknown", "value": value}], [], [], [])["unplaced"]["values"] == [value]


@pytest.mark.parametrize(
    ("declared", "level"), [("process_name", 5), ("file_hash", 1), ("c2_domain", 3), ("cmdline", 6)]
)
def test_other_tools_declared_types_are_mapped_not_dropped(declared, level):
    ranking = pyramid_of_pain([{"type": declared, "value": "x1"}], [])["ranking"]
    assert ranking[0]["level"] == level
    assert "unplaced" not in diamond_model([{"type": declared, "value": "x1"}], [], [], [])


@pytest.mark.parametrize("value", ["http://[evil.example/x", "http://[abc]/", "http://ex\uff03ample.com/"])
def test_a_malformed_url_never_breaks_the_frameworks(value):
    iocs = [{"type": "url", "value": value}]
    assert pyramid_of_pain(iocs, [])["ranking"][0]["name"] == "Domain names"
    assert diamond_model(iocs, [], [], [])["infrastructure"]["unreadable"]["values"] == [value]


def test_the_pyramid_counts_unique_values_and_caps_examples():
    many = [{"type": "ip", "value": f"203.0.113.{n}"} for n in range(20)]
    ranking = pyramid_of_pain(many + many, [])["ranking"]
    assert len(ranking) == 1 and ranking[0]["count"] == 20 and len(ranking[0]["examples"]) == 3


def test_the_diamond_fills_each_vertex_from_the_evidence():
    d = diamond_model(IOCS, TECHNIQUES, ["EC2AMAZ-2IQ6IDI"], ["SYSTEM"])
    assert d["adversary"].startswith("Not attributed")
    assert d["capability"]["techniques"] == {"total": 2, "values": ["T1059.001 PowerShell", "T1197 BITS Jobs"]}
    assert "bitsadmin.exe" in d["capability"]["tools_and_artifacts"]["values"]
    assert d["infrastructure"]["public"]["values"] == ["104.20.23.154", "telemetry-123456.example.com"]
    assert d["infrastructure"]["non_public"]["values"] == ["10.50.1.100"]
    assert d["target"] == {"hosts": {"total": 1, "values": ["EC2AMAZ-2IQ6IDI"]},
                           "users": {"total": 1, "values": ["SYSTEM"]}}  # fmt: skip
    assert d["gaps"] == ["adversary"]


@pytest.mark.parametrize("value", ["http://10.0.0.5/x", "dc01.corp.local", "fileserver", "admin@corp.internal",
                                   "10.0.0.5/x", "10.0.0.5:443", "x@[10.0.0.5]", "224.0.0.251", "http://[fe80::1]/",
                                   "192.0.2.1"])  # fmt: skip
def test_non_public_addresses_and_names_are_not_public_infrastructure(value):
    infra = diamond_model([{"type": "url", "value": value}], [], [], [])["infrastructure"]
    assert infra["non_public"]["values"] == [value] and infra["public"]["total"] == 0


def test_vertices_show_their_totals_and_list_hosts_in_a_stable_order():
    hosts = {f"host-{n:02d}" for n in range(25)}
    target = diamond_model([], [], list(hosts), [])["target"]["hosts"]
    assert target["total"] == 25 and len(target["values"]) == MAX_VALUES
    assert target["values"] == sorted(hosts)[:MAX_VALUES]


def test_an_empty_case_says_which_vertices_have_no_evidence():
    assert diamond_model([], [], [], [])["gaps"] == ["adversary", "capability", "infrastructure", "target"]
    assert pyramid_of_pain([], [])["ranking"] == []


def test_odd_values_never_crash_the_report():
    odd = [{"type": None, "value": {"a": 1}}, {"value": ["x"]}, {"type": "ip"}, "bare", None,
           {"type": "hash", "value": 12345}]  # fmt: skip
    assert pyramid_of_pain(odd, [{"name": "no id"}, "T1003"])["ranking"]
    assert diamond_model(odd, [{"name": "no id"}], [None, 7], [None])["target"]["hosts"]["values"] == ["7"]


def _client() -> IoCAnalysisClient:
    return object.__new__(IoCAnalysisClient)  # report building is pure logic


def test_every_report_carries_both_sections_and_keeps_its_existing_ones():
    analysis = {"iocs_found": IOCS, "mitre_attack_techniques": TECHNIQUES, "severity_assessment": "high"}
    report = _client().generate_investigation_report([analysis], "Windows hunt")
    for key in ("report_id", "executive_summary", "all_iocs", "all_techniques", "affected_hosts", "severity",
                "recommendations", "timeline"):  # fmt: skip
        assert key in report, key
    assert report["pyramid_of_pain"]["ranking"][0]["name"] == "TTPs"
    assert report["diamond_model"]["target"]["hosts"]["values"] == ["EC2AMAZ-2IQ6IDI"]


def test_a_report_from_bare_string_iocs_places_them_by_value():
    analysis = {"iocs_found": ["185.220.101.4", r"C:\Users\Public\evil.exe"], "severity_assessment": "high"}
    report = _client().generate_investigation_report([analysis], "untyped IoCs")
    assert _levels(report["pyramid_of_pain"]["ranking"])["IP addresses"]["examples"] == ["185.220.101.4"]
    assert report["diamond_model"]["infrastructure"]["public"]["values"] == ["185.220.101.4"]


def test_a_malformed_url_from_an_attacker_command_line_never_breaks_the_report():
    analysis = {"iocs_found": [{"type": "url", "value": "http://[evil.example/x"}], "severity_assessment": "high"}
    report = _client().generate_investigation_report([analysis], "malformed URL")
    assert report["diamond_model"]["infrastructure"]["unreadable"]["values"] == ["http://[evil.example/x"]


def test_a_framework_failure_never_costs_the_analyst_the_report(monkeypatch):
    import src.clients.common.ioc_analysis as ioc_analysis

    def boom(*_args, **_kwargs):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(ioc_analysis, "pyramid_of_pain", boom)
    report = _client().generate_investigation_report([{"iocs_found": IOCS, "severity_assessment": "high"}], "x")
    assert report["severity"] and report["all_iocs"]
    assert (
        report["pyramid_of_pain"]
        == report["diamond_model"]
        == {"error": "could not be built from this evidence (RuntimeError)"}
    )


def test_a_wrapped_mcp_search_answer_is_analysed_not_reported_clean():
    """search_documents over MCP answers {"response": <ES result>, "metadata": ...}; the analyser
    used to see no events in it and call a seeded brute force 'No suspicious activity'."""
    es = {"hits": {"total": {"value": 1}, "hits": [{"_source": {
        "@timestamp": "2026-11-30T14:31:00Z", "event": {"code": "4625"}, "source": {"ip": "203.0.113.66"},
        "host": {"name": "WIN-01"}, "user": {"name": "administrator"}}}]}}  # fmt: skip
    wrapped = {"response": es, "metadata": {"size_bytes": 300, "truncated": False}}
    direct = _client().analyze_search_results(es, "brute force")
    via_mcp = _client().analyze_search_results(wrapped, "brute force")
    assert via_mcp["summary"]["total_events"] == direct["summary"]["total_events"] == 1
    assert {i["value"] for i in via_mcp["iocs_found"]} == {i["value"] for i in direct["iocs_found"]}
    assert "203.0.113.66" in {i["value"] for i in via_mcp["iocs_found"]}


def _big_es_result(n: int) -> dict:
    hit = {"_source": {"@timestamp": "2026-11-30T14:31:00Z", "event": {"code": "4625"},
                       "source": {"ip": "203.0.113.66"}, "host": {"name": "WIN-01"},
                       "message": "An account failed to log on. " * 40}}  # fmt: skip
    return {"hits": {"total": {"value": n}, "hits": [hit] * n}}


def test_a_search_answer_cut_by_the_size_limit_is_not_reported_clean():
    """Over the size limit the MCP layer turns the answer into a cut-off string; the analyser
    used to read no events in it and report a large hunt as 'No suspicious activity'."""
    from src.utils.response_handler import limit_response_size

    wrapped = limit_response_size(_big_es_result(40))
    assert isinstance(wrapped["response"], str) and wrapped["metadata"]["truncated"]  # the real MCP shape
    result = _client().analyze_search_results(wrapped, "brute force")
    assert result["severity_assessment"] == "unknown"
    assert result["summary"]["status"].startswith("Not analysed")
    assert "size limit" in result["summary"]["status"]


@pytest.mark.parametrize("value", [{"took": 3}, {"response": None}, "not a search result", None, []])
def test_input_that_is_not_a_search_result_is_not_reported_clean(value):
    result = _client().analyze_search_results(value, "x")
    assert result["severity_assessment"] == "unknown"
    assert result["summary"]["status"].startswith("Not analysed")


def test_an_events_answer_is_analysed_like_a_hits_answer():
    """eql_search, hunt_for_ioc and search_with_lucene answer {"total_hits", "events"}; the
    analyser read no events in it and called every EQL hunt clean."""
    from src.utils.response_handler import limit_response_size

    hits = _big_es_result(2)["hits"]["hits"]
    eql = {"total_hits": 2, "events": hits, "execution_time_ms": 3}
    lucene = limit_response_size({"lucene_query": "event.code:4625", "total_hits": 2, "events": hits})
    direct = _client().analyze_search_results({"hits": {"total": {"value": 2}, "hits": hits}}, "x")
    for answer in (eql, lucene, {"response": eql, "metadata": {"truncated": False}}):
        result = _client().analyze_search_results(answer, "brute force")
        assert result["summary"]["total_events"] == 2, result["summary"]
        assert result["severity_assessment"] == direct["severity_assessment"] != "unknown"
        assert {i["value"] for i in result["iocs_found"]} == {i["value"] for i in direct["iocs_found"]}


def test_a_failed_search_is_not_reported_clean():
    """`crowdsentinel hunt -o json` writes {"error": ..., "query_used": ...} when ES refuses the
    query; piped into `analyse` it read as zero events and 'No suspicious activity'."""
    failed = {"error": "BadRequestError(400, 'search_phase_execution_exception')", "query_used": {"size": 10}}
    result = _client().analyze_search_results(failed, "x")
    assert result["severity_assessment"] == "unknown"
    assert result["summary"]["status"].startswith("Not analysed: the search failed (BadRequestError(400")


def test_a_search_with_no_hits_is_still_reported_clean():
    empty = {"hits": {"total": {"value": 0}, "hits": []}}
    for value in (empty, {"response": empty, "metadata": {"truncated": False}}):
        result = _client().analyze_search_results(value, "x")
        assert result["summary"]["status"] == "No suspicious activity detected"
        assert result["severity_assessment"] == "low"

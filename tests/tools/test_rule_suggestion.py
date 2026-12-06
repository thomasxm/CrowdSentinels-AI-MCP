"""Which detection rules fit an index's data (src/tools/rule_suggestion.py).

2026-12-05, live range: on winlogbeat-* (Sysmon, Security, PowerShell) suggest_rules_for_data offered
15 Security/System and 5 PowerShell rules and no Sysmon process-creation, registry, DNS or network
rule; 22 rules ran and none fired, though the planted attack was all Sysmon events 1, 3, 13 and 22.
"""

from __future__ import annotations

import json
import time
from types import SimpleNamespace

from src.tools import rule_suggestion as rs


def _rule(rule_id: str, query: str):
    return SimpleNamespace(rule_id=rule_id, query=query)


def test_sysmon_event_ids_map_to_their_rule_categories():
    profile = {
        "sysmon_codes": {"1": 361, "13": 60, "12": 8, "22": 58, "3": 26, "999": 4},
        "security_codes": {"4688": 13, "4624": 40},
        "channels": {"Windows PowerShell": 3408, "Microsoft-Windows-Bits-Client/Operational": 5},
    }
    assert rs.extra_log_sources(profile) == {
        "process_creation": 374, "registry": 68, "dns_query": 58, "network_connection": 26,
        "powershell": 3408, "builtin": 5,
    }  # fmt: skip


def test_the_profile_counts_the_whole_index_and_collects_the_programs_that_ran():
    available = {"winlog.channel", "event.code", "process.executable", "winlog.event_data.Image",
                 "winlog.event_data.Image.keyword"}  # fmt: skip
    aggs = rs.profile_aggs(available)
    assert aggs["channels"]["terms"]["field"] == "winlog.channel"
    assert aggs["sysmon_codes"]["filter"] == {"term": {"winlog.channel": rs.SYSMON_CHANNEL}}
    assert {a["terms"]["field"] for k, a in aggs.items() if k.startswith("programs_")} == {
        "process.executable", "winlog.event_data.Image.keyword",
    }  # fmt: skip
    result = {
        "channels": {"buckets": [{"key": rs.SYSMON_CHANNEL, "doc_count": 894}]},
        "sysmon_codes": {"doc_count": 894, "codes": {"buckets": [{"key": "1", "doc_count": 361}]}},
        "programs_1": {"buckets": [{"key": "C:\\Windows\\System32\\bitsadmin.exe", "doc_count": 3}]},
        "programs_4": {"buckets": [{"key": "/usr/bin/curl", "doc_count": 9}]},
    }
    profile = rs.profile_from_aggs(result)
    assert profile["channels"] == {rs.SYSMON_CHANNEL: 894} and profile["sysmon_codes"] == {"1": 361}
    assert profile["programs"] == {"bitsadmin.exe", "curl"}


def test_a_rule_for_a_rare_program_that_ran_ranks_before_one_for_a_common_one():
    rules = [
        _rule("ps_lucene", r"process.executable:*\\powershell.exe AND process.command_line:*-enc*"),
        _rule("ps2_lucene", r"process.executable:*\\powershell.exe AND process.command_line:*iex*"),
        _rule("ps3_lucene", r"process.executable:*\\powershell.exe AND process.command_line:*hidden*"),
        _rule("bits_lucene", r"process.executable:*\\bitsadmin.exe AND process.command_line:*/transfer*"),
        _rule("mshta_lucene", r"process.parent.executable:*\\mshta.exe AND process.executable:*\\bitsadmin.exe"),
        _rule("no_program_lucene", "registry.path:*CurrentVersion\\\\Run*"),
        _rule("never_ran_lucene", r"process.executable:*\\certutil.exe"),
    ]
    ranked = [r.rule_id for r, _ in rs.rank_rules(rules, {"powershell.exe", "bitsadmin.exe"})]
    assert ranked[0] == "bits_lucene"  # all its programs ran, and few rules name bitsadmin
    assert ranked.index("mshta_lucene") < ranked.index("no_program_lucene")  # half its programs ran
    assert ranked[-2:] == ["no_program_lucene", "never_ran_lucene"]


def test_programs_a_rule_excludes_are_not_programs_it_looks_for():
    lucene = r"process.parent.executable:*\\mshta.exe AND NOT process.executable:(*\\svchost.exe OR *\\csrss.exe)"
    eql = 'process where process.name : "x.exe" and not process.parent.name : ("svchost.exe", "a.exe") and not (b == 1)'
    assert "svchost" not in rs.without_negations(lucene) and "mshta.exe" in rs.without_negations(lucene)
    assert "svchost" not in rs.without_negations(eql) and '"x.exe"' in rs.without_negations(eql)
    ranked = rs.rank_rules([_rule("r_lucene", lucene)], {"svchost.exe", "csrss.exe"})
    assert ranked == [(ranked[0][0], [])]  # only its excluded programs ran: no fit


def test_one_form_per_rule_and_categories_share_the_list():
    a = [(_rule("x_lucene", ""), []), (_rule("x_eql", ""), []), (_rule("y_eql", ""), [])]
    assert [r.rule_id for r, _ in rs.one_form_each(a)] == ["x_lucene", "y_eql"]
    assert rs.share_out([[1, 2, 3], ["a"], [7, 8]], per_group=2, total=4) == [1, "a", 7, 2]
    assert rs.share_out([[1, 2, 3]], per_group=5, total=40) == [1, 2, 3]


def test_aggregatable_prefers_the_keyword_subfield_of_a_text_field():
    assert rs.aggregatable("winlog.channel", {"winlog.channel", "winlog.channel.keyword"}) == "winlog.channel.keyword"
    assert rs.aggregatable("event.code", {"event.code"}) == "event.code"
    assert rs.aggregatable("agent.type", {"event.code"}) is None
    assert rs.program_name("C:\\Windows\\System32\\CMD.EXE") == "cmd.exe"


# --- test-running the candidates (count_rule_hits) ---


class _FakeMapper:
    def get_index_fields(self, index):
        return {"process.executable", "process.command_line", "@timestamp"}

    def get_searchable_fields(self, index):
        return self.get_index_fields(index) | {"process.command_line.keyword"}

    def get_query_field_counts(self, index, query, available):
        return {}

    def adapt_lucene(self, query, available, counts=None):
        return {"query": query, "substitutions": {}, "unresolved": [], "not_applicable": "nope" in query}


class _FakeClient:
    """msearch: a rule fires when its query contains 'fire'; eql_search: likewise."""

    def __init__(self, fail_batches=0):
        self.requests: list[list] = []
        self.fail_batches = fail_batches
        self.eql_calls = 0

    def msearch(self, body, index, max_concurrent_searches=None, params=None):
        self.requests.append(body)
        if self.fail_batches:
            self.fail_batches -= 1
            raise TimeoutError("read timed out")
        bodies = body[1::2]
        return {"responses": [{"hits": {"total": {"value": 3 if "fire" in json.dumps(b) else 0}}} for b in bodies]}


class _FakeSearch:
    def __init__(self, client):
        self.client, self.field_mapper = client, _FakeMapper()
        self.eql_options: list = []

    def eql_search(self, index, query, size, start_time=None, transport_options=None):
        self.client.eql_calls += 1
        self.eql_options.append(transport_options)
        if "slow" in query:
            time.sleep(0.2)
        if "boom" in query:
            raise RuntimeError("parsing_exception")
        return {"total_hits": 2 if "fire" in query else 0, "events": []}


def _typed(rule_id, query, rule_type):
    return SimpleNamespace(rule_id=rule_id, query=query, rule_type=rule_type)


def test_the_candidates_are_test_run_in_batches_and_the_ones_that_fire_come_back():
    rules = [
        _typed(f"r{i}_lucene", f"process.executable:{'fire' if i % 10 == 0 else 'x'}", "lucene") for i in range(60)
    ]
    rules.append(_typed("gone_lucene", "nope:1", "lucene"))  # its fields are not here: not sent
    client = _FakeClient()
    out = rs.count_rule_hits(_FakeSearch(client), rules, "winlogbeat-*", timeframe_minutes=1440)
    assert out["hits"] == {f"r{i}_lucene": 3 for i in range(0, 60, 10)}
    assert out["tested"] == 61 and out["of"] == 61 and out["errors"] == 0 and out["stopped"] is None
    assert [len(r) // 2 for r in client.requests] == [rs.SWEEP_CHUNK, rs.SWEEP_CHUNK, 60 - 2 * rs.SWEEP_CHUNK]
    sent = client.requests[0][1]
    assert sent["size"] == 0 and sent["timeout"] == rs.SWEEP_SEARCH_TIMEOUT
    assert sent["query"]["bool"]["filter"] == [{"range": {"@timestamp": {"gte": "now-1440m"}}}]


def test_eql_only_rules_are_test_run_through_eql_search():
    rules = [_typed("a_eql", "process where fire", "eql"), _typed("b_eql", "process where x", "eql"),
             _typed("c_eql", "boom", "eql")]  # fmt: skip
    search = _FakeSearch(_FakeClient())
    out = rs.count_rule_hits(search, rules, "winlogbeat-*")
    assert out["hits"] == {"a_eql": 2} and out["errors"] == 1
    assert out["tested"] == 2 and out["tested_ids"] == ["a_eql", "b_eql"]  # the failed one stays untested
    assert search.client.eql_calls == 3 and search.client.requests == []
    assert search.eql_options[0] == {"request_timeout": rs.EQL_REQUEST_SECONDS, "retry_on_timeout": False}


def test_a_failed_batch_is_skipped_and_two_in_a_row_stop_the_run():
    rules = [_typed(f"r{i}_lucene", "fire", "lucene") for i in range(3 * rs.SWEEP_CHUNK)]
    one = rs.count_rule_hits(_FakeSearch(_FakeClient(fail_batches=1)), rules, "i")
    assert one["stopped"] is None and one["errors"] == rs.SWEEP_CHUNK and len(one["hits"]) == 2 * rs.SWEEP_CHUNK
    two = rs.count_rule_hits(_FakeSearch(_FakeClient(fail_batches=2)), rules, "i")
    assert "two test batches failed" in two["stopped"] and two["hits"] == {}


def test_the_run_stops_on_memory_pressure_or_when_its_time_is_up():
    rules = [_typed(f"r{i}_lucene", "fire", "lucene") for i in range(2 * rs.SWEEP_CHUNK)]
    pressed = rs.count_rule_hits(_FakeSearch(_FakeClient()), rules, "i", pressure=lambda: "heap at 95%")
    assert pressed["stopped"] == "heap at 95%" and pressed["tested"] == 0
    late = rs.count_rule_hits(_FakeSearch(_FakeClient()), rules, "i", budget_seconds=0)
    assert "time budget" in late["stopped"] and late["tested"] == 0


def test_testable_forms_prefers_lucene_and_keeps_eql_only_rules():
    by_id = {
        "a_lucene": _typed("a_lucene", "", "lucene"), "a_eql": _typed("a_eql", "", "eql"),
        "b_eql": _typed("b_eql", "", "eql"), "c_esql": _typed("c_esql", "", "esql"),
    }  # fmt: skip
    picked = rs.testable_forms([by_id["a_eql"], by_id["b_eql"], by_id["c_esql"]], by_id)
    assert [r.rule_id for r in picked] == ["a_lucene", "b_eql"]


def test_a_suggestion_is_compact_and_carries_its_hits():
    rule = SimpleNamespace(rule_id="x_eql", display_name="X", log_source="process_creation",
                           mitre_tactics={"execution", "defense_evasion"})  # fmt: skip
    entry = rs.suggestion_entry(rule, ["a.exe", "b.exe", "c.exe", "d.exe", "e.exe", "f.exe"], hits=4)
    assert entry == {
        "rule_id": "x_eql", "name": "X", "log_source": "process_creation",
        "mitre_tactics": ["defense_evasion", "execution"], "fits_programs": ["a.exe", "b.exe", "c.exe", "d.exe", "e.exe"],
        "hits": 4,
    }  # fmt: skip
    assert rs.base_id("x_eql") == rs.base_id("x_lucene") == "x"


# --- review of the test-run, 2026-12-06 ---


class _TimedOutClient(_FakeClient):
    def msearch(self, body, index, max_concurrent_searches=None, params=None):
        self.requests.append(body)
        return {"responses": [{"timed_out": True, "hits": {"total": {"value": 0}}} for _ in body[1::2]]}


def test_a_search_that_timed_out_is_an_error_and_stays_untested():
    out = rs.count_rule_hits(_FakeSearch(_TimedOutClient()), [_typed("slow_lucene", "x", "lucene")], "i")
    assert out["errors"] == 1 and out["tested"] == 0 and out["tested_ids"] == [] and out["hits"] == {}


def test_tested_ids_are_the_rules_that_really_ran_when_the_run_stops_early():
    """Lucene runs first, EQL after: the old count-prefix of the mixed list marked EQL rules that
    never ran as tried and silent Lucene ones as untested."""
    rules = []
    for i in range(30):
        rules.append(_typed(f"e{i}_eql", "process where x", "eql"))
        rules.append(_typed(f"l{i}_lucene", "process.executable:x", "lucene"))
    calls = {"n": 0}

    def pressure():
        calls["n"] += 1
        return "heap at 95%" if calls["n"] > 1 else None

    out = rs.count_rule_hits(_FakeSearch(_FakeClient()), rules, "i", pressure=pressure)
    assert out["stopped"] == "heap at 95%"
    assert out["tested_ids"] == [f"l{i}_lucene" for i in range(rs.SWEEP_CHUNK)]


def test_eql_rules_check_the_time_budget_before_each_one():
    rules = [_typed(f"s{i}_eql", "process where slow", "eql") for i in range(40)]
    started = time.monotonic()
    out = rs.count_rule_hits(_FakeSearch(_FakeClient()), rules, "i", budget_seconds=0.3)
    assert time.monotonic() - started < 0.8  # checked per chunk of 20 it took 1 s (5 rounds of 0.2 s)
    assert "time budget" in out["stopped"] and 0 < out["tested"] < 40


def test_bare_terms_get_the_keyword_subfields_of_text_fields():
    sent = rs._count_body(_typed("k_lucene", "*dpapi\\:\\:masterkey*", "lucene"), "i", _FakeMapper(),
                          (_FakeMapper().get_index_fields("i"), _FakeMapper().get_searchable_fields("i")), [])  # fmt: skip
    assert "process.command_line.keyword" in sent["query"]["bool"]["must"][0]["query_string"]["fields"]


def test_the_tool_stays_under_the_response_cap_when_hundreds_of_rules_fire():
    """2026-12-06 review: fired_not_listed had no limit; with ~300 rules firing the response passed
    the 32,000-character cap and was cut to a broken string."""
    from fastmcp import FastMCP

    from src.tools.rule_management import RuleManagementTools
    from src.utils import limit_response_size_if_needed

    rules = {
        f"windows_process_creation_proc_creation_win_rule_number_{i:04d}_lucene": SimpleNamespace(
            rule_id=f"windows_process_creation_proc_creation_win_rule_number_{i:04d}_lucene",
            display_name=f"Proc Creation Win Rule Number {i}", log_source="process_creation", rule_type="lucene",
            query="process.executable:fire", mitre_tactics={"execution"},
        )
        for i in range(300)
    }  # fmt: skip
    loader = SimpleNamespace(rules=rules, search_rules=lambda **kw: list(rules.values()))

    class _Search(_FakeSearch):
        def search_documents(self, index, body, raw=True):
            return {"hits": {"hits": [{"_source": {"winlog": {"channel": rs.SYSMON_CHANNEL}, "event": {"code": "1"},
                                                   "host": {"os": {"type": "windows"}}}}]},
                    "aggregations": {"sysmon_codes": {"codes": {"buckets": [{"key": "1", "doc_count": 9}]}}}}  # fmt: skip

    tools = RuleManagementTools.__new__(RuleManagementTools)
    tools.rule_loader, tools.search_client = loader, _Search(_FakeClient())
    tools._es_pressure = lambda: None
    mcp = FastMCP("t")
    tools.register_tools(mcp)
    out = mcp._tool_manager._tools["suggest_rules_for_data"].fn(index="winlogbeat-*", timeframe_minutes=1440)
    assert (
        out["rules_tested"]["fired"] == 300 and len(out["rules_tested"]["fired_not_listed"]) == rs.MAX_FIRED_NOT_LISTED
    )
    assert isinstance(limit_response_size_if_needed(out), dict)
    assert len(json.dumps(out)) < 32_000

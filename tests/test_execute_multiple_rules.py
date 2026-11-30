"""execute_multiple_rules returns a COMPACT, coverage-preserving batch summary.

Contract (after the response-size fix):
  - exact `hits` per rule (from ES total, independent of how many docs are fetched)
  - `distinct_iocs` aggregated across ALL matching events (ES terms aggs see every hit, not
    just the fetched window) — so a unique IoC can never be buried under a flood of repeats
  - a small DEDUPLICATED `sample_events` list (no full _source dumps that overflow the cap)

Lucene rules run via search_documents(raw=True) with aggregations; EQL rules (no aggs) dedup
the returned sequence events. Both must report correct hit counts in a batch sweep — the
original regression was Lucene rules reporting 0/0 in a batch while solo execution found them.
"""

from types import SimpleNamespace

from src.tools.rule_management import RuleManagementTools


class FakeMCP:
    def __init__(self):
        self.tools = {}

    def tool(self, *a, **k):
        def deco(fn):
            self.tools[fn.__name__] = fn
            return fn

        return deco

    def resource(self, *a, **k):
        def deco(fn):
            return fn

        return deco


def _rule(rid, rtype):
    return SimpleNamespace(
        rule_id=rid,
        display_name=rid.upper(),
        rule_type=rtype,
        query="q",
        platform="linux",
        log_source="auditbeat",
        mitre_tactics={"defense_evasion"},
    )


class FakeLoader:
    def __init__(self, rules):
        self._rules = rules

    def get_rule(self, rid):
        return self._rules.get(rid)


class FakeSearch:
    """Lucene rules now go through search_documents(raw=True) returning a raw ES response with
    aggregations; EQL still returns the flat eql_search shape."""

    def __init__(self, raw_response=None):
        # Two base64 events share a signature (dedup to 1); curl is distinct. Aggregations
        # surface an IP (8.8.8.8) seen 40x AND a rare one (9.9.9.9) seen once.
        self._raw = raw_response or {
            "hits": {
                "total": {"value": 46},
                "hits": [
                    {"_source": {"@timestamp": "t1", "process": {"name": "base64"}, "host": {"name": "h"}}},
                    {"_source": {"@timestamp": "t2", "process": {"name": "base64"}, "host": {"name": "h"}}},
                    {"_source": {"@timestamp": "t3", "process": {"name": "curl"}, "destination": {"ip": "9.9.9.9"}}},
                ],
            },
            "aggregations": {
                "ioc__destination.ip": {
                    "buckets": [{"key": "8.8.8.8", "doc_count": 40}, {"key": "9.9.9.9", "doc_count": 1}]
                },
                "ioc__process.name": {
                    "buckets": [{"key": "base64", "doc_count": 30}, {"key": "curl", "doc_count": 16}]
                },
            },
        }

    def search_documents(self, index, body, raw=False):
        return self._raw

    def eql_search(self, index, query, start_time=None, size=100):
        return {"total_hits": 3, "events": [{"_source": {"process": {"name": "powershell"}}}]}


def _exec_tool(rules, search=None):
    tools = RuleManagementTools(FakeLoader(rules), search or FakeSearch())
    mcp = FakeMCP()
    tools.register_tools(mcp)
    return mcp.tools["execute_multiple_rules"]


def test_lucene_batch_reports_exact_hits_and_distinct_iocs():
    run = _exec_tool({"r_lucene": _rule("r_lucene", "lucene")})
    out = run(["r_lucene"], "auditbeat-*", 0, 5)
    assert out["total_hits"] == 46
    assert out["rules_with_findings"] == 1
    rule = out["results_by_rule"]["r_lucene"]
    assert rule["hits"] == 46
    # distinct IoCs come from aggregations (cover ALL 46 hits), not the 3 fetched docs.
    dest_ips = {b["value"] for b in rule["distinct_iocs"]["destination.ip"]}
    assert dest_ips == {"8.8.8.8", "9.9.9.9"}
    # Sample is deduplicated (the two identical base64 events collapse to one).
    assert {e.get("process.name") for e in rule["sample_events"]} == {"base64", "curl"}
    # No raw _source dump under the old "events" key.
    assert "events" not in rule


def test_flood_does_not_bury_a_rare_ioc():
    """User's concern: a unique indicator must not be lost under a flood of repeats."""
    flood = {
        "hits": {
            "total": {"value": 5000},
            # 4 identical flood events in the fetched window — no rare event among them.
            "hits": [{"_source": {"process": {"name": "noise"}}} for _ in range(4)],
        },
        "aggregations": {
            # The needle: a C2 IP seen once across all 5000 events, surfaced by the agg.
            "ioc__destination.ip": {
                "buckets": [{"key": "10.0.0.1", "doc_count": 4999}, {"key": "203.0.113.5", "doc_count": 1}]
            },
        },
    }
    run = _exec_tool({"r": _rule("r", "lucene")}, search=FakeSearch(flood))
    rule = run(["r"], "auditbeat-*", 0, 5)["results_by_rule"]["r"]
    assert rule["hits"] == 5000
    # Sample collapses the flood to a single distinct event...
    assert len(rule["sample_events"]) == 1
    # ...but the rare C2 IP STILL appears via the all-hits aggregation.
    rare = {b["value"] for b in rule["distinct_iocs"]["destination.ip"]}
    assert "203.0.113.5" in rare
    assert "sample_note" in rule  # tells the caller the sample is a subset


def test_eql_batch_still_reports_hits():
    run = _exec_tool({"r_eql": _rule("r_eql", "eql")})
    out = run(["r_eql"], "auditbeat-*", 0, 5)
    assert out["results_by_rule"]["r_eql"]["hits"] == 3
    assert out["total_hits"] == 3


def test_mixed_batch_aggregates_both_shapes():
    run = _exec_tool({"r_lucene": _rule("r_lucene", "lucene"), "r_eql": _rule("r_eql", "eql")})
    out = run(["r_lucene", "r_eql"], "auditbeat-*", 0, 5)
    assert out["total_hits"] == 49
    assert out["rules_with_findings"] == 2


def test_missing_rule_is_a_failure_not_a_crash():
    run = _exec_tool({})
    out = run(["nope"], "auditbeat-*", 0, 5)
    assert out["failed_rules"] == 1
    assert "error" in out["results_by_rule"]["nope"]


def test_long_rule_error_is_clipped():
    """A broken rule's multi-KB ES error must be clipped so a batch of them can't re-overflow
    the response cap (observed live: EQL verification_exception ~6 KB, repeated)."""

    class BoomSearch(FakeSearch):
        def eql_search(self, index, query, start_time=None, size=100):
            raise RuntimeError("x" * 5000)

    run = _exec_tool({"r": _rule("r", "eql")}, search=BoomSearch())
    rule = run(["r"], "auditbeat-*", 0, 5)["results_by_rule"]["r"]
    assert "error" in rule
    assert len(rule["error"]) < 600  # clipped, not 5000+
    assert rule["error"].endswith("…[truncated]")

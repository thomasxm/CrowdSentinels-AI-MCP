"""execute_multiple_rules must parse BOTH result shapes:
  - Lucene rules (search_with_lucene) nest results under "response"
  - EQL rules (eql_search) return them flat
Before the fix it only read the flat shape, so every Lucene rule reported 0 hits in a
batch sweep even though single execute_detection_rule found them (observed live: the
10-rule Linux pack returned 0/0 via execute_multiple_rules while base64 returned 46 solo).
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
        rule_id=rid, display_name=rid.upper(), rule_type=rtype, query="q",
        platform="linux", log_source="auditbeat", mitre_tactics={"defense_evasion"},
    )


class FakeLoader:
    def __init__(self, rules):
        self._rules = rules

    def get_rule(self, rid):
        return self._rules.get(rid)


class FakeSearch:
    """Lucene wraps under 'response'; EQL returns flat — exactly like the real clients."""

    def search_with_lucene(self, index, lucene_query, timeframe_minutes=None, size=100):
        return {"response": {"total_hits": 46, "events": [{"e": 1}, {"e": 2}]}, "metadata": {}}

    def eql_search(self, index, query, start_time=None, size=100):
        return {"total_hits": 3, "events": [{"e": 9}]}


def _exec_tool(rules):
    tools = RuleManagementTools(FakeLoader(rules), FakeSearch())
    mcp = FakeMCP()
    tools.register_tools(mcp)
    return mcp.tools["execute_multiple_rules"]


def test_lucene_batch_reports_hits():
    run = _exec_tool({"r_lucene": _rule("r_lucene", "lucene")})
    out = run(["r_lucene"], "auditbeat-*", 0, 5)
    assert out["total_hits"] == 46
    assert out["rules_with_findings"] == 1
    assert out["results_by_rule"]["r_lucene"]["hits"] == 46
    assert len(out["results_by_rule"]["r_lucene"]["events"]) == 2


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

"""validate_rule_for_data must flag rules whose queried fields are unpopulated.

Regression: validate only checked channel/event-code/log-source, never whether the
FIELDS the rule filters on are populated. So a rule filtering an empty structured
field (e.g. winlog.event_data.CommandLine on a feed that keeps the command line in
`message`) was reported "likely_compatible: true" and then matched 0 events.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))


def _register_validate(populated_fields: set[str]):
    from src.tools.rule_management import RuleManagementTools

    rule_loader = MagicMock()
    search_client = MagicMock()

    def _search(index=None, lucene_query=None, size=None):
        if lucene_query == "*":
            return {"events": []}  # no sample rows needed for the field check
        if lucene_query and lucene_query.startswith("_exists_:"):
            field = lucene_query.split(":", 1)[1]
            return {"total_hits": 100 if field in populated_fields else 0}
        return {}

    search_client.search_with_lucene = MagicMock(side_effect=_search)

    tools = RuleManagementTools(rule_loader, search_client)
    captured: dict = {}

    def mock_tool(*a, **k):
        def deco(func):
            captured[func.__name__] = func
            return func

        return deco

    mcp = MagicMock()
    mcp.tool = mock_tool
    tools.register_tools(mcp)
    return captured["validate_rule_for_data"], rule_loader


def _rule(query: str):
    return SimpleNamespace(
        query=query,
        rule_id="r1",
        display_name="R",
        platform="windows",
        log_source="powershell",
        rule_type="lucene",
    )


def test_unpopulated_field_makes_rule_incompatible():
    validate, loader = _register_validate(populated_fields={"powershell.file.script_block_text"})
    loader.get_rule.return_value = _rule("winlog.event_data.CommandLine:(*powershell* OR *iex*)")
    out = validate(rule_id="r1", index="winlogbeat-*")

    assert out["compatibility"]["likely_compatible"] is False
    issues = out["compatibility"]["issues"] or []
    assert any(i.get("issue") == "Required fields unpopulated" for i in issues), issues
    assert "winlog.event_data.CommandLine" in (out["data_analysis"]["unpopulated_rule_fields"] or [])


def test_populated_field_stays_compatible():
    validate, loader = _register_validate(populated_fields={"powershell.file.script_block_text"})
    loader.get_rule.return_value = _rule("powershell.file.script_block_text:(*IEX* OR *DownloadString*)")
    out = validate(rule_id="r1", index="winlogbeat-*")

    assert out["compatibility"]["likely_compatible"] is True
    assert out["data_analysis"]["unpopulated_rule_fields"] is None


def test_mixed_fields_one_populated_is_compatible():
    # rule ORs two fields; one is populated -> the rule can still match -> compatible
    validate, loader = _register_validate(populated_fields={"message"})
    loader.get_rule.return_value = _rule("winlog.event_data.CommandLine:*x* OR message:*x*")
    out = validate(rule_id="r1", index="winlogbeat-*")
    assert out["compatibility"]["likely_compatible"] is True
    # the unpopulated one is still surfaced for the analyst
    assert "winlog.event_data.CommandLine" in (out["data_analysis"]["unpopulated_rule_fields"] or [])

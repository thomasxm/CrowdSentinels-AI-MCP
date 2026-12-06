"""A detection rule's fields, found in the index it runs on (FieldMapper.resolve_query_fields).

2026-12-05 live range: 16 rules ran on evtx-attack-samples and securitydatasets-mordor; a rule using
process.pe.original_file_name failed in Elasticsearch ("Unknown column"), because the fixed alias
table did not know it, although the indices hold the same thing as winlog.event_data.OriginalFileName.
A Lucene rule with an unknown field fails worse: it matches nothing, silently. CrowdSentinel finds
the equivalent field in the index's own mapping, rewrites the query and says what it changed; only
a field with no equivalent leaves the rule "not applicable".
"""

from __future__ import annotations

import pytest

from src.clients.common.field_mapper import FieldMapper

# Fields as the live range's historical indices map them (dynamic mapping: text + .keyword).
EVTX = {
    "@timestamp",
    "event.code",
    "message",
    "winlog.channel",
    *(
        f"winlog.event_data.{name}{suffix}"
        for name in ("OriginalFileName", "CommandLine", "Image", "ServiceName", "ServiceType", "ImagePath", "User")
        for suffix in ("", ".keyword")
    ),
}
# winlogbeat maps ECS names too, empty or not, for other entities (dll.*, file.*)
WINLOGBEAT = EVTX | {"dll.pe.original_file_name", "file.pe.original_file_name", "process.name"}


@pytest.fixture
def mapper():
    return FieldMapper(client=None)


def test_the_failing_rule_field_is_found_under_its_native_name(mapper):
    query = 'process where process.pe.original_file_name == "RUNDLL32.EXE" and event.code == "1"'
    out = mapper.resolve_query_fields(query, "eql", EVTX)
    assert out["substitutions"]["process.pe.original_file_name"] == "winlog.event_data.OriginalFileName.keyword"
    assert "winlog.event_data.OriginalFileName.keyword ==" in out["query"]
    assert out["unresolved"] == []


def test_a_generic_leaf_uses_its_parent_name(mapper):
    out = mapper.resolve_query_fields('any where service.name : "PSEXESVC"', "eql", EVTX)
    assert out["substitutions"]["service.name"] == "winlog.event_data.ServiceName.keyword"


def test_a_windows_synonym_is_used_when_the_name_differs(mapper):
    out = mapper.resolve_query_fields('any where winlog.event_data.ServiceFileName : "*psexe*"', "eql", EVTX)
    assert out["substitutions"]["winlog.event_data.ServiceFileName"] == "winlog.event_data.ImagePath.keyword"


def test_parent_and_child_are_never_swapped(mapper):
    out = mapper.resolve_query_fields('any where process.parent.pe.original_file_name == "x"', "eql", EVTX)
    assert out["unresolved"] == ["process.parent.pe.original_file_name"]


def test_another_entitys_ecs_field_is_never_chosen(mapper):
    out = mapper.resolve_query_fields('process where process.pe.original_file_name == "x"', "eql", WINLOGBEAT)
    assert out["substitutions"]["process.pe.original_file_name"] == "winlog.event_data.OriginalFileName.keyword"


def test_a_field_with_no_equivalent_is_reported_unresolved(mapper):
    out = mapper.resolve_query_fields('any where registry.data.strings : "x"', "eql", EVTX)
    assert out["unresolved"] == ["registry.data.strings"] and out["substitutions"] == {}


def test_present_fields_and_quoted_values_are_left_alone(mapper):
    query = 'any where winlog.event_data.CommandLine : "*evil.example.com*" and event.code == "1"'
    out = mapper.resolve_query_fields(query, "eql", EVTX)
    assert out["query"] == query and out["substitutions"] == {} and out["unresolved"] == []


def test_lucene_fields_are_resolved_in_field_colon_form(mapper):
    query = 'process.pe.original_file_name:"rundll32.exe" AND winlog.event_data.CommandLine:*comsvcs*'
    out = mapper.resolve_query_fields(query, "lucene", EVTX)
    # Lucene matches text fields well: the base field, not .keyword
    assert out["query"].startswith('winlog.event_data.OriginalFileName:"rundll32.exe"')
    assert out["unresolved"] == []


def test_a_url_or_drive_letter_in_a_lucene_value_is_not_a_field(mapper):
    query = 'winlog.event_data.CommandLine:"http://x.example/a" OR winlog.event_data.Image:C\\:\\\\Windows*'
    out = mapper.resolve_query_fields(query, "lucene", EVTX)
    assert out["unresolved"] == [] and out["query"] == query


def test_a_substitution_never_rewrites_inside_a_longer_field(mapper):
    # "pe.original_file_name" must not be replaced inside "file.pe.original_file_name"
    fields = EVTX | {"file.pe.original_file_name"}
    out = mapper.resolve_query_fields(
        'any where file.pe.original_file_name == "x" and pe.original_file_name == "y"', "eql", fields
    )
    assert "file.pe.original_file_name ==" in out["query"]


class _FakeEQL:
    """Stands in for client.eql: records each query, or answers like Elasticsearch does."""

    def __init__(self, fail_on: str | None = None):
        self.queries: list[str] = []
        self.fail_on = fail_on

    def search(self, index, body):
        self.queries.append(body["query"])
        if self.fail_on and self.fail_on in body["query"]:
            raise RuntimeError(
                f"BadRequestError(400, 'verification_exception', 'Found 1 problem\\nline 1:20: Unknown column [{self.fail_on}]')"
            )
        return {"took": 3, "hits": {"total": {"value": 1}, "events": [{"_source": {"event": {"code": "1"}}}]}}


def _eql_client(fields, fake):
    import logging
    from types import SimpleNamespace

    from src.clients.common.eql_query import EQLQueryClient

    client = EQLQueryClient.__new__(EQLQueryClient)
    client.engine_type = "elasticsearch"
    client.client = SimpleNamespace(eql=fake)
    client.logger = logging.getLogger("test.eql")
    client._field_mapper = FieldMapper(client=None)
    client._field_mapper._field_cache["evtx-attack-samples"] = set(fields)
    return client


def test_eql_search_runs_the_rule_with_the_index_field_and_says_so():
    fake = _FakeEQL()
    out = _eql_client(EVTX, fake).eql_search(
        "evtx-attack-samples", 'process where process.pe.original_file_name == "X"'
    )
    assert fake.queries == ['process where winlog.event_data.OriginalFileName.keyword == "X"']
    assert out["total_hits"] == 1
    assert out["field_substitutions"]["substitutions"]["process.pe.original_file_name"] == (
        "winlog.event_data.OriginalFileName.keyword"
    )


def test_eql_search_without_an_equivalent_field_is_not_applicable_and_sends_nothing():
    fake = _FakeEQL()
    out = _eql_client(EVTX, fake).eql_search("evtx-attack-samples", 'any where registry.data.strings : "x"')
    assert fake.queries == []
    assert out["total_hits"] == 0 and out["not_applicable"]["missing_fields"] == ["registry.data.strings"]


def test_an_unknown_column_from_elasticsearch_is_resolved_and_retried_once():
    # the mapping read listed the field (e.g. from another index of the pattern), ES disagrees
    fake = _FakeEQL(fail_on="process.pe.original_file_name")
    out = _eql_client(EVTX | {"process.pe.original_file_name"}, fake).eql_search(
        "evtx-attack-samples", 'process where process.pe.original_file_name == "X"'
    )
    assert fake.queries == [
        'process where process.pe.original_file_name == "X"',
        'process where winlog.event_data.OriginalFileName.keyword == "X"',
    ]
    assert out["total_hits"] == 1


def test_an_unknown_column_with_no_equivalent_is_not_applicable_not_an_error():
    fake = _FakeEQL(fail_on="registry.data.strings")
    out = _eql_client(EVTX | {"registry.data.strings"}, fake).eql_search(
        "evtx-attack-samples", 'any where registry.data.strings : "x"'
    )
    assert out["not_applicable"]["missing_fields"] == ["registry.data.strings"] and out["total_hits"] == 0


def test_adapt_lucene_rewrites_and_reports_and_only_drops_a_rule_with_no_field_at_all(mapper):
    some = mapper.adapt_lucene('process.pe.original_file_name:"rundll32.exe" OR registry.data.strings:x', EVTX)
    assert some["query"].startswith('winlog.event_data.OriginalFileName:"rundll32.exe"')
    assert some["unresolved"] == ["registry.data.strings"] and not some["not_applicable"]
    none = mapper.adapt_lucene("registry.data.strings:x AND dns.question.name:y", EVTX)
    assert none["not_applicable"] and none["unresolved"] == ["registry.data.strings", "dns.question.name"]


class _FakeSearch:
    """Stands in for the search client the rule tools use: records each query body."""

    def __init__(self, fields):
        self.bodies: list[dict] = []
        self.field_mapper = FieldMapper(client=None)
        self.field_mapper._field_cache["evtx-attack-samples"] = set(fields)

    def search_documents(self, index, body, raw=True):
        self.bodies.append(body)
        return {"hits": {"total": {"value": 2}, "hits": []}, "aggregations": {}}


def _rule(query):
    from types import SimpleNamespace

    return SimpleNamespace(rule_type="lucene", query=query, display_name="r", mitre_tactics=[], rule_id="r1")


def test_the_batch_runs_a_lucene_rule_with_the_index_fields():
    from src.tools.rule_management import RuleManagementTools

    tools = RuleManagementTools.__new__(RuleManagementTools)
    tools.search_client = _FakeSearch(EVTX)
    out = tools._summarize_rule_match(
        _rule('process.pe.original_file_name:"rundll32.exe"'), "evtx-attack-samples", None, 5
    )
    sent = tools.search_client.bodies[0]["query"]["bool"]["must"][0]["query_string"]["query"]
    assert sent == 'winlog.event_data.OriginalFileName:"rundll32.exe"'
    assert out["hits"] == 2 and out["field_substitutions"] == {
        "process.pe.original_file_name": "winlog.event_data.OriginalFileName"
    }


def test_the_batch_marks_a_lucene_rule_with_no_field_here_not_applicable_and_sends_nothing():
    from src.tools.rule_management import RuleManagementTools

    tools = RuleManagementTools.__new__(RuleManagementTools)
    tools.search_client = _FakeSearch(EVTX)
    out = tools._summarize_rule_match(_rule("registry.data.strings:x"), "evtx-attack-samples", None, 5)
    assert tools.search_client.bodies == []
    assert out["hits"] == 0 and out["not_applicable"]["missing_fields"] == ["registry.data.strings"]


def test_the_batch_counts_not_applicable_rules_apart_from_failures():
    """execute_multiple_rules over an MCP client: a rule whose field resolves runs; one whose only
    field exists nowhere in the index is counted not applicable, not failed."""
    import asyncio
    import json
    from types import SimpleNamespace

    from fastmcp import Client, FastMCP

    from src.tools.rule_management import RuleManagementTools

    rules = {"a": _rule('process.pe.original_file_name:"x"'), "b": _rule("registry.data.strings:x")}
    tools = RuleManagementTools.__new__(RuleManagementTools)
    tools.search_client = _FakeSearch(EVTX)
    tools.rule_loader = SimpleNamespace(get_rule=rules.get)
    mcp = FastMCP("t")
    tools.register_tools(mcp)

    async def call():
        async with Client(mcp) as client:
            res = await client.call_tool(
                "execute_multiple_rules",
                {"rule_ids": ["a", "b"], "index": "evtx-attack-samples", "timeframe_minutes": None},
            )
            return json.loads(res[0].text)

    out = asyncio.run(call())
    assert out["rules_not_applicable"] == 1 and out["failed_rules"] == 0 and out["total_hits"] == 2
    assert out["results_by_rule"]["b"]["not_applicable"]["missing_fields"] == ["registry.data.strings"]


def test_query_fields_finds_the_fields_not_the_values():
    eql = 'process where process.name == "a.b.exe" and wildcard(process.command_line, "*x.y*") and file.path : "c.d"'
    assert FieldMapper.query_fields(eql, "eql") == ["process.name", "process.command_line", "file.path"]
    lucene = 'event.code:1 AND winlog.event_data.CommandLine:"http://x.y/z" AND url.full:http\\://a.b'
    assert FieldMapper.query_fields(lucene, "lucene") == ["event.code", "winlog.event_data.CommandLine", "url.full"]


class _DistressedSearch(_FakeSearch):
    """Answers like a 1 GB Elasticsearch did on 2026-12-05: fine, then the memory breaker trips."""

    def __init__(self, fields, fail_at: int, heap: list[int] | None = None):
        super().__init__(fields)
        self.fail_at = fail_at
        self.heap = heap or []
        self.client = self  # nodes.stats() is read from the raw client

    @property
    def nodes(self):
        return self

    def stats(self, metric=None):
        pct = self.heap.pop(0) if self.heap else 40
        return {"nodes": {"n1": {"jvm": {"mem": {"heap_used_percent": pct}}}}}

    def search_documents(self, index, body, raw=True):
        if len(self.bodies) + 1 == self.fail_at:
            self.bodies.append(body)
            raise RuntimeError(
                "ApiError(429, 'circuit_breaking_exception', '[parent] Data too large, data for [<http_request>] "
                "would be [1020000000/972.7mb], which is larger than the limit of [1020054732/972.7mb]')"
            )
        return super().search_documents(index, body, raw)


def _batch(tools, rule_ids):
    import asyncio
    import json

    from fastmcp import Client, FastMCP

    mcp = FastMCP("t")
    tools.register_tools(mcp)

    async def call():
        async with Client(mcp) as client:
            res = await client.call_tool(
                "execute_multiple_rules",
                {"rule_ids": rule_ids, "index": "evtx-attack-samples", "timeframe_minutes": None},
            )
            return json.loads(res[0].text)

    return asyncio.run(call())


def _tools_with(search, n):
    from types import SimpleNamespace

    from src.tools.rule_management import RuleManagementTools

    rules = {f"r{i}": _rule(f'winlog.event_data.CommandLine:"x{i}"') for i in range(n)}
    tools = RuleManagementTools.__new__(RuleManagementTools)
    tools.search_client = search
    tools.rule_loader = SimpleNamespace(get_rule=rules.get)
    return tools, list(rules)


def test_a_tripped_memory_breaker_stops_the_batch_with_what_ran():
    """2026-12-05: the batch kept sending rules to an Elasticsearch whose memory breaker had tripped,
    until the node fell over and the tunnel with it."""
    search = _DistressedSearch(EVTX, fail_at=2)
    tools, ids = _tools_with(search, 5)
    out = _batch(tools, ids)
    assert len(search.bodies) == 2, "no rule may be sent after the breaker tripped"
    stop = out["stopped_early"]
    assert stop["ran"] == 2 and stop["of"] == 5 and "memory" in stop["reason"]
    assert "narrow" in stop["advice"]


def test_a_heap_that_stays_high_stops_the_batch_before_the_next_rule(monkeypatch):
    from src.tools import rule_management

    monkeypatch.setattr(rule_management, "_HEAP_WAIT_SECONDS", 0)
    search = _DistressedSearch(EVTX, fail_at=99, heap=[40, 95, 96, 97, 98])
    tools, ids = _tools_with(search, 4)
    out = _batch(tools, ids)
    assert len(search.bodies) == 1 and out["stopped_early"]["ran"] == 1
    assert "heap" in out["stopped_early"]["reason"]


def test_a_run_without_a_time_window_says_so():
    tools, ids = _tools_with(_DistressedSearch(EVTX, fail_at=99), 1)
    out = _batch(tools, ids)
    assert "whole index" in out["time_window"]


# --- review of the first version (2026-12-05): every case below was a real rule or a measured failure ---


def test_words_in_eql_comments_are_not_fields(mapper):
    """14 Elastic rules were skipped: 'e.g' and 'MSBuild.exe' in their comments were read as fields."""
    query = (
        'process where /* e.g. MSBuild.exe opening a socket */ process.pe.original_file_name == "x" '
        '// see also foo.bar\n and event.code == "1"'
    )
    assert FieldMapper.query_fields(query, "eql") == ["process.pe.original_file_name", "event.code"]
    assert mapper.resolve_query_fields(query, "eql", EVTX)["unresolved"] == []


def test_an_optional_eql_field_may_be_missing(mapper):
    """125 Elastic rules use ?field, which EQL allows to be absent: they must still run."""
    query = 'process where ?process.Ext.token.integrity_level_name == "high" and event.code == "1"'
    assert mapper.resolve_query_fields(query, "eql", WINLOGBEAT)["unresolved"] == []


@pytest.mark.parametrize(
    "field",
    [
        "event.type",  # ECS "start"; Sysmon EventType holds SetValue/CreateKey
        "winlog.logon.type",  # "Network"; LogonType holds "3"
        "network.direction",
        "network.protocol",
        "okta.event_type",  # another product's field, not a Windows one
        "google_workspace.event.type",
        "data.protoPayload.serviceName",
        "winlog.event_data.process",  # winlog.process is an object, not a field
    ],
)
def test_a_name_match_that_would_change_the_rule_is_never_made(mapper, field):
    fields = EVTX | {
        "winlog.event_data.EventType", "winlog.event_data.LogonType", "winlog.event_data.Direction",
        "winlog.event_data.Protocol", "winlog.process.pid", "winlog.process.thread.id",
    }  # fmt: skip
    out = mapper.resolve_query_fields(f'any where {field} : "x"', "eql", fields)
    assert out["substitutions"] == {} and out["unresolved"] == [field]


def test_the_field_list_covers_every_index_of_the_pattern_and_is_refreshed():
    from types import SimpleNamespace

    from src.clients.common import field_mapper as fm

    mappings = {
        ".ds-winlogbeat-a": {"mappings": {"properties": {"event": {"properties": {"code": {"type": "keyword"}}}}}},
        ".ds-winlogbeat-b": {"mappings": {"properties": {"dll": {"properties": {"name": {"type": "keyword"}}}}}},
    }
    calls = []
    client = SimpleNamespace(indices=SimpleNamespace(get_mapping=lambda index: calls.append(index) or mappings))
    mapper = FieldMapper(client=client)
    assert {"event.code", "dll.name"} <= mapper.get_index_fields("winlogbeat-*")  # both backing indices
    mapper.get_index_fields("winlogbeat-*")
    assert calls == ["winlogbeat-*"], "cached"
    mapper._field_cache_time["winlogbeat-*"] -= fm._FIELD_CACHE_SECONDS + 1
    mapper.get_index_fields("winlogbeat-*")
    assert calls == ["winlogbeat-*", "winlogbeat-*"], "read again once the cache is old"


def test_lucene_keeps_an_ecs_field_that_holds_data_over_an_empty_winlog_alias(mapper):
    """The winlogbeat false negative: process.executable has data, winlog.event_data.Image has none."""
    fields = EVTX | {"process.executable"}
    counts = {"process.executable": 10, "winlog.event_data.Image": 0}
    out = mapper.adapt_lucene("process.executable:*\\\\powershell.exe", fields, counts)
    assert out["query"] == "process.executable:*\\\\powershell.exe"


def test_the_batch_passes_doc_counts_to_the_lucene_rewrite():
    from src.tools.rule_management import RuleManagementTools

    search = _FakeSearch(EVTX | {"process.executable"})
    search.field_mapper.get_query_field_counts = lambda index, query, available: {
        "process.executable": 10,
        "winlog.event_data.Image": 0,
    }
    tools = RuleManagementTools.__new__(RuleManagementTools)
    tools.search_client = search
    tools._summarize_rule_match(_rule("process.executable:*\\\\powershell.exe"), "evtx-attack-samples", None, 5)
    sent = search.bodies[0]["query"]["bool"]["must"][0]["query_string"]["query"]
    assert sent.startswith("process.executable:")


def test_the_batch_bounds_a_keyword_rule_to_text_fields():
    """2026-12-05: win_alert_mimikatz_keywords searched all 819 fields of evtx-attack-samples and
    Elasticsearch ran out of heap; the batch must send its bare terms to a bounded field list."""
    from src.clients.common.lucene_bounds import MAX_BARE_FIELDS
    from src.tools.rule_management import RuleManagementTools

    search = _FakeSearch(EVTX | {"winlog.event_data.CommandLine.keyword", "event.code"})
    tools = RuleManagementTools.__new__(RuleManagementTools)
    tools.search_client = search
    tools._summarize_rule_match(
        _rule(r"(*sekurlsa\:\:* OR *lsadump\:\:*) AND (NOT event.code:15)"), "evtx-attack-samples", None, 5
    )
    clause = search.bodies[0]["query"]["bool"]["must"][0]["query_string"]
    assert "winlog.event_data.CommandLine.keyword" in clause["fields"] and len(clause["fields"]) <= MAX_BARE_FIELDS


def test_multi_fields_are_searchable_but_not_index_fields():
    """2026-12-06 review: the field list never had x.keyword, so on a dynamic mapping (text +
    .keyword) the profile aggregated on text fields (rejected) and bare terms missed .keyword."""
    from types import SimpleNamespace

    mapping = {"evtx": {"mappings": {"properties": {
        "winlog": {"properties": {"channel": {"type": "text", "fields": {"keyword": {"type": "keyword"}}}}},
        "event": {"properties": {"code": {"type": "keyword"}}},
    }}}}  # fmt: skip
    mapper = FieldMapper(client=SimpleNamespace(indices=SimpleNamespace(get_mapping=lambda index: mapping)))
    assert mapper.get_index_fields("evtx") == {"winlog", "winlog.channel", "event", "event.code"}
    assert "winlog.channel.keyword" in mapper.get_searchable_fields("evtx")
    from src.tools.rule_suggestion import profile_aggs

    assert profile_aggs(mapper.get_searchable_fields("evtx"))["channels"]["terms"]["field"] == "winlog.channel.keyword"


def test_eql_transport_options_reach_the_request():
    """The rule test-run sends EQL with its own timeout and no retry (the client default retries)."""
    from types import SimpleNamespace

    from src.clients.common.eql_query import EQLQueryClient

    seen = {}

    class _Client:
        def options(self, **kw):
            seen.update(kw)
            return self

        eql = SimpleNamespace(search=lambda index, body: {"hits": {"events": [], "total": {"value": 0}}})

    eql = EQLQueryClient.__new__(EQLQueryClient)
    eql.client, eql.engine_type = _Client(), "elasticsearch"
    eql._send("i", {"query": "any where true"}, {"request_timeout": 15, "retry_on_timeout": False})
    assert seen == {"request_timeout": 15, "retry_on_timeout": False}

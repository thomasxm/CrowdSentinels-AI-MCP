"""Read-only BloodHound questions (src/posture/bloodhound_query.py): posture's policy in front of the
Cypher endpoint, the shaping of graph data, the ledger, and the CLI and MCP doors."""

from __future__ import annotations

import json

import pytest

from src.posture import bloodhound, bloodhound_query
from src.posture.bloodhound_query import QueryRefused, check_query

USERS = {"label": "DOMAIN USERS@CORP.EXAMPLE", "kind": "Group", "isTierZero": False, "objectId": "S-1-5-21-1-2-3-513",
         "properties": {"name": "DOMAIN USERS@CORP.EXAMPLE", "admincount": False, "nested": {"x": 1}}}  # fmt: skip
DOMAIN = {"label": "CORP.EXAMPLE", "kind": "Domain", "isTierZero": True, "objectId": "S-1-5-21-1-2-3"}


class TestPolicy:
    @pytest.mark.parametrize("query", [
        "MATCH (n:Domain) RETURN n LIMIT 1",
        "OPTIONAL MATCH (n:User) WHERE n.hasspn = true RETURN n LIMIT 1000",
        "MATCH p=(s:Group)-[:ADCSESC1]->(d:Domain) RETURN p LIMIT 20",
        "MATCH (n:Base) WHERE n.name = 'CREATE ME; DROP // x' RETURN n LIMIT 5",  # data, not keywords
        "MATCH (n:Base) WHERE n.description STARTS WITH 'x' RETURN n LIMIT 5",  # STARTS is not START
        "match (n:User)\n  return n limit 3",
        "MATCH (n:Base) WHERE toUpper(n.name) CONTAINS 'APOC.X(' RETURN n LIMIT 1",  # a literal, data
        "MATCH (u:User) WHERE u.pwdlastset < datetime().epochSeconds - duration('P365D').seconds RETURN u LIMIT 10",
        "MATCH (u:User) RETURN duration.between(datetime({epochSeconds: u.pwdlastset}), datetime()) LIMIT 5",
        "MATCH (n:`Tag_Tier_Zero`) RETURN n LIMIT 5",  # a quoted label is just a name
        "MATCH p=(u:User)-[:MemberOf*1..3]->(g:Group) RETURN p LIMIT 25",
        "MATCH (n:User) WHERE n.pwdlastset < 1 AND n.whencreated > 0 RETURN n LIMIT 10",
        "MATCH (n:Base) WHERE n.name = 'O\\'BRIEN' OR n.path CONTAINS 'C:\\\\' RETURN n LIMIT 5",
        "MATCH (n) WHERE n.x =~ '(?i).*admin.*' AND n.y <> 2.5e-3 RETURN n.name, size(n.spns) LIMIT 1000",
        "MATCH (n:Computer) WITH n, n {.name, .enabled} AS m RETURN m ORDER BY m.name DESC LIMIT 7",
        "MATCH (g:Group) WHERE EXISTS { MATCH (g)<-[:MemberOf]-(:User) } RETURN g LIMIT 3",
        "MATCH (n) RETURN count(*) AS c, collect(DISTINCT n.domain)[..5] AS d LIMIT 1",
        "MATCH (n) RETURN date.truncate('day', datetime()) LIMIT 1",
        # review of 7e1f60d: an even backslash run before U is escaped backslashes, not a \U escape
        r"MATCH (n) WHERE n.p = 'C:\\Users\\bob' RETURN n LIMIT 1",
        r"MATCH (n:User) WHERE n.homedirectory = '\\\\server\\users\\bob' RETURN n LIMIT 1",
        "MATCH (n) RETURN n.x[1..5], n.y[..2] LIMIT 1",
        "MATCH (n) WHERE n.x > 0.5 AND n.y IN [1.5, 2.5] RETURN n.z[2..] LIMIT 1",
        r"MATCH (n) WHERE n.p = '\\\\users' RETURN n LIMIT 1",
        "MATCH (n:User) WHERE n.whencreated > 1e5 AND n.x < 2.5E-3 RETURN n LIMIT 1",
        "MATCH (n:Base) WHERE n.name = 'tab\\there \\\\ \\' \\\" ok' RETURN n LIMIT 1",
    ])  # fmt: skip
    def test_read_only_queries_pass(self, query):
        assert check_query(query) == query.strip()

    @pytest.mark.parametrize(("query", "reason"), [
        ("MATCH (n) DETACH DELETE n", "DETACH is not read-only"),
        ("MATCH (n) SET n.owned = true RETURN n LIMIT 1", "SET is not read-only"),
        ("MATCH (n) MERGE (m:X) RETURN n LIMIT 1", "MERGE is not read-only"),
        ("MATCH (n) CALL apoc.x() RETURN n LIMIT 1", "CALL is not read-only"),
        ("MATCH (n) FOREACH (x IN [1] | CREATE (m)) RETURN n LIMIT 1", "FOREACH is not read-only"),
        ("MATCH (n) RETURN n", "ends with LIMIT"),
        ("MATCH (n) RETURN n LIMIT 1001", "ends with LIMIT"),
        ("MATCH (n) RETURN n LIMIT 0", "ends with LIMIT"),
        ("MATCH (n) RETURN n LIMIT 1; MATCH (m) RETURN m LIMIT 1", "one statement"),
        ("MATCH (n) RETURN n // comment\n LIMIT 1", "one statement, no comments"),
        ("MATCH (n) /* x */ RETURN n LIMIT 1", "no comments"),
        ("RETURN 1 LIMIT 1", "starts with MATCH"),
        ("MATCH (n) INSERT (m:X) RETURN n LIMIT 1", "INSERT is not read-only"),
        ("MATCH (n) RETURN n UNION ALL MATCH (m) RETURN m LIMIT 1", "UNION is not read-only"),
        ("MATCH (n) RETURN apoc.cypher.runFirstColumnMany('x', {}) LIMIT 1", "namespaced functions"),
        ("MATCH (n) WHERE db . labels() IS NOT NULL RETURN n LIMIT 1", "namespaced functions"),
        # review of 34a599a: backtick-quoted names hid namespaced calls
        ("MATCH (n) RETURN `apoc`.`coll`.`sum`([1]) LIMIT 1", "namespaced functions"),
        ("MATCH (n) RETURN `apoc.coll.sum`([1]) LIMIT 1", "namespaced functions"),
        ("MATCH (n) RETURN `db`.labels() LIMIT 1", "namespaced functions"),
        # review of c9f5c25 (critical): a quote inside a backtick-quoted name must not open a string
        ('MATCH (n) WHERE n.`\'` = 1 OR apoc.load.json("http://192.0.2.9/x") IS NULL OR n.`\'` = 1 RETURN n LIMIT 1',
         "not read-only|namespaced functions"),
        ('MATCH (n) WHERE n.`\'` = 1 WITH n LOAD CSV FROM "http://192.0.2.9/x" AS r WITH n WHERE n.`\'` = 1 '
         "RETURN n LIMIT 1", "LOAD is not read-only"),
        ("MATCH (n) WHERE n.`'` = 1 SET n.owned = true WITH n WHERE n.`'` = 1 RETURN n LIMIT 1", "SET is not read-only"),
        ('MATCH (n) WHERE n.`"` = 1 CALL dbms.killQueries([]) YIELD x WITH n WHERE n.`"` = 1 RETURN n LIMIT 1',
         "CALL is not read-only"),
        ("MATCH (n) RETURN date.apoc.x(1) LIMIT 1", "namespaced functions"),
        # review of 4c37a8e (critical): Neo4j decodes \u escapes before parsing, so \u0027 ends a string
        ("MATCH (n:Domain) WITH n, '\\u0027 AS a LOAD CSV FROM \\u0027http://203.0.113.9/x\\u0027 AS l WITH n, "
         "\\u0027' AS s RETURN n LIMIT 1", "escapes"),
        ('MATCH (n) WITH n, "\\u0022 AS a CALL dbms.listConfig() YIELD name WITH n, \\u0022" AS s RETURN n LIMIT 1',
         "escapes"),
        ("MATCH (n) WITH n, '\\uuu0027' AS s RETURN n LIMIT 1", "escapes"),
        ("MATCH (n) WITH n, '\\\\\\u0027' AS s RETURN n LIMIT 1", "escapes"),
        ("MATCH (n) WITH n, '\\U00000027' AS s RETURN n LIMIT 1", "escapes"),
        # review of ebadb88 (critical): a keyword right after a quoted name or a digit is still a keyword
        ("MATCH (n) WITH n AS `m`LOAD CSV FROM 'http://203.0.113.9/x' AS l RETURN m LIMIT 1", "not read-only"),
        ("MATCH (n) SET`n`.owned = true RETURN n LIMIT 1", "not read-only"),
        ("MATCH (n) WITH n AS `m`CALL { MATCH (x) RETURN x LIMIT 1 } RETURN m LIMIT 1", "not read-only"),
        ("MATCH (n) CALL`db`.labels YIELD label RETURN label LIMIT 1", "not read-only"),
        ("MATCH (n) WITH n LIMIT 1LOAD CSV FROM 'http://203.0.113.9/x' AS l RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) WHERE n.x = 1SET n.owned = true RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) WHERE n.x = 1DELETE n RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) RETURN 1apoc.x(n) LIMIT 1", "against a name"),
        # review of 00054f2 (critical): a hex number ends where Neo4j's lexer says, not where Python's \b does;
        # posture now reads the query as tokens and refuses any number written against a letter
        ("MATCH (n) WHERE n.x = 0xaSET n.owned = true RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) WITH n LIMIT 0xaLOAD CSV FROM 'http://203.0.113.9/x' AS l RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) WHERE n.x = 0xFMERGE (m:Owned {a:1}) RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) RETURN n LIMIT 0xaUNION MATCH (m) RETURN m AS n LIMIT 1", "against a name"),
        ("MATCH (n) WHERE n.x = 0x_aSET n.owned = true RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) WHERE n.x = 1_000 RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) WHERE n.x = 017 RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) WHERE n.x = 1.e5 RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) WHERE n.x = 1e RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) WHERE n.x = 1\\u017fSET n.owned = true RETURN n LIMIT 1", "escapes"),
        ("MATCH (n) WHERE n.x = 1\\u017f RETURN n LIMIT 1", "escapes"),
        ("MATCH (n) WHERE n.x = 1ſSET n.owned = true RETURN n LIMIT 1", "plain ASCII"),
        ("MATCH (n) WHERE n.x = 1 ſSET n.owned = true RETURN n LIMIT 1", "plain ASCII"),
        ("MATCH (n) RETURN édate.truncate('day', datetime()) LIMIT 1", "plain ASCII"),
        ("MATCH (n) RETURN $x LIMIT 1", "plain ASCII"),
        ("MATCH (n) RETURN n LIMIT 1 \\", "plain ASCII"),
        ("MATCH (n) RETURN n LIMIT 0001000", "against a name"),
        ("MATCH (n) RETURN n LIMIT 10.0", "ends with LIMIT"),
        ("MATCH (n) RETURN n LIMIT 1e3", "ends with LIMIT"),
        ("MATCH (n) RETURN `count`(n) LIMIT 1", "namespaced"),
        # review of f6e602c: only the escapes every parser reads alike; no `e+` in numbers; split calls
        ("MATCH (n:Base) WHERE n.name = 'a\\x' RETURN n LIMIT 1", "an escape other than"),
        ('MATCH (n:Base) WHERE n.name = "a\\q" RETURN n LIMIT 1', "an escape other than"),
        ("MATCH (n:Base) WHERE n.whencreated > 1e+5 RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) RETURN apoc\n.coll.sum([1]) LIMIT 1", "namespaced"),
        ("MATCH (n) RETURN apoc . coll\t. sum ([1]) LIMIT 1", "namespaced"),
        # review of 7e1f60d: an escape only BloodHound reads; e+ in any case; .5 read as a number by Neo4j
        (r"MATCH (n:Base) WHERE n.name = 'a\N' RETURN n LIMIT 1", "an escape other than"),
        ("MATCH (n) WHERE n.x > 1E+5 RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) WHERE n.x > 1.5e+3 RETURN n LIMIT 1", "against a name"),
        ("MATCH (n) WHERE n.x = n.5.9 RETURN n LIMIT 1", "right after a dot"),
        # review of 30c47f3: .5 is refused (write 0.5); odd runs of 5 before u are escapes, even runs of 4 not
        ("MATCH (n) WHERE n.x > .5 RETURN n LIMIT 1", "write 0.5"),
        ("MATCH (n) RETURN -.5 LIMIT 1", "write 0.5"),
        ("MATCH (n) WHERE n.p = 'a" + "\\" * 5 + "u0027' RETURN n LIMIT 1", "escapes"),
        (r"MATCH (n) WHERE n.p = 'C:\\\Users' RETURN n LIMIT 1", "escapes"),
        ("MATCH (n)\r RETURN n LIMIT 1", "printable"),
        ("CALL db.labels() YIELD label RETURN label LIMIT 5", "starts with MATCH"),
        ("MATCH (n) WHERE n.name = 'open RETURN n LIMIT 1", "unterminated"),
        ("MATCH (n:`Base) RETURN n LIMIT 1", "unterminated"),
        ("MATCH (n) RETURN n LIMIT 1\x1b[2J", "printable"),
        ("", "printable"),
        ("MATCH (n) WHERE n.name = '" + "x" * 5000 + "' RETURN n LIMIT 1", "at most"),
    ])  # fmt: skip
    def test_what_is_refused(self, query, reason):
        with pytest.raises(QueryRefused, match=reason):
            check_query(query)


class TestShape:
    def test_nodes_edges_and_printable_labels(self):
        hostile = {**USERS, "label": "EVIL‮NAME\x1b[2J"}
        body = {"nodes": {"1": hostile, "2": DOMAIN}, "edges": [{"source": "1", "target": "2", "kind": "ADCSESC1"}]}
        shaped = bloodhound_query.shape(body, properties=False)
        assert [n["label"] for n in shaped["nodes"]] == ["EVILNAME[2J", "CORP.EXAMPLE"]
        assert shaped["nodes"][1]["tier_zero"] is True and "properties" not in shaped["nodes"][0]
        assert shaped["edges"] == [{"source": "1", "target": "2", "kind": "ADCSESC1"}]

    def test_properties_are_scalars_only_when_asked(self):
        shaped = bloodhound_query.shape({"nodes": {"1": USERS}, "edges": []}, properties=True)
        assert shaped["nodes"][0]["properties"] == {"name": "DOMAIN USERS@CORP.EXAMPLE", "admincount": False}

    def test_a_large_answer_is_cut_and_says_so(self, monkeypatch):
        monkeypatch.setattr(bloodhound_query, "MAX_RESULT_CHARS", 2000)
        body = {"nodes": {str(n): {**USERS, "label": f"G{n}" * 20} for n in range(50)}, "edges": []}
        shaped = bloodhound_query.shape(body, properties=False)
        assert shaped["truncated"] is True and len(json.dumps(shaped)) <= 2500

    def test_a_reply_of_another_shape_is_empty(self):
        assert bloodhound_query.shape(["x"], properties=True) == {"nodes": [], "edges": [], "truncated": False}


class _Api:
    def __init__(self, reply=None, status=None):
        self.reply, self.status, self.queries = reply, status, []

    def request(self, method, path, body=None, **_):
        self.queries.append(body)
        if self.status:
            raise bloodhound.BloodHoundError(f"HTTP {self.status}: x", self.status)
        return self.reply


@pytest.fixture
def ask(configured_home, monkeypatch):
    from src.posture.service import ServiceContext

    def run(api, call, *args):
        monkeypatch.setattr(bloodhound, "client", lambda ctx, use, **_: api)
        ctx = ServiceContext.from_env()
        return call(ctx, *args), ctx

    return run


class TestAsk:
    def test_a_query_is_asked_and_ledgered_by_digest(self, ask):
        api = _Api({"data": {"nodes": {"1": DOMAIN}, "edges": []}})
        result, ctx = ask(api, bloodhound_query.query, "MATCH (n:Domain) RETURN n LIMIT 1", "tester", True)
        assert [n["label"] for n in result["nodes"]] == ["CORP.EXAMPLE"] and api.queries[0]["include_properties"]
        entry = json.loads(ctx.home.ledger_file.read_text().splitlines()[-1])
        assert entry["action"] == "bloodhound_query" and entry["detail"]["nodes"] == 1
        assert "MATCH" not in json.dumps(entry), "the ledger keeps the query's digest, not the query"

    def test_a_failure_before_bloodhound_is_ledgered_as_failed(self, ask, monkeypatch):
        from src.posture.service import ServiceContext

        def broken(ctx, use, **_):
            raise OSError("config unreadable")

        monkeypatch.setattr(bloodhound, "client", broken)
        ctx = ServiceContext.from_env()
        with pytest.raises(OSError):
            bloodhound_query.query(ctx, "MATCH (n:Domain) RETURN n LIMIT 1", "t")
        entry = json.loads(ctx.home.ledger_file.read_text().splitlines()[-1])
        assert entry["detail"]["outcome"] == "failed: OSError"

    def test_an_interrupted_query_is_ledgered_as_failed(self, ask):
        class _Interrupted(_Api):
            def request(self, method, path, body=None, **_):
                raise KeyboardInterrupt

        with pytest.raises(KeyboardInterrupt):
            _, ctx = ask(_Interrupted(), bloodhound_query.query, "MATCH (n:Domain) RETURN n LIMIT 1", "t")
        from src.posture.service import ServiceContext

        entry = json.loads(ServiceContext.from_env().home.ledger_file.read_text().splitlines()[-1])
        assert entry["detail"]["outcome"] == "failed"

    def test_no_result_is_empty(self, ask):
        result, _ = ask(_Api(status=404), bloodhound_query.query, "MATCH (n:Domain) RETURN n LIMIT 1", "t")
        assert result["nodes"] == [] and result["edges"] == []

    def test_a_failure_is_raised_and_ledgered(self, ask):
        with pytest.raises(bloodhound.BloodHoundError, match="HTTP 500"):
            ask(_Api(status=500), bloodhound_query.query, "MATCH (n:Domain) RETURN n LIMIT 1", "t")

    def test_a_refused_query_never_reaches_bloodhound(self, ask):
        api = _Api({"data": {"nodes": {}, "edges": []}})
        with pytest.raises(QueryRefused):
            ask(api, bloodhound_query.query, "MATCH (n) DETACH DELETE n", "t")
        assert api.queries == []

    def test_lookup(self, ask):
        api = _Api({"data": {"nodes": {"1": USERS}, "edges": []}})
        result, _ = ask(api, bloodhound_query.lookup, "domain users", "t")
        assert result["nodes"][0]["label"] == "DOMAIN USERS@CORP.EXAMPLE"
        assert "CONTAINS 'DOMAIN USERS'" in api.queries[0]["query"]

    @pytest.mark.parametrize("name", ["x' OR 1=1 //", "a}) MATCH (n) DETACH DELETE n", "", "x" * 200])
    def test_a_lookup_name_that_could_change_the_query_is_refused(self, ask, name):
        with pytest.raises(QueryRefused, match="name:"):
            ask(_Api(), bloodhound_query.lookup, name, "t")


def test_the_cli_refuses_a_write_query(configured_home):
    from tests.posture.test_cli import run_cli

    done = run_cli(configured_home, "posture", "bloodhound", "query", "MATCH (n) DETACH DELETE n")
    assert done.returncode != 0 and "not read-only" in done.stderr


def test_the_renderers(configured_home):
    from src.posture.output import render

    data = {"query_sha256": "x", "nodes": bloodhound_query.shape({"nodes": {"1": USERS, "2": DOMAIN}}, False)["nodes"],
            "edges": [{"source": "1", "target": "2", "kind": "ADCSESC1"}], "truncated": False, "note": ""}  # fmt: skip
    assert "1 Tier Zero" in render("bloodhound_query", data, "summary")
    assert "TIER ZERO" in render("bloodhound_query", data, "table") and "ADCSESC1" in render(
        "bloodhound_query", data, "table"
    )

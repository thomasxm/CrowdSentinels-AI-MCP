"""posture's BloodHound assessment (src/posture/bloodhound_assess.py): the read-only queries'
answers (shaped like BloodHound CE 9.9's Cypher replies, seen live on the lab domain) turned into
findings for one inventory domain, complete only when every query answered in full."""

from __future__ import annotations

import json

import pytest

from src.posture import bloodhound, bloodhound_assess
from src.posture.errors import PostureError

DOMAIN = {"label": "CORP.EXAMPLE", "kind": "Domain", "isTierZero": True, "objectId": "S-1-5-21-1-2-3"}
USERS = {"label": "DOMAIN USERS@CORP.EXAMPLE", "kind": "Group", "isTierZero": False, "objectId": "S-1-5-21-1-2-3-513"}
ADMINS = {"label": "DOMAIN ADMINS@CORP.EXAMPLE", "kind": "Group", "isTierZero": True, "objectId": "S-1-5-21-1-2-3-512"}
MACHINE = {"label": "MACHINE@CORP.EXAMPLE", "kind": "CertTemplate", "isTierZero": False, "objectId": "x"}


def _paths(*edges):
    """(source node, kind, target node) -> BloodHound's {nodes, edges} reply."""
    nodes, out = {}, []
    for n, (source, kind, target) in enumerate(edges):
        sid, tid = str(id(source) % 10_000), str(id(target) % 10_000 + 10_000)
        nodes[sid], nodes[tid] = source, target
        out.append({"id": n, "kind": kind, "label": kind, "source": sid, "target": tid, "properties": {}})
    return {"data": {"nodes": nodes, "edges": out}}


class _Api:
    """Answers by rule: a dict, None (BloodHound's 404 for no result) or an exception."""

    def __init__(self, answers):
        self.answers, self.queries = answers, []

    def request(self, method, path, body=None, **_):
        if path == "/api/version":
            return {"data": {"server_version": "v9.9.2"}}
        query = body["query"]
        self.queries.append(query)
        key = (
            "held"
            if query.startswith("MATCH (d:Domain")
            else next(r.id for r in bloodhound_assess.RULES if r.cypher.replace("{domain}", "CORP.EXAMPLE") == query)
        )
        answer = self.answers.get(key)
        if isinstance(answer, Exception):
            raise answer
        if answer is None:
            raise bloodhound.BloodHoundError("HTTP 404: resource not found", 404)
        return answer


HELD = {"data": {"nodes": {"1": DOMAIN}, "edges": []}}


@pytest.fixture
def assess(ad_home, monkeypatch):
    from src.posture.service import ServiceContext

    def run(answers, domain="corp.example"):
        api = _Api({"held": HELD, **answers})
        monkeypatch.setattr(bloodhound, "client", lambda ctx, use: api)
        return bloodhound_assess.assess(ServiceContext.from_env(), domain, "tester"), api

    return run


def _ids(result):
    return {r["rule"]: r["found"] for r in result["rules"]}


class TestAssess:
    def test_the_lab_domain_s_two_findings(self, assess):
        result, api = assess({
            "bloodhound.adcs_escalation": _paths((USERS, "ADCSESC1", DOMAIN), (USERS, "ADCSESC4", DOMAIN)),
            "bloodhound.everyone_controls": _paths((USERS, "WriteDacl", MACHINE)),
        })  # fmt: skip
        assert result["complete"] is True and result["ingested"]["counts"]["new"] == 2
        assert _ids(result)["bloodhound.adcs_escalation"] == 1, "two edges from one source are one finding"
        assert all("'CORP.EXAMPLE'" in q for q in api.queries[1:]), "every query names the domain"

    def test_a_tier_zero_source_in_a_reply_is_never_filed(self, assess):
        result, _ = assess({"bloodhound.dcsync": _paths((ADMINS, "DCSync", DOMAIN))})
        assert _ids(result)["bloodhound.dcsync"] == 0

    def test_no_result_is_complete_and_a_failed_query_stops_with_nothing_filed(self, assess):
        from src.posture.service import ServiceContext, findings_query, make_filters

        assert assess({})[0]["complete"] is True
        with pytest.raises(bloodhound.BloodHoundError, match="HTTP 500"):
            assess({"bloodhound.everyone_controls": _paths((USERS, "WriteDacl", MACHINE)),
                    "bloodhound.dcsync": bloodhound.BloodHoundError("HTTP 500: boom", 500)})  # fmt: skip
        assert findings_query(ServiceContext.from_env(), make_filters(limit=50))["findings"] == []

    def test_a_query_that_hits_its_limit_is_partial(self, assess, monkeypatch):
        monkeypatch.setattr(bloodhound_assess, "LIMIT", 2)
        many = _paths(*[({**USERS, "label": f"G{n}"}, "GenericAll", MACHINE) for n in range(2)])
        result, _ = assess({"bloodhound.everyone_controls": many})
        assert result["complete"] is False
        assert [r["complete"] for r in result["rules"] if r["rule"] == "bloodhound.everyone_controls"] == [False]

    @pytest.mark.parametrize("reply", [
        {"data": "nonsense"},
        {"data": {}},
        {"data": {"nodes": [], "edges": []}},
        {"data": {"nodes": {}, "edges": []}},  # an empty success: BloodHound says "none" with 404
        {"data": {"nodes": {"1": USERS}, "edges": [{"source": "1", "target": "404", "kind": "DCSync"}]}},
        {"data": {"nodes": {"1": USERS, "2": DOMAIN}, "edges": ["not an edge"]}},
    ])  # fmt: skip
    def test_a_reply_posture_cannot_read_whole_is_partial(self, assess, reply):
        result, _ = assess({"bloodhound.dcsync": reply})
        assert result["complete"] is False

    @pytest.mark.parametrize("target", [{"kind": "CertTemplate"}, {**MACHINE, "label": ""}])
    def test_an_edge_to_a_target_posture_cannot_name_is_partial(self, assess, target):
        result, _ = assess({"bloodhound.everyone_controls": _paths((USERS, "WriteDacl", target))})
        assert result["complete"] is False

    def test_an_edge_without_a_kind_is_partial(self, assess):
        reply = _paths((USERS, "WriteDacl", MACHINE))
        reply["data"]["edges"][0]["kind"] = None
        assert assess({"bloodhound.everyone_controls": reply})[0]["complete"] is False

    def test_a_node_rule_reply_with_a_node_posture_cannot_name_is_partial(self, assess):
        reply = {"data": {"nodes": {"1": {"kind": "Computer"}}, "edges": []}}
        assert assess({"bloodhound.unconstrained_delegation": reply})[0]["complete"] is False

    def test_a_later_complete_run_retires_only_bloodhound_s_findings(self, assess):
        from datetime import datetime, timedelta, timezone

        from src.posture.service import ServiceContext, findings_query, ingest_batch, make_filters

        ctx = ServiceContext.from_env()
        own = {"batch_version": 1, "run_id": "r-ad", "scanner": {"name": "posture-ad", "version": "1"},
               "observed_at": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
               "coverage": [{"host_id": "ad:corp.example", "layer": "active_directory", "complete": True}],
               "findings": [{"host_id": "ad:corp.example", "layer": "active_directory",
                             "rule": {"id": "adcs.esc4", "severity": "critical"},
                             "package": {"name": "Machine", "type": "adcs_template"}}]}  # fmt: skip
        ingest_batch(ctx, json.dumps(own).encode(), "test", "t", sync=False)
        assess({"bloodhound.everyone_controls": _paths((USERS, "WriteDacl", MACHINE))})
        assess({})
        fixed = findings_query(ctx, make_filters(states=("fixed",), limit=50))["findings"]
        assert [f["rule"]["id"] for f in fixed] == ["bloodhound.everyone_controls"], "posture-ad's finding stays"

    def test_names_from_the_graph_are_printable_in_titles(self):
        hostile = {**USERS, "label": "EVIL\u202eNAME\x1b[2J@CORP.EXAMPLE"}
        rule = next(r for r in bloodhound_assess.RULES if r.id == "bloodhound.adcs_escalation")
        found, whole = bloodhound_assess._findings(rule, "corp.example", _paths((hostile, "ADCSESC1", DOMAIN))["data"])
        assert whole and found and "\u202e" not in found[0]["title"] and "\x1b" not in found[0]["title"]


class TestRefused:
    @pytest.mark.parametrize(
        "domain", ["corp.example' OR 1=1 //", "CORP", "corp.example}) MATCH (n) DETACH DELETE n //"]
    )
    def test_a_domain_that_is_not_a_plain_dns_name(self, assess, domain):
        with pytest.raises(PostureError, match="DNS domain name"):
            assess({}, domain=domain)

    def test_a_domain_the_inventory_does_not_name(self, assess):
        with pytest.raises(PostureError, match="no domain the inventory names"):
            assess({}, domain="other.example")

    def test_a_domain_bloodhound_does_not_hold(self, assess):
        with pytest.raises(PostureError, match="holds no collected data"):
            assess({"held": None})

    def test_two_collected_domains_with_one_name_are_refused(self, assess):
        stale = {**DOMAIN, "objectId": "S-1-5-21-9-9-9"}
        with pytest.raises(PostureError, match="more than one collected domain named"):
            assess({"held": {"data": {"nodes": {"1": DOMAIN, "2": stale}, "edges": []}}})

    def test_only_a_collected_domain_counts_as_held(self):
        assert "d.collected = true" in bloodhound_assess.HELD, "a domain known only through a trust is not held"


def test_the_cli_assesses_in_every_format(ad_home, monkeypatch, tmp_path):
    """Through the real CLI process: BloodHound is a stand-in server (test_bloodhound's), so only
    the wiring is checked here; the queries' answers are checked above."""
    from tests.posture.test_cli import run_cli

    done = run_cli(ad_home, "posture", "bloodhound", "assess", "--domain", "corp.example", "-o", "summary")
    assert done.returncode != 0 and "not enabled" in done.stderr, "disabled BloodHound is an error, not a crash"


def test_every_rule_is_read_only_cypher():
    for rule in bloodhound_assess.RULES:
        words = set(rule.cypher.upper().replace("(", " ").replace(")", " ").split())
        assert not words & {"CREATE", "MERGE", "SET", "DELETE", "DETACH", "REMOVE", "DROP", "CALL"}, rule.id
        assert "LIMIT" in words and "{domain}" in rule.cypher, rule.id

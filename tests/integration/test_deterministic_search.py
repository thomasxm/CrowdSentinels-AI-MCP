"""Deterministic request/response validation against seeded data.

Strategy mapping: "an application talking to a database should have
deterministic requests and responses". The dataset is a fixed constant
(tests/suite/seed.py), so every assertion is on exact counts and exact
document IDs — never on wall-clock time or pre-existing cluster state.
"""

import pytest
from tests.suite.seed import ATTACKER_IP, FAILED_LOGON_COUNT, TOTAL_SEED_DOCS

from src.clients import create_search_client


@pytest.fixture
def es_client(es_env, seeded_index):
    """Project search client pointed at the seeded suite index."""
    return create_search_client("elasticsearch")


class TestDeterministicDSL:
    def test_index_holds_exactly_the_seeded_docs(self, es_client, seeded_index):
        count = es_client.client.count(index=seeded_index)["count"]
        assert count == TOTAL_SEED_DOCS

    def test_failed_logon_query_returns_exact_hits(self, es_client, seeded_index):
        """event.code:4625 -> exactly the 3 brute-force docs, stable IDs."""
        resp = es_client.client.search(
            index=seeded_index,
            query={"term": {"event.code": "4625"}},
            size=10,
        )
        hits = resp["hits"]["hits"]
        assert resp["hits"]["total"]["value"] == FAILED_LOGON_COUNT
        assert sorted(h["_id"] for h in hits) == ["cs-suite-4625-1", "cs-suite-4625-2", "cs-suite-4625-3"]

    def test_attacker_ip_term_query_is_deterministic(self, es_client, seeded_index):
        """source.ip term query -> the same 3 documents, every run."""
        resp = es_client.client.search(
            index=seeded_index,
            query={"term": {"source.ip": ATTACKER_IP}},
            size=10,
        )
        assert resp["hits"]["total"]["value"] == FAILED_LOGON_COUNT

    def test_no_results_query_returns_empty_not_error(self, es_client, seeded_index):
        """A miss must be an empty result set, not an exception."""
        resp = es_client.client.search(
            index=seeded_index,
            query={"term": {"event.code": "9999"}},
            size=10,
        )
        assert resp["hits"]["total"]["value"] == 0


class TestDeterministicESQL:
    def test_esql_aggregation_is_deterministic(self, es_client, seeded_index):
        """ES|QL STATS by source.ip -> exactly one row: (3, attacker IP)."""
        resp = es_client.client.esql.query(
            query=f'FROM {seeded_index} METADATA _id | WHERE event.code == "4625" | STATS attempts = COUNT(*) BY source.ip'
        )
        values = resp["values"]
        assert len(values) == 1
        row = values[0]
        assert FAILED_LOGON_COUNT in row
        assert ATTACKER_IP in row

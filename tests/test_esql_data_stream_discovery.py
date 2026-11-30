"""Regression: ES|QL index discovery must surface DATA STREAMS by their clean, queryable
name (winlogbeat-8.15.3), not drop their `.ds-*` backing indices.

This is the bug that made a live IR miss all endpoint telemetry: `discover_esql_indices()`
(no fields) enumerated `cat.indices()` — which returns only `.ds-*` backing names — and a
`startswith(".")` filter dropped every one, so Beats / Elastic-Agent data streams were
invisible and the analyst only saw the two plain decoy indices.
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.clients.common.esql_client import ESQLClient


def _client_with(cat_rows, data_streams):
    with patch("src.clients.base.SearchClientBase.__init__", return_value=None):
        c = ESQLClient({"hosts": ["http://localhost:9200"]}, engine_type="elasticsearch")
        c.client = MagicMock()
        c.client.cat.indices.return_value = cat_rows
        c.client.indices.get_data_stream.return_value = {"data_streams": data_streams}
        return c


def test_data_streams_surfaced_by_clean_name():
    # Real-shaped data from the live range: beats are data streams (.ds-* backing),
    # evtx/cef are plain indices, plus a system index + an empty index that must drop.
    cat_rows = [
        {"index": ".ds-winlogbeat-8.15.3-2026.06.14-000001", "docs.count": "17003", "store.size": "19mb"},
        {"index": ".ds-auditbeat-8.15.3-2026.06.14-000001", "docs.count": "3751", "store.size": "1.8mb"},
        {"index": ".ds-filebeat-8.15.3-2026.06.14-000001", "docs.count": "8600", "store.size": "1.9mb"},
        {"index": "cef-ssh", "docs.count": "114153", "store.size": "36mb"},
        {"index": "evtx-attack-samples", "docs.count": "37364", "store.size": "16mb"},
        {"index": ".security-7", "docs.count": "50", "store.size": "1mb"},  # system -> drop
        {"index": "empty-index", "docs.count": "0", "store.size": "0b"},  # empty  -> drop
    ]
    data_streams = [
        {"name": "winlogbeat-8.15.3", "indices": [{"index_name": ".ds-winlogbeat-8.15.3-2026.06.14-000001"}]},
        {"name": "auditbeat-8.15.3", "indices": [{"index_name": ".ds-auditbeat-8.15.3-2026.06.14-000001"}]},
        {"name": "filebeat-8.15.3", "indices": [{"index_name": ".ds-filebeat-8.15.3-2026.06.14-000001"}]},
        # system data stream must be dropped
        {
            "name": ".logs-deprecation.elasticsearch-default",
            "indices": [{"index_name": ".ds-.logs-deprecation.elasticsearch-default-2026.06.14-000001"}],
        },
    ]
    c = _client_with(cat_rows, data_streams)
    out = c.list_queryable_indices()
    names = {t["index"]: t for t in out}

    # data streams present by CLEAN name (the thing the IR missed), with rolled-up doc counts
    assert names["winlogbeat-8.15.3"]["type"] == "data_stream"
    assert names["winlogbeat-8.15.3"]["doc_count"] == 17003
    assert names["auditbeat-8.15.3"]["doc_count"] == 3751
    assert names["filebeat-8.15.3"]["doc_count"] == 8600
    # plain indices kept
    assert names["evtx-attack-samples"]["type"] == "index"
    assert names["cef-ssh"]["doc_count"] == 114153
    # NO .ds-* backing names, NO system index/DS, NO empty index leak through
    assert not any(n.startswith(".ds-") for n in names)
    assert ".security-7" not in names
    assert ".logs-deprecation.elasticsearch-default" not in names
    assert "empty-index" not in names
    # sorted by doc_count desc
    assert [t["index"] for t in out][0] == "cef-ssh"


def test_naive_dot_filter_no_longer_hides_beats():
    """The whole class of bug: a `.ds-*`-only estate must NOT come back empty."""
    cat_rows = [{"index": ".ds-winlogbeat-8.15.3-x-000001", "docs.count": "10", "store.size": "1mb"}]
    data_streams = [{"name": "winlogbeat-8.15.3", "indices": [{"index_name": ".ds-winlogbeat-8.15.3-x-000001"}]}]
    out = _client_with(cat_rows, data_streams).list_queryable_indices()
    assert [t["index"] for t in out] == ["winlogbeat-8.15.3"]


def test_multi_backing_doc_counts_sum():
    """A rolled-over data stream (multiple backing indices) sums all generations."""
    cat_rows = [
        {"index": ".ds-winlogbeat-8.15.3-2026.06.13-000001", "docs.count": "100", "store.size": "1mb"},
        {"index": ".ds-winlogbeat-8.15.3-2026.06.14-000002", "docs.count": "50", "store.size": "1mb"},
    ]
    data_streams = [
        {
            "name": "winlogbeat-8.15.3",
            "indices": [
                {"index_name": ".ds-winlogbeat-8.15.3-2026.06.13-000001"},
                {"index_name": ".ds-winlogbeat-8.15.3-2026.06.14-000002"},
            ],
        }
    ]
    out = _client_with(cat_rows, data_streams).list_queryable_indices()
    assert out[0]["index"] == "winlogbeat-8.15.3"
    assert out[0]["doc_count"] == 150


def test_fallback_when_data_stream_api_unavailable():
    """If the _data_stream API fails, backing indices must STILL be surfaced by a derived
    stream name — never silently dropped (the 'backup alternative' path)."""
    cat_rows = [
        {"index": ".ds-winlogbeat-8.15.3-2026.06.14-000001", "docs.count": "17003", "store.size": "19mb"},
        {"index": ".ds-auditbeat-8.15.3-2026.06.14-000001", "docs.count": "3751", "store.size": "1.8mb"},
        {"index": "evtx-attack-samples", "docs.count": "37364", "store.size": "16mb"},
        {"index": ".security-7", "docs.count": "50", "store.size": "1mb"},  # genuine system -> still drop
    ]
    with patch("src.clients.base.SearchClientBase.__init__", return_value=None):
        c = ESQLClient({"hosts": ["http://localhost:9200"]}, engine_type="elasticsearch")
        c.client = MagicMock()
        c.client.cat.indices.return_value = cat_rows
        c.client.indices.get_data_stream.side_effect = Exception("data_stream API unavailable")
        out = c.list_queryable_indices()
    names = {t["index"]: t for t in out}
    # derived from the backing-index name, still queryable
    assert names["winlogbeat-8.15.3"]["doc_count"] == 17003
    assert names["winlogbeat-8.15.3"]["type"] == "data_stream"
    assert names["auditbeat-8.15.3"]["doc_count"] == 3751
    assert names["evtx-attack-samples"]["type"] == "index"
    # genuine system index never resurfaces, and no raw .ds-* leaks
    assert ".security-7" not in names
    assert not any(n.startswith(".ds-") for n in names)


def test_fallback_aggregates_multi_generation_backing():
    """Fallback path also sums multiple rolled-over backing generations."""
    cat_rows = [
        {"index": ".ds-auditbeat-8.15.3-2026.06.13-000001", "docs.count": "40", "store.size": "1mb"},
        {"index": ".ds-auditbeat-8.15.3-2026.06.14-000002", "docs.count": "60", "store.size": "1mb"},
    ]
    with patch("src.clients.base.SearchClientBase.__init__", return_value=None):
        c = ESQLClient({"hosts": ["http://localhost:9200"]}, engine_type="elasticsearch")
        c.client = MagicMock()
        c.client.cat.indices.return_value = cat_rows
        c.client.indices.get_data_stream.side_effect = Exception("boom")
        out = c.list_queryable_indices()
    assert out == [{"index": "auditbeat-8.15.3", "doc_count": 100, "size": "n/a", "type": "data_stream"}]

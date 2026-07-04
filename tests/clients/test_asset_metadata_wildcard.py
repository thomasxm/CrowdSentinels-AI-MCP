"""WS-4b — get_index_metadata must treat ``*`` as a wildcard.

Data streams are stored under their concrete backing-index name
(``.ds-auditbeat-8.x-2026.06.14-000001``). Before the fix, the lookup did a
plain substring match, so ``get_index_metadata("auditbeat")`` matched but the
canonical ``auditbeat-*`` form missed (the literal ``*`` is not a substring).
"""

from src.clients.common.asset_discovery import AssetDiscoveryClient


class _StubAssets(AssetDiscoveryClient):
    """Bypass the live ES client; feed a fixed saved-assets payload."""

    def __init__(self, assets):
        self._assets = assets

    def get_saved_assets(self):
        return self._assets


_ASSETS = {
    "indices": [
        {"name": ".ds-auditbeat-8.x-2026.06.14-000001", "metadata": {"docs": 3940}},
        {"name": ".ds-winlogbeat-8.x-2026.06.14-000001", "metadata": {"docs": 17152}},
    ]
}


def test_wildcard_form_resolves_to_backing_index():
    c = _StubAssets(_ASSETS)
    assert c.get_index_metadata("auditbeat-*") == {"docs": 3940}


def test_bare_form_still_resolves():
    c = _StubAssets(_ASSETS)
    assert c.get_index_metadata("auditbeat") == {"docs": 3940}


def test_both_forms_agree():
    c = _StubAssets(_ASSETS)
    assert c.get_index_metadata("auditbeat-*") == c.get_index_metadata("auditbeat")


def test_distinct_pattern_picks_right_stream():
    c = _StubAssets(_ASSETS)
    assert c.get_index_metadata("winlogbeat-*") == {"docs": 17152}


def test_no_match_returns_none():
    c = _StubAssets(_ASSETS)
    assert c.get_index_metadata("packetbeat-*") is None


def test_empty_assets_returns_none():
    assert _StubAssets(None).get_index_metadata("auditbeat-*") is None


# --- WS-4b part 2: _discover_indices must KEEP .ds-* backing indices ---------
# (the wildcard match above is moot if the data stream never enters the list).

import logging
from unittest.mock import MagicMock


class _StubDiscover(AssetDiscoveryClient):
    def __init__(self, client):
        self.client = client
        self.logger = logging.getLogger("test")


def _row(name, docs):
    return {
        "index": name, "health": "yellow", "status": "open",
        "docs.count": docs, "store.size": "1mb", "pri": "1", "rep": "1",
    }


def test_discover_indices_keeps_ds_backing_indices_drops_true_system():
    client = MagicMock()
    client.cat.indices.return_value = [
        _row(".ds-auditbeat-8.15.3-2026.06.17-000001", "2977"),
        _row("cef-ssh", "114153"),
        _row(".security-7", "1"),          # genuine ES internal index -> must stay skipped
        _row(".kibana_1", "1"),            # genuine ES internal index -> must stay skipped
    ]
    client.indices.get.return_value = {
        ".ds-auditbeat-8.15.3-2026.06.17-000001": {"mappings": {}, "settings": {}},
        "cef-ssh": {"mappings": {}, "settings": {}},
        ".security-7": {"mappings": {}, "settings": {}},
        ".kibana_1": {"mappings": {}, "settings": {}},
    }
    names = [i["name"] for i in _StubDiscover(client)._discover_indices()]
    assert ".ds-auditbeat-8.15.3-2026.06.17-000001" in names  # data stream kept
    assert "cef-ssh" in names
    assert ".security-7" not in names                          # system index skipped
    assert ".kibana_1" not in names

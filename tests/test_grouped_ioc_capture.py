"""(a) — threat_hunt_search must actually populate the IoC store.

The hunt computes result["iocs"] from aggregations over ALL matched events, but the
simplified sample_events used for the timeline don't carry the structured fields the
extractor needs, so the store stayed empty (iocs_added:0 despite a non-empty response).
capture_grouped_iocs persists the pre-computed grouped IoCs.
"""

from unittest.mock import MagicMock, patch

from src.storage.auto_capture import capture_grouped_iocs
from src.storage.models import IoCType


def test_capture_grouped_iocs_persists_aggregation_iocs():
    client = MagicMock()
    client.active_investigation = MagicMock()
    client.add_iocs.return_value = 3
    grouped = {
        "user": [{"value": "root", "priority": 4}],
        "process": [{"value": "base64", "count": 48, "priority": 5}, {"value": "uname", "count": 10}],
    }
    with patch("src.storage.auto_capture.get_client", return_value=client):
        n = capture_grouped_iocs(grouped, source_tool="threat_hunt_search")
    assert n == 3
    iocs = client.add_iocs.call_args.args[0]
    assert {i.value for i in iocs} == {"root", "base64", "uname"}
    assert {i.type for i in iocs} == {IoCType.USER, IoCType.PROCESS}


def test_capture_grouped_iocs_maps_command_line_to_commandline():
    # threat_hunt_search emits the key "command_line" (smart_search), but IoCType's value
    # is "commandline" — without normalization these high-signal TTPs fall into OTHER.
    client = MagicMock()
    client.active_investigation = MagicMock()
    captured = {}

    def _add(iocs, **k):
        captured["iocs"] = iocs
        return len(iocs)

    client.add_iocs.side_effect = _add
    grouped = {"command_line": [{"value": "powershell -enc AAAA", "priority": 6}]}
    with patch("src.storage.auto_capture.get_client", return_value=client):
        capture_grouped_iocs(grouped, source_tool="threat_hunt_search")
    types = {i.type for i in captured["iocs"]}
    assert types == {IoCType.COMMANDLINE}, types


def test_capture_grouped_iocs_no_investigation_returns_zero():
    client = MagicMock()
    client.active_investigation = None
    with patch("src.storage.auto_capture.get_client", return_value=client):
        assert capture_grouped_iocs({"user": [{"value": "root"}]}) == 0


def test_capture_grouped_iocs_non_dict_returns_zero():
    client = MagicMock()
    client.active_investigation = MagicMock()
    with patch("src.storage.auto_capture.get_client", return_value=client):
        assert capture_grouped_iocs(None) == 0
        assert capture_grouped_iocs("nope") == 0


def test_capture_grouped_iocs_skips_empty_values():
    client = MagicMock()
    client.active_investigation = MagicMock()
    client.add_iocs.side_effect = lambda iocs, **k: len(iocs)
    grouped = {"user": [{"value": ""}, {"value": "root"}, {"value": None}]}
    with patch("src.storage.auto_capture.get_client", return_value=client):
        n = capture_grouped_iocs(grouped)
    assert n == 1  # only "root"

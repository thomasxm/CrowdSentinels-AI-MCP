"""hunt_for_ioc(ioc_type="ip") must not wildcard an ES `ip`-typed field.

Regression: the query added `{"wildcard": {"source.ip": "*<ip>*"}}` for every
field. ES rejects wildcard queries on `ip`-typed fields, so the whole request
400'd: "Can only use wildcard queries on ... not on [source.ip] which is of
type [ip]". IP hunts use exact/CIDR `term` matching instead, plus a `message`
phrase match for IPs embedded in log text.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))


def _client():
    """Build the client without running __init__ (which would connect to ES)."""
    from src.clients.common.threat_hunting import ThreatHuntingClient

    c = object.__new__(ThreatHuntingClient)
    c.client = MagicMock()
    c.client.search.return_value = {"hits": {"total": {"value": 0}, "hits": []}}
    c.logger = logging.getLogger("test")
    return c


def _keys_present(obj, key: str) -> bool:
    """Recursively check whether `key` appears anywhere in a nested query dict."""
    if isinstance(obj, dict):
        if key in obj:
            return True
        return any(_keys_present(v, key) for v in obj.values())
    if isinstance(obj, list):
        return any(_keys_present(v, key) for v in obj)
    return False


def _captured_body(c):
    call = c.client.search.call_args
    return call.kwargs.get("body", call.args[-1] if call.args else None)


def test_ip_hunt_has_no_wildcard_clause():
    c = _client()
    c.hunt_for_ioc(index="winlogbeat-*", ioc="10.50.1.99", ioc_type="ip")
    body = _captured_body(c)
    assert not _keys_present(body, "wildcard"), "ip hunt must not wildcard an ip-typed field"


def test_ip_hunt_uses_term_and_message_phrase():
    c = _client()
    c.hunt_for_ioc(index="winlogbeat-*", ioc="10.50.1.99", ioc_type="ip")
    body = _captured_body(c)
    # exact term match on the ip field, and a phrase match on message for embedded IPs
    assert _keys_present(body, "term")
    assert _keys_present(body, "match_phrase")
    assert "10.50.1.99" in str(body)
    assert "source.ip" in str(body)


def test_ip_cidr_is_passed_through_as_term():
    c = _client()
    c.hunt_for_ioc(index="winlogbeat-*", ioc="10.50.1.0/24", ioc_type="ip")
    body = _captured_body(c)
    assert not _keys_present(body, "wildcard")
    assert "10.50.1.0/24" in str(body)


def test_non_ip_types_still_use_wildcard():
    """Regression guard: filename/process/etc. keep substring wildcard matching."""
    c = _client()
    c.hunt_for_ioc(index="winlogbeat-*", ioc="SysCacheSvc.exe", ioc_type="filename")
    body = _captured_body(c)
    assert _keys_present(body, "wildcard")


def test_ip_hunt_does_not_raise_and_returns_results_shape():
    c = _client()
    result = c.hunt_for_ioc(index="winlogbeat-*", ioc="203.0.113.5", ioc_type="ip")
    assert result["ioc_type"] == "ip"
    assert result["total_hits"] == 0
    assert result["events"] == []

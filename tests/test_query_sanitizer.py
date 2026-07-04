"""Unit tests for the ip-field wildcard -> CIDR query sanitizer."""

from src.utils.query_sanitizer import sanitize_ip_field_wildcards


def test_single_octet_wildcard_becomes_slash_8():
    assert sanitize_ip_field_wildcards("destination.ip:10.*") == 'destination.ip:"10.0.0.0/8"'


def test_two_octet_wildcard_becomes_slash_16():
    assert sanitize_ip_field_wildcards("source.ip:172.16.*") == 'source.ip:"172.16.0.0/16"'


def test_three_octet_wildcard_becomes_slash_24():
    assert sanitize_ip_field_wildcards("destination.ip:192.168.0.*") == 'destination.ip:"192.168.0.0/24"'


def test_or_group_rewrites_every_member():
    src = "destination.ip:(10.* OR 172.16.* OR 192.168.*)"
    expected = 'destination.ip:("10.0.0.0/8" OR "172.16.0.0/16" OR "192.168.0.0/16")'
    assert sanitize_ip_field_wildcards(src) == expected


def test_the_real_broken_linux_network_prompt_clause():
    # The exact clause from linux_network_5 that produced the 400 in production.
    src = "NOT (destination.port:(80 OR 443 OR 53) AND destination.ip:(10.* OR 172.16.* OR 192.168.*))"
    out = sanitize_ip_field_wildcards(src)
    assert "10.*" not in out and "192.168.*" not in out
    assert 'destination.ip:("10.0.0.0/8" OR "172.16.0.0/16" OR "192.168.0.0/16")' in out
    # The port wildcard-free clause must be left untouched.
    assert "destination.port:(80 OR 443 OR 53)" in out


def test_non_ip_field_wildcards_are_untouched():
    # Domain / command-line wildcards must NOT be rewritten.
    src = "dns.question.name:(*microsoft* OR *google*) AND process.command_line:*10.*"
    assert sanitize_ip_field_wildcards(src) == src


def test_idempotent_on_existing_cidr():
    src = 'destination.ip:("10.0.0.0/8" OR "192.168.0.0/16")'
    assert sanitize_ip_field_wildcards(src) == src


def test_no_wildcard_is_noop():
    src = "network.direction:outbound AND destination.ip:8.8.8.8"
    assert sanitize_ip_field_wildcards(src) == src


def test_empty_and_none_safe():
    assert sanitize_ip_field_wildcards("") == ""
    assert sanitize_ip_field_wildcards(None) is None


def test_search_with_lucene_applies_sanitizer_before_es():
    """Regression: the general-purpose search_with_lucene client method must CIDR-sanitise
    ip-field wildcards so a caller-supplied query never reaches ES as a 400-inducing prefix
    term (the gap that still 400'd after only the prompt/batch paths were patched)."""
    import logging

    from src.clients.common.threat_hunting import ThreatHuntingClient

    captured: dict = {}

    class FakeClient:
        def search(self, index, body):
            captured["body"] = body
            return {"hits": {"total": {"value": 0}, "hits": []}}

    th = ThreatHuntingClient.__new__(ThreatHuntingClient)  # bypass live-ES __init__
    th.client = FakeClient()
    th.logger = logging.getLogger("test")

    th.search_with_lucene(
        index="auditbeat-*",
        lucene_query="destination.ip:(10.* OR 192.168.*)",
        size=1,
        field_substitution=False,  # skip the field_mapper path
    )
    sent = captured["body"]["query"]["bool"]["must"][0]["query_string"]["query"]
    assert "10.*" not in sent and "192.168.*" not in sent
    assert 'destination.ip:("10.0.0.0/8" OR "192.168.0.0/16")' in sent

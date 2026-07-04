"""
Lucene query sanitizers.

Elasticsearch ``ip``-typed fields (e.g. ``destination.ip``, ``source.ip``)
reject prefix/wildcard terms: a query like ``destination.ip:10.*`` raises

    BadRequestError(400, 'search_phase_execution_exception',
        'Can only use prefix queries on keyword, text and wildcard fields -
         not on [destination.ip] which is of type [ip]')

ip fields DO support CIDR notation, so the safe equivalent of the wildcard
``10.*`` is the CIDR ``"10.0.0.0/8"`` (the slash must be quoted so Lucene's
query_string parser does not read it as a regex delimiter).

``sanitize_ip_field_wildcards`` rewrites such wildcard octet patterns to the
equivalent CIDR mask, scoped to known ip field names so it never touches
wildcard terms on domain/text fields. It is a deterministic safety net applied
to hand-authored prompt templates and detection-rule queries before they reach
Elasticsearch — a malformed template degrades to a valid CIDR query instead of
400-ing and silently dropping an entire hunt prompt.
"""

import re

# ip-typed ECS/Beats fields that reject wildcard terms.
_IP_FIELDS = r"(?:destination|source|client|server|host|related)\.ip"

# A wildcard octet value: 1-4 leading octets followed by ".*"
#   10.*  -> 1 octet  -> /8
#   172.16.*    -> 2 octets -> /16
#   192.168.0.* -> 3 octets -> /24
_WILDCARD_OCTETS = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){0,3})\.\*")

# The value span of an ip field: either a parenthesised OR-group or a bare token.
_IP_VALUE_SPAN = re.compile(rf"({_IP_FIELDS}\s*:\s*)(\([^)]*\)|\S+)")


def _octets_to_cidr(match: re.Match) -> str:
    """Translate a wildcard octet prefix to a quoted CIDR mask (octet count * 8)."""
    base = match.group(1)
    specified = base.count(".") + 1
    if specified >= 4:  # already a full address with a trailing wildcard — clamp to /32 host
        specified = 4
    parts = base.split(".")[:4]
    parts += ["0"] * (4 - len(parts))
    prefix_len = specified * 8
    return f'"{".".join(parts)}/{prefix_len}"'


def sanitize_ip_field_wildcards(query: str) -> str:
    """
    Rewrite wildcard octet terms on ip-typed fields to equivalent CIDR masks.

    Only values of recognised ip fields are touched; wildcard terms on other
    fields (domains, command lines, etc.) are left intact. Idempotent — a query
    that already uses CIDR is returned unchanged.

    Examples:
        destination.ip:10.*
            -> destination.ip:"10.0.0.0/8"
        destination.ip:(10.* OR 172.16.* OR 192.168.*)
            -> destination.ip:("10.0.0.0/8" OR "172.16.0.0/16" OR "192.168.0.0/16")
    """
    if not query or "*" not in query:
        return query

    def _rewrite_span(span: re.Match) -> str:
        prefix, value = span.group(1), span.group(2)
        return prefix + _WILDCARD_OCTETS.sub(_octets_to_cidr, value)

    return _IP_VALUE_SPAN.sub(_rewrite_span, query)

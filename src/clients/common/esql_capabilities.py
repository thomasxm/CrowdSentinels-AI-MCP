"""Version-aware ES|QL feature capability detection.

Some ES|QL features are gated to newer Elasticsearch releases — e.g.
``METADATA _score`` (relevance scoring in ES|QL) and full-text function option
maps such as ``match(field, "x", {"fuzziness": "AUTO"})``. An older cluster
rejects a query that uses them with a raw ``parsing_exception`` (a leaked parser
stack trace), even though the query is perfectly valid on a newer cluster.

Rather than trust a hard-coded "feature X needs ES Y.Z" table (exact GA versions
are easy to get wrong and drift), we:

1. detect which gated features a given query *uses* (pure regex on the query), and
2. probe the LIVE cluster once with a tiny canary query per feature to learn
   which it *supports*.

A query that needs a feature the cluster lacks is then refused up front with a
clear, structured message — the tool degrades gracefully and tells the analyst
exactly why, instead of surfacing an opaque parse error. The probe is the source
of truth (it asks the real cluster), so we never block a query the cluster could
actually run.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# A guaranteed-nonexistent index so canary probes never scan data. ES|QL parses
# the query BEFORE resolving indices, so an unsupported feature still surfaces as
# a parsing_exception; a supported feature gets past the parser and fails only on
# index/column verification (which we read as "feature is supported").
_CANARY_INDEX = "_crowdsentinel_esql_canary_does_not_exist"

# Error fragments that mean the PARSER rejected the canary — i.e. the feature is
# genuinely not available on this cluster (conclusive "unsupported").
_UNSUPPORTED_MARKERS = (
    "parsing_exception",
    "token recognition error",
    "unsupported metadata field",
)

# Error fragments that mean the probe could not get a clean answer (cluster busy
# or unreachable), NOT that the feature is missing. These are INCONCLUSIVE: we
# must not cache them as a verdict, or a momentarily-stressed cluster would
# permanently disable gating. We re-probe on the next use instead.
_INCONCLUSIVE_MARKERS = (
    "circuit_breaking_exception",
    "search_phase_execution",
    "timeout",
    "timed out",
    "connection",
    "unavailable",
    "too many requests",
    "429",
    "502",
    "503",
    "504",
)


@dataclass(frozen=True)
class ESQLFeature:
    """A version-gated ES|QL feature: how to spot it, and how to probe for it."""

    key: str  # stable identifier, e.g. "metadata_score"
    label: str  # human-readable description
    pattern: str  # regex that matches a query USING this feature
    canary: str  # query whose only parse-risk is this feature
    hint: str  # remediation guidance shown to the analyst

    def used_by(self, query: str) -> bool:
        """True if *query* uses this feature."""
        if not query:
            return False
        return re.search(self.pattern, query) is not None


# Ordered list of the gated features CrowdSentinel's hunting pack can contain.
# Add new entries here as upstream rules adopt newer ES|QL syntax.
ESQL_FEATURES: list[ESQLFeature] = [
    ESQLFeature(
        key="metadata_score",
        label="METADATA _score (ES|QL relevance scoring)",
        pattern=r"(?i)\bmetadata\b[^|\n]*\b_score\b",
        canary=f"FROM {_CANARY_INDEX} METADATA _score | LIMIT 0",
        hint=(
            "`METADATA _score` is not available on this Elasticsearch version. "
            "Upgrade the cluster, or use a hunt that does not rely on ES|QL scoring."
        ),
    ),
    ESQLFeature(
        key="fulltext_options_map",
        label='full-text function options map, e.g. match(f, "x", {"fuzziness": "AUTO"})',
        pattern=r"(?i)\b(?:match|qstr|kql)\s*\([^)]*\{",
        canary=(
            f'FROM {_CANARY_INDEX} | WHERE match(message, "x", {{"fuzziness": "AUTO"}}) | LIMIT 0'
        ),
        hint=(
            "Full-text function option maps (the `{...}` argument) are not "
            "available on this Elasticsearch version. Upgrade the cluster, or use "
            "an exact/pattern match (e.g. RLIKE) instead of fuzzy full-text match."
        ),
    ),
    ESQLFeature(
        key="completion_command",
        label="COMPLETION command (ES|QL LLM inference)",
        # Matches COMPLETION only as a pipe command (`... | COMPLETION ...`), so a
        # column/string literal named "completion" never trips it.
        pattern=r"(?i)(?:^|\|)\s*completion\b",
        canary=f'FROM {_CANARY_INDEX} | COMPLETION x = "y" WITH z | LIMIT 0',
        hint=(
            "The `COMPLETION` command (ES|QL LLM inference) is not available on this "
            "Elasticsearch version. Upgrade the cluster, or use a hunt that does not "
            "rely on inline inference."
        ),
    ),
    ESQLFeature(
        key="inline_stats",
        label="INLINE STATS command",
        pattern=r"(?i)(?:^|\|)\s*inline\s+stats\b",
        canary=f"FROM {_CANARY_INDEX} | INLINE STATS x = COUNT(*) | LIMIT 0",
        hint=(
            "The `INLINE STATS` command is not available on this Elasticsearch "
            "version. Upgrade the cluster, or rewrite the hunt using a standard "
            "`STATS ... BY ...` aggregation."
        ),
    ),
    ESQLFeature(
        key="match_operator",
        label='":" match operator (field : "value" full-text search)',
        # Anchor to a filter position so only the bare operator matches. A ':' inside a
        # string (e.g. a KQL body: KQL("""tags : x""")) is already blanked by
        # _strip_string_literals before detection, so it never trips this.
        pattern=r'(?i)(?:^|\||\bwhere\b|\band\b|\bor\b|\bnot\b)\s*[\w.]+\s+:\s+"',
        canary=f'FROM {_CANARY_INDEX} | WHERE message : "x" | LIMIT 0',
        hint=(
            'The `:` match operator (`field : "value"`) is not available on this '
            "Elasticsearch version. Upgrade the cluster, or use MATCH() / LIKE / RLIKE."
        ),
    ),
    ESQLFeature(
        key="stats_where",
        label="per-aggregation STATS ... WHERE filter",
        # An aggregation `)` directly followed by WHERE, within one STATS command
        # (no pipe between). A normal `| STATS ... | WHERE ...` pipeline has a pipe and
        # does NOT match.
        pattern=r"(?is)\bstats\b[^|]*?\)\s+where\b",
        canary=f"FROM {_CANARY_INDEX} | STATS c = COUNT(*) WHERE c > 0 | LIMIT 0",
        hint=(
            "Per-aggregation filters (`STATS agg(...) WHERE ...`) are not available on "
            "this Elasticsearch version. Upgrade the cluster, or filter with a separate "
            "`| WHERE` after the STATS."
        ),
    ),
]


def _strip_string_literals(query: str) -> str:
    """Blank the CONTENTS of every string literal to empty ("") so feature-detection
    patterns match real ES|QL syntax only — never a token that happens to sit inside a
    quoted string (a ``:`` in a KQL body, a ``{`` in a message). The quotes are kept so
    positional patterns like ``field : ""`` still anchor. Handles ``"..."`` (with ``\\``
    escapes) and ``\"\"\"...\"\"\"`` raw strings. Blanking can only REMOVE matches inside
    strings, never add one, so it is safe for every existing feature pattern."""
    out: list[str] = []
    i, n = 0, len(query)
    while i < n:
        if query.startswith('"""', i):
            end = query.find('"""', i + 3)
            i = n if end == -1 else end + 3
            out.append('""')
            continue
        if query[i] == '"':
            i += 1
            while i < n:
                if query[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if query[i] == '"':
                    i += 1
                    break
                i += 1
            out.append('""')
            continue
        out.append(query[i])
        i += 1
    return "".join(out)


def features_used(query: str) -> list[ESQLFeature]:
    """Return the gated features a query uses (empty for ordinary queries).

    Detection runs against a string-literal-blanked view of the query so a gated token
    inside a quoted string (KQL bodies, message contents) never triggers a false gate.
    """
    if not query:
        return []
    scrubbed = _strip_string_literals(query)
    return [f for f in ESQL_FEATURES if f.used_by(scrubbed)]


def probe_outcome(error_text: str | None) -> str:
    """Classify a canary probe result as 'supported' / 'unsupported' / 'inconclusive'.

    Args:
        error_text: the exception/error string from running a canary, or None if
            the canary ran without error.

    Returns:
        - "supported": canary ran, or failed only on index/column verification
          (it got past the parser, so the feature itself is fine).
        - "unsupported": the parser rejected the canary (feature not on this ES).
        - "inconclusive": the cluster was busy/unreachable; verdict unknown.
    """
    if not error_text:
        return "supported"
    low = error_text.lower()
    if any(marker in low for marker in _UNSUPPORTED_MARKERS):
        return "unsupported"
    if any(marker in low for marker in _INCONCLUSIVE_MARKERS):
        return "inconclusive"
    return "supported"


def feature_supported_from_error(error_text: str | None) -> bool:
    """Fail-open boolean view of :func:`probe_outcome`.

    True unless the parser conclusively rejected the feature — an inconclusive
    probe reads as supported for THIS call so we never wrongly block a query.
    """
    return probe_outcome(error_text) != "unsupported"

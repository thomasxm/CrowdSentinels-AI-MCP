"""Tests for version-aware ES|QL feature capability detection."""

from src.clients.common.esql_capabilities import (
    ESQL_FEATURES,
    feature_supported_from_error,
    features_used,
    probe_outcome,
)

# Real query from the hunting pack that needs 8.17+ features.
SPOOFED_MS_QUERY = """
FROM logs-* METADATA _score
| WHERE @timestamp > now() - 30 day
| EVAL domain = COALESCE(url.domain, url.original)::STRING
| WHERE (
    match(url.domain, "microsoftonline.com", { "fuzziness": "AUTO", "max_expansions": 10 })
)
| EVAL confidence = CASE(_score >= 5.999, "low", "high")
| SORT _score DESC
"""

ORDINARY_QUERY = """
FROM logs-endpoint.events.process-*
| WHERE host.os.type == "windows"
| STATS count = COUNT(*) BY process.name
| SORT count DESC
| LIMIT 20
"""


class TestFeaturesUsed:
    def test_detects_metadata_score(self):
        keys = {f.key for f in features_used(SPOOFED_MS_QUERY)}
        assert "metadata_score" in keys

    def test_detects_fulltext_options_map(self):
        keys = {f.key for f in features_used(SPOOFED_MS_QUERY)}
        assert "fulltext_options_map" in keys

    def test_ordinary_query_uses_no_gated_features(self):
        assert features_used(ORDINARY_QUERY) == []

    def test_detects_completion_command(self):
        # Real shape from the detection pack — was leaking a raw parsing_exception
        # (mismatched input 'COMPLETION') instead of being gated.
        q = 'FROM logs-* | EVAL p = CONCAT("classify: ", message)\n| COMPLETION resp = p WITH my_model'
        assert "completion_command" in {f.key for f in features_used(q)}

    def test_detects_inline_stats(self):
        q = "FROM logs-* | INLINE STATS n = COUNT(*) BY host.name | WHERE n > 5"
        assert "inline_stats" in {f.key for f in features_used(q)}

    def test_completion_gate_ignores_column_named_completion(self):
        # 'completion' as an EVAL/column token (not a pipe command) must NOT trip the gate.
        q = "FROM logs-* | EVAL completion = 1 | STATS c = COUNT(*) BY completion"
        assert "completion_command" not in {f.key for f in features_used(q)}

    def test_mismatched_input_reads_as_unsupported(self):
        # The reactive fallback relies on this: a COMPLETION/INLINE parse error must
        # classify as 'unsupported' so execute() converts it to clean version gating.
        assert probe_outcome("parsing_exception: line 3:1: mismatched input 'COMPLETION'") == "unsupported"
        assert probe_outcome("parsing_exception: line 1:1: mismatched input 'INLINE'") == "unsupported"

    def test_detects_match_operator(self):
        q = 'FROM logs-* | WHERE powershell.file.script_block_text : "invoke|iex"'
        assert "match_operator" in {f.key for f in features_used(q)}

    def test_match_operator_ignores_colon_inside_kql_string(self):
        # ':' inside a KQL body is NOT the ES|QL match operator and must not be gated —
        # these queries parse fine where KQL() is supported.
        q = 'FROM logs-* | WHERE KQL("""kibana.alert.rule.tags : "Rule"""") | LIMIT 5'
        assert "match_operator" not in {f.key for f in features_used(q)}

    def test_detects_stats_where(self):
        q = "FROM logs-* | STATS n = COUNT_DISTINCT(port) WHERE sensitive == true BY host"
        assert "stats_where" in {f.key for f in features_used(q)}

    def test_normal_stats_then_where_pipeline_not_gated(self):
        # A standard `| STATS ... | WHERE ...` pipeline (pipe between) is ordinary.
        q = "FROM logs-* | STATS n = COUNT(*) BY host | WHERE n > 100"
        assert "stats_where" not in {f.key for f in features_used(q)}


class TestStripStringLiterals:
    def test_blanks_double_quoted_contents(self):
        from src.clients.common.esql_capabilities import _strip_string_literals

        assert _strip_string_literals('a == "http://x/y" and b') == 'a == "" and b'

    def test_blanks_triple_quoted_contents(self):
        from src.clients.common.esql_capabilities import _strip_string_literals

        assert _strip_string_literals('KQL("""tags : x""") | k') == 'KQL("") | k'

    def test_preserves_escaped_quote_inside_string(self):
        from src.clients.common.esql_capabilities import _strip_string_literals

        # The escaped quote must not prematurely close the string.
        assert _strip_string_literals(r'x == "a\"b" and y') == 'x == "" and y'

    def test_empty_query_is_safe(self):
        assert features_used("") == []
        assert features_used(None) == []  # type: ignore[arg-type]

    def test_match_without_options_map_not_flagged(self):
        # A plain match() with no `{...}` options arg must NOT trip the map detector.
        q = 'FROM logs-* | WHERE match(message, "powershell") | LIMIT 5'
        keys = {f.key for f in features_used(q)}
        assert "fulltext_options_map" not in keys

    def test_score_outside_metadata_not_flagged(self):
        # `_score` only counts when it appears in a METADATA clause.
        q = 'FROM logs-* | EVAL note = "_score is just text" | LIMIT 1'
        keys = {f.key for f in features_used(q)}
        assert "metadata_score" not in keys


class TestSupportFromError:
    def test_parsing_exception_means_unsupported(self):
        assert (
            feature_supported_from_error(
                "BadRequestError(400, 'parsing_exception', 'line 1:36: unsupported metadata field [_score]')"
            )
            is False
        )

    def test_token_recognition_error_means_unsupported(self):
        assert feature_supported_from_error("line 1:63: token recognition error at: '{'") is False

    def test_unknown_index_means_supported(self):
        # Got past the parser to index resolution -> feature itself is fine.
        assert (
            feature_supported_from_error(
                "verification_exception: Unknown index [_crowdsentinel_esql_canary_does_not_exist]"
            )
            is True
        )

    def test_unknown_column_means_supported(self):
        assert (
            feature_supported_from_error("verification_exception: Found 1 problem line 1:40: Unknown column [message]")
            is True
        )

    def test_no_error_means_supported(self):
        assert feature_supported_from_error(None) is True
        assert feature_supported_from_error("") is True

    def test_connection_error_fails_open(self):
        # An unrelated failure must NOT be read as "unsupported" (fail open).
        assert feature_supported_from_error("ConnectionError: timed out") is True


class TestProbeOutcome:
    def test_parser_rejection_is_unsupported(self):
        assert probe_outcome("BadRequestError(400, 'parsing_exception', '...')") == "unsupported"

    def test_no_error_is_supported(self):
        assert probe_outcome(None) == "supported"

    def test_verification_is_supported(self):
        assert probe_outcome("verification_exception: Unknown index [foo]") == "supported"

    def test_circuit_breaker_is_inconclusive(self):
        # The critical case: a busy cluster must NOT be read as a verdict.
        assert probe_outcome("circuit_breaking_exception: [parent] Data too large") == "inconclusive"

    def test_timeout_is_inconclusive(self):
        assert probe_outcome("ConnectionTimeout: request timed out") == "inconclusive"

    def test_503_is_inconclusive(self):
        assert probe_outcome("ApiError(503, 'unavailable', ...)") == "inconclusive"


class TestFeatureRegistry:
    def test_keys_unique(self):
        keys = [f.key for f in ESQL_FEATURES]
        assert len(keys) == len(set(keys))

    def test_canaries_target_canary_index(self):
        # Every canary must hit the nonexistent canary index so it never scans data.
        for f in ESQL_FEATURES:
            assert "_crowdsentinel_esql_canary_does_not_exist" in f.canary

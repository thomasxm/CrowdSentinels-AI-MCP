"""Trust-boundary tests: app <-> Elasticsearch through the real client factory.

Strategy mapping: "integration testing ... validating the connections and
their trust boundaries between services ... communicating over permitted
protocols only" — each test drives ``create_search_client`` exactly the way
production does (environment variables) against a real Elasticsearch.
"""

import pytest

from src.clients import create_search_client


class TestAuthenticationBoundary:
    """Application-level authentication against a secured cluster."""

    def test_correct_credentials_connect(self, es_env, es_suite):
        """Factory + valid creds -> live client whose identity checks out."""
        client = create_search_client("elasticsearch")
        info = client.client.info()
        assert "cluster_name" in info
        assert info["version"]["number"], "ES must report a version"

    def test_wrong_password_rejected_fail_fast(self, es_env, es_suite):
        """Wrong password must raise an auth error at construction — never a
        silently-degraded client."""
        if not es_suite.username:
            pytest.skip("BYO cluster is unsecured; auth boundary not testable")
        es_env.setenv("ELASTICSEARCH_PASSWORD", "definitely-wrong-password")
        with pytest.raises(Exception, match="401|[Aa]uthentication|[Uu]nauthorized"):
            create_search_client("elasticsearch")

    def test_missing_credentials_rejected(self, clean_es_env, es_suite):
        """No credentials against a secured cluster must be rejected."""
        if not es_suite.username:
            pytest.skip("BYO cluster is unsecured; auth boundary not testable")
        clean_es_env.setenv("ELASTICSEARCH_HOSTS", es_suite.url)
        clean_es_env.setenv("VERIFY_CERTS", "false")
        with pytest.raises(Exception, match="401|[Aa]uthentication|[Uu]nauthorized|[Ss]ecurity"):
            create_search_client("elasticsearch")


class TestProtocolBoundary:
    """Permitted protocols only: no silent scheme downgrades, fail fast."""

    def test_explicit_https_to_http_endpoint_fails_no_downgrade(self, es_env, es_suite):
        """Pinning https:// against a plain-http listener must FAIL.

        The factory's HTTP fallback exists only for the built-in default
        host; explicitly configured hosts must be honoured verbatim. A
        silent https->http downgrade would be a real security defect.
        """
        if not es_suite.url.startswith("http://"):
            pytest.skip("Suite ES is already TLS; downgrade scenario not applicable")
        es_env.setenv("ELASTICSEARCH_HOSTS", es_suite.url.replace("http://", "https://", 1))
        with pytest.raises(Exception, match=r"(?i)ssl|tls|record|handshake|connection"):
            create_search_client("elasticsearch")

    def test_unreachable_host_fails_fast(self, es_env):
        """A dead endpoint must raise promptly (fail-fast), not hang."""
        import time

        es_env.setenv("ELASTICSEARCH_HOSTS", "http://127.0.0.1:1")  # nothing listens on port 1
        start = time.monotonic()
        with pytest.raises(Exception, match=r"(?i)connection|refused|unreachable|timed?\s?out"):
            create_search_client("elasticsearch")
        assert time.monotonic() - start < 30, "Connection failure took too long — fail-fast is broken"

"""Integration-tier fixtures: project client factory wired to the suite ES.

Every test here exercises the REAL trust boundary: the project's own
``create_search_client`` factory, driven purely by environment variables,
against a real Elasticsearch.
"""

import pytest

# Env vars the factory reads; cleared so the host environment (or a user
# ~/.crowdsentinel/.env) can never leak into trust-boundary assertions.
_FACTORY_ENV = [
    "ELASTICSEARCH_HOSTS",
    "ELASTICSEARCH_USERNAME",
    "ELASTICSEARCH_PASSWORD",
    "ELASTICSEARCH_API_KEY",
    "ELASTICSEARCH_BEARER_TOKEN",
    "BEARER_TOKEN",
    "ELASTICSEARCH_CLOUD_ID",
    "CLOUD_ID",
    "ELASTICSEARCH_CA_CERT",
    "CA_CERT",
    "ELASTICSEARCH_CLIENT_CERT",
    "CLIENT_CERT",
    "ELASTICSEARCH_CLIENT_KEY",
    "CLIENT_KEY",
    "REQUEST_TIMEOUT",
    "VERIFY_CERTS",
]


@pytest.fixture
def clean_es_env(monkeypatch):
    """Strip all factory-relevant env vars; tests then set exactly what they mean."""
    for var in _FACTORY_ENV:
        monkeypatch.delenv(var, raising=False)
    return monkeypatch


@pytest.fixture
def es_env(clean_es_env, es_suite):
    """Point the factory at the suite ES with correct credentials."""
    clean_es_env.setenv("ELASTICSEARCH_HOSTS", es_suite.url)
    if es_suite.username:
        clean_es_env.setenv("ELASTICSEARCH_USERNAME", es_suite.username)
        clean_es_env.setenv("ELASTICSEARCH_PASSWORD", es_suite.password)
    clean_es_env.setenv("VERIFY_CERTS", "false")
    clean_es_env.setenv("REQUEST_TIMEOUT", "10")
    return clean_es_env

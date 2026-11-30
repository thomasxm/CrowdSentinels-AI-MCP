"""Root test configuration: tiered test-suite gating.

The suite follows a bottom-up pyramid (see tests/README.md):

    unit         -> everything outside the live-tier directories (default run)
    integration  -> tests/integration/  (real Elasticsearch, trust boundaries)
    api          -> tests/api/          (real MCP server over streamable-http)
    e2e          -> tests/e2e/          (real MCP client, full analyst journey)
    system       -> tests/system/       (pre-existing tier: BYO range ES + internet)

Live tiers are opt-in so the default `pytest tests/` run stays fast and
hermetic. Enable them explicitly:

    pytest tests/integration --run-integration
    pytest tests/api         --run-api
    pytest tests/e2e         --run-e2e

or use the Makefile targets (`make test-integration` etc.), which also
provision Elasticsearch via testcontainers when CS_TEST_ES_URL is not set.
"""

import sys
from pathlib import Path

import pytest

# tests/ is a namespace package; make `tests.suite` importable regardless of
# how pytest was invoked by pinning the repo root onto sys.path.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

_TIER_DIRS = {
    "integration": "integration",
    "api": "api",
    "e2e": "e2e",
    # Pre-existing BYO-range tier: gated too, so a developer with
    # ELASTICSEARCH_HOSTS exported cannot hit a real cluster from the
    # default (hermetic) unit run.
    "system": "system",
}

_TIER_FLAGS = {
    "integration": "--run-integration",
    "api": "--run-api",
    "e2e": "--run-e2e",
    "system": "--run-system",
}


def pytest_addoption(parser):
    group = parser.getgroup("crowdsentinel test-suite tiers")
    group.addoption(
        "--run-integration",
        action="store_true",
        default=False,
        help="Run integration-tier tests (real Elasticsearch via testcontainers or CS_TEST_ES_URL)",
    )
    group.addoption(
        "--run-api",
        action="store_true",
        default=False,
        help="Run API-tier tests (real MCP server subprocess over streamable-http)",
    )
    group.addoption(
        "--run-e2e",
        action="store_true",
        default=False,
        help="Run E2E-tier tests (real MCP client over the wire, full journey)",
    )
    group.addoption(
        "--run-system",
        action="store_true",
        default=False,
        help="Run system-tier tests (BYO Elasticsearch via ELASTICSEARCH_HOSTS + internet access)",
    )


def _tier_for(item) -> str | None:
    """Return the live tier a collected test belongs to, if any (by directory)."""
    tests_root = Path(item.config.rootpath) / "tests"
    try:
        rel = Path(item.fspath).relative_to(tests_root)
    except ValueError:
        return None
    top = rel.parts[0] if rel.parts else ""
    for tier, dirname in _TIER_DIRS.items():
        if top == dirname:
            return tier
    return None


def pytest_collection_modifyitems(config, items):
    """Auto-mark live-tier tests by directory and skip them unless opted in."""
    for item in items:
        tier = _tier_for(item)
        if tier is None:
            continue
        item.add_marker(getattr(pytest.mark, tier))
        if not config.getoption(_TIER_FLAGS[tier]):
            item.add_marker(
                pytest.mark.skip(reason=f"{tier} tier is opt-in: pass {_TIER_FLAGS[tier]} (or use `make test-{tier}`)")
            )


# ---------------------------------------------------------------------------
# Session fixtures for the live tiers (lazy: never touched by the unit tier).
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def es_suite():
    """Elasticsearch for the live tiers: CS_TEST_ES_URL if set, else a container."""
    from tests.suite.es_container import byo_endpoint_from_env, docker_available, start_es_container, wait_for_es

    byo = byo_endpoint_from_env()
    if byo is not None:
        wait_for_es(byo, timeout_s=15)
        yield byo
        return

    if not docker_available():
        pytest.skip("Live tiers need Docker (or set CS_TEST_ES_URL to an existing cluster)")

    container, endpoint = start_es_container()
    try:
        yield endpoint
    finally:
        container.stop()


@pytest.fixture(scope="session")
def seeded_index(es_suite):
    """Deterministic attack dataset; yields the index name, cleans up after."""
    from tests.suite.seed import delete_index, seed_index

    name = seed_index(es_suite)
    try:
        yield name
    finally:
        delete_index(es_suite)


@pytest.fixture(scope="session")
def mcp_server_proc(es_suite, tmp_path_factory):
    """The real MCP server subprocess over streamable-http (api/e2e tiers)."""
    from tests.suite.server_proc import start_mcp_server

    log_dir = tmp_path_factory.mktemp("mcp-server-logs")
    server = start_mcp_server(es_suite, log_dir)
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def disposable_mcp_server(es_suite, tmp_path):
    """A throwaway server instance for tests that may wedge the process.

    Session-crash probes (tests/api/test_session_isolation.py) must never run
    against the shared session server — a wedged shared server poisons every
    later test in the run.
    """
    from tests.suite.server_proc import start_mcp_server

    server = start_mcp_server(es_suite, tmp_path)
    try:
        yield server
    finally:
        server.stop()

"""Elasticsearch provisioning for the live test tiers.

Two modes:

1. BYO cluster (opt-in): set CS_TEST_ES_URL (+ CS_TEST_ES_USERNAME /
   CS_TEST_ES_PASSWORD if secured). Nothing is started or stopped; test
   indices are namespaced under ``cs-suite-*`` and cleaned up afterwards.

2. Testcontainers (default): boots a single-node Elasticsearch 8.17.2 with
   security ENABLED over plain HTTP. Security stays on because the
   integration tier validates the authentication trust boundary
   (correct creds -> 200, wrong creds -> 401), which a security-off
   container cannot express.
"""

import os
import secrets
import time
from dataclasses import dataclass

import httpx

ES_IMAGE = os.environ.get("CS_TEST_ES_IMAGE", "docker.elastic.co/elasticsearch/elasticsearch:8.17.2")
ES_STARTUP_TIMEOUT_S = int(os.environ.get("CS_TEST_ES_STARTUP_TIMEOUT", "120"))


@dataclass(frozen=True)
class ESEndpoint:
    """Connection details for the suite's Elasticsearch."""

    url: str
    username: str
    password: str
    managed: bool  # True when the suite owns (and must stop) the container

    @property
    def auth(self) -> tuple[str, str] | None:
        return (self.username, self.password) if self.username else None


def byo_endpoint_from_env() -> ESEndpoint | None:
    """Return a BYO endpoint when CS_TEST_ES_URL is set, else None."""
    url = os.environ.get("CS_TEST_ES_URL", "").strip()
    if not url:
        return None
    return ESEndpoint(
        url=url.rstrip("/"),
        username=os.environ.get("CS_TEST_ES_USERNAME", ""),
        password=os.environ.get("CS_TEST_ES_PASSWORD", ""),
        managed=False,
    )


def docker_available() -> bool:
    """True when a Docker daemon is reachable (testcontainers can run)."""
    try:
        import docker

        docker.from_env().ping()
        return True
    except Exception:
        return False


def wait_for_es(endpoint: ESEndpoint, timeout_s: int = ES_STARTUP_TIMEOUT_S) -> None:
    """Block until ES answers an authenticated root request, or raise."""
    deadline = time.monotonic() + timeout_s
    last_error: str = "no attempt made"
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(endpoint.url, auth=endpoint.auth, verify=False, timeout=5)
            if resp.status_code == 200:
                return
            last_error = f"HTTP {resp.status_code}: {resp.text[:200]}"
        except Exception as exc:  # noqa: BLE001 - report the last failure verbatim
            last_error = repr(exc)
        time.sleep(2)
    raise TimeoutError(f"Elasticsearch at {endpoint.url} not ready after {timeout_s}s (last: {last_error})")


def start_es_container():
    """Start a managed single-node secured ES container.

    Returns (container, ESEndpoint). Caller owns container.stop().
    """
    from testcontainers.core.container import DockerContainer
    from testcontainers.core.waiting_utils import wait_for_logs

    password = secrets.token_hex(16)
    container = (
        DockerContainer(ES_IMAGE)
        .with_env("discovery.type", "single-node")
        .with_env("xpack.security.enabled", "true")
        .with_env("xpack.security.http.ssl.enabled", "false")
        .with_env("ELASTIC_PASSWORD", password)
        .with_env("ES_JAVA_OPTS", "-Xms512m -Xmx512m")
        .with_env("cluster.routing.allocation.disk.watermark.low", "2gb")
        .with_env("cluster.routing.allocation.disk.watermark.high", "1gb")
        .with_env("cluster.routing.allocation.disk.watermark.flood_stage", "512mb")
        .with_exposed_ports(9200)
    )
    container.start()
    try:
        wait_for_logs(container, r"(started|license mode is)", timeout=ES_STARTUP_TIMEOUT_S)
        host = container.get_container_host_ip()
        port = container.get_exposed_port(9200)
        endpoint = ESEndpoint(
            url=f"http://{host}:{port}",
            username="elastic",
            password=password,
            managed=True,
        )
        wait_for_es(endpoint)
    except Exception:
        container.stop()
        raise
    return container, endpoint

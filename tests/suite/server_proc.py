"""Real MCP server subprocess for the api/e2e tiers.

Boots the actual entrypoint (`python -m src.server crowdsentinel-mcp-server`)
over streamable-http, pointed at the suite's Elasticsearch. No in-process
shortcuts: requests cross a real TCP socket, exactly like production.
"""

import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

from .es_container import ESEndpoint

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_STARTUP_TIMEOUT_S = int(os.environ.get("CS_TEST_SERVER_STARTUP_TIMEOUT", "90"))

INITIALIZE_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "clientInfo": {"name": "cs-test-suite", "version": "1.0"},
    },
}

MCP_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


@dataclass
class MCPServerProcess:
    """Handle for a running MCP server subprocess."""

    process: subprocess.Popen
    url: str  # e.g. http://127.0.0.1:PORT/mcp/
    log_file: Path

    def is_alive(self) -> bool:
        return self.process.poll() is None

    def stop(self) -> None:
        if self.is_alive():
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)

    def read_log(self) -> str:
        return self.log_file.read_text(errors="replace") if self.log_file.exists() else ""


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_mcp_server(
    es: ESEndpoint,
    log_dir: Path,
    extra_env: dict[str, str] | None = None,
) -> MCPServerProcess:
    """Start the real server subprocess and wait until it answers initialize."""
    port = free_port()
    url = f"http://127.0.0.1:{port}/mcp/"
    log_file = log_dir / f"mcp-server-{port}.log"
    stdout_file = log_dir / f"mcp-server-{port}.stdout"

    env = os.environ.copy()
    # Neutralise every alternate ES endpoint/auth channel the client factory
    # honours — an inherited ELASTICSEARCH_CLOUD_ID would take precedence over
    # the test HOSTS and silently point the server at a real cloud cluster.
    for var in (
        "ELASTICSEARCH_CLOUD_ID",
        "CLOUD_ID",
        "ELASTICSEARCH_API_KEY",
        "ELASTICSEARCH_BEARER_TOKEN",
        "BEARER_TOKEN",
        "ELASTICSEARCH_CA_CERT",
        "CA_CERT",
        "ELASTICSEARCH_CLIENT_CERT",
        "CLIENT_CERT",
        "ELASTICSEARCH_CLIENT_KEY",
        "CLIENT_KEY",
    ):
        env.pop(var, None)
    env.update(
        {
            "ELASTICSEARCH_HOSTS": es.url,
            "ELASTICSEARCH_USERNAME": es.username,
            "ELASTICSEARCH_PASSWORD": es.password,
            "VERIFY_CERTS": "false",
            "CROWDSENTINEL_LOG_FILE": str(log_file),
        }
    )
    # Deterministic origin policy: default (loopback-only) unless a test overrides.
    env.pop("MCP_ALLOWED_ORIGINS", None)
    if extra_env:
        env.update(extra_env)

    with open(stdout_file, "wb") as out:
        process = subprocess.Popen(  # noqa: S603 - fixed argv, test harness
            [
                sys.executable,
                "-m",
                "src.server",
                "crowdsentinel-mcp-server",
                "--transport",
                "streamable-http",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            cwd=REPO_ROOT,
            env=env,
            stdout=out,
            stderr=subprocess.STDOUT,
        )

    server = MCPServerProcess(process=process, url=url, log_file=log_file)
    deadline = time.monotonic() + SERVER_STARTUP_TIMEOUT_S
    last_error = "no attempt made"
    while time.monotonic() < deadline:
        if not server.is_alive():
            tail = stdout_file.read_text(errors="replace")[-2000:]
            raise RuntimeError(f"MCP server exited during startup (rc={process.returncode}). Tail:\n{tail}")
        try:
            resp = httpx.post(url, json=INITIALIZE_BODY, headers=MCP_HEADERS, timeout=5)
            if resp.status_code == 200:
                return server
            last_error = f"HTTP {resp.status_code}"
        except Exception as exc:  # noqa: BLE001 - report the last failure verbatim
            last_error = repr(exc)
        time.sleep(1)

    server.stop()
    raise TimeoutError(f"MCP server at {url} not ready after {SERVER_STARTUP_TIMEOUT_S}s (last: {last_error})")

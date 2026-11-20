"""The `fleet` upstream (Fleet's fleet-mcp, operator-built and pinned by SHA-256): argument policy,
the verified copy, the connection settings (token from a private file, only the Fleet host
unproxied), setup's copy-in, and only the read-only tools registered. The live run against a lab
Fleet is in the commit message."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastmcp import Client
from fastmcp.exceptions import ToolError

from src.posture import upstreams
from src.posture.setup.engine import StepError

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")
NEVER = ("run_live_query", "prepare_live_query", "get_queries", "get_vetted_queries", "get_osquery_schema",
         "refresh_osquery_schema", "get_host_users")  # fmt: skip


@pytest.fixture
def ctx(configured_home):
    from src.posture.service import ServiceContext

    return ServiceContext.from_env()


def _binary(tmp_path: Path, content: bytes = b"#!/bin/sh\necho fleet-mcp\n") -> tuple[Path, str]:
    path = tmp_path / "fleet-mcp"
    path.write_bytes(content)
    return path, hashlib.sha256(content).hexdigest()


def _token(tmp_path: Path, mode: int = 0o600) -> Path:
    path = tmp_path / "fleet.token"
    path.write_text("secret-token-value\n")
    path.chmod(mode)
    return path


def _configure(ctx, tmp_path, allow: list[str], **extra) -> dict:
    binary, sha = _binary(tmp_path)
    upstream = {"name": "fleet", "preset": "fleet", "allow": allow, "fleet_url": "https://fleet.example.com",
                "fleet_api_key_file": str(_token(tmp_path)), "binary": str(binary), "binary_sha256": sha, **extra}  # fmt: skip
    config_file = ctx.home.config_dir / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["upstreams"] = [upstream]
    config_file.write_text(yaml.safe_dump(document))
    return upstream


class TestPolicy:
    def test_arguments_are_strings_of_the_right_kind(self):
        assert upstreams.check_fleet("get_endpoints", {"platform": "Linux", "status": "online", "per_page": 5}) == {
            "platform": "linux", "status": "online", "per_page": "5"}  # fmt: skip
        assert upstreams.check_fleet("get_policy_hosts", {"policy_id": "12", "response": "failing"}) == {
            "policy_id": "12", "response": "failing"}  # fmt: skip
        for tool, bad in (("get_endpoints", {"platform": "ubuntu"}), ("get_endpoints", {"per_page": "1000"}),
                          ("get_host", {"host_id": "../1"}), ("get_host", {"host_id": "0"}),
                          ("get_vulnerability_hosts", {"cve_id": "CVE-24-1"}), ("get_vulnerability_hosts", {}),
                          ("get_policy_hosts", {"policy_id": "1", "response": "fail"}),
                          ("get_software", {"vulnerable": "yes"}), ("get_software", {"source": "../x"}),
                          ("get_endpoints", {"query": "a\x00b"}), ("get_labels", {"query": "x"}),
                          ("run_live_query", {"sql": "SELECT 1"}), ("get_host_users", {"host_id": "1"})):  # fmt: skip
            with pytest.raises(upstreams.UpstreamError):
                upstreams.check_fleet(tool, bad)

    def test_the_preset_never_offers_live_queries(self):
        assert not set(NEVER) & set(upstreams.PRESETS["fleet"].tools)

    def test_the_config_needs_fleet_settings_only_for_fleet(self, tmp_path):
        from pydantic import ValidationError

        from src.posture.config.models import UpstreamConfig

        good = {"name": "fleet", "preset": "fleet", "fleet_url": "https://fleet.example.com",
                "fleet_api_key_file": "/etc/posture/fleet.token", "binary_sha256": "a" * 64}  # fmt: skip
        UpstreamConfig(**good)
        UpstreamConfig(**{**good, "fleet_url": "http://127.0.0.1:18080"})  # a lab Fleet on loopback
        for bad in ({"fleet_url": "http://fleet.example.com"}, {"binary_sha256": None}, {"fleet_api_key_file": "x"},
                    {"allow": ["run_live_query"]}, {"python_index": "https://pypi.example"}):  # fmt: skip
            with pytest.raises(ValidationError):
                UpstreamConfig(**{**good, **bad})
        with pytest.raises(ValidationError, match="only for preset fleet"):
            UpstreamConfig(name="osv", preset="osv", fleet_url="https://fleet.example.com")


class TestLaunch:
    def test_a_verified_copy_and_only_the_fleet_host_unproxied(self, tmp_path):
        workdir, scratch = tmp_path / "work", tmp_path / "scratch"
        scratch.mkdir()
        binary, sha = _binary(tmp_path)
        (workdir / "bin").mkdir(parents=True)
        (workdir / "bin" / "fleet-mcp").write_bytes(binary.read_bytes())
        upstream = SimpleNamespace(binary_sha256=sha, fleet_url="https://fleet.example.com:8443",
                                   fleet_api_key_file=str(_token(tmp_path)), fleet_ca_file=None)  # fmt: skip
        command, args, env = upstreams._launch(None, upstreams.PRESETS["fleet"], workdir, scratch, upstream)
        assert command == str(scratch / "fleet-mcp") and Path(command).read_bytes() == binary.read_bytes()
        assert args == ("-transport", "stdio") and env["FLEET_BASE_URL"] == "https://fleet.example.com:8443"
        assert env["FLEET_API_KEY"] == "secret-token-value" and len(env["MCP_AUTH_TOKEN"]) == 64
        assert env["NO_PROXY"] == "fleet.example.com" and env["HTTPS_PROXY"] == "http://127.0.0.1:9"
        assert env["PATH"] == f"{scratch}/no-programs" and env["FLEET_MCP_SCHEMA_REFRESH_DISABLE"] == "1"
        again = tmp_path / "again"
        again.mkdir()
        assert (
            upstreams._launch(None, upstreams.PRESETS["fleet"], workdir, again, upstream)[2]["MCP_AUTH_TOKEN"]
            != env["MCP_AUTH_TOKEN"]
        )

    def test_a_changed_binary_or_a_loose_token_file_is_refused(self, tmp_path):
        workdir, scratch = tmp_path / "work", tmp_path / "scratch"
        scratch.mkdir()
        (workdir / "bin").mkdir(parents=True)
        (workdir / "bin" / "fleet-mcp").write_bytes(b"tampered")
        upstream = SimpleNamespace(binary_sha256="a" * 64, fleet_url="https://f.example", fleet_api_key_file=str(_token(tmp_path)),
                                   fleet_ca_file=None)  # fmt: skip
        with pytest.raises(upstreams.UpstreamError, match="does not match upstreams"):
            upstreams._launch(None, upstreams.PRESETS["fleet"], workdir, scratch, upstream)
        assert not (scratch / "fleet-mcp").exists(), "a copy that does not match is removed"
        if os.geteuid() != 0:
            (tmp_path / "x").mkdir()
            loose = _token(tmp_path / "x", 0o644)
            with pytest.raises(upstreams.UpstreamError, match="mode 0600") as caught:
                upstreams._secret(loose)
            assert "secret-token-value" not in str(caught.value)


@pytest.mark.asyncio
async def test_an_upstream_tool_error_is_passed_on_cleaned(ctx, tmp_path, monkeypatch):
    _configure(ctx, tmp_path, ["get_host"])
    monkeypatch.setattr(upstreams, "_launch", lambda c, preset, workdir, scratch, upstream=None: ("/bin/true", (), {}))

    async def refusing(*args):
        raise ToolError("Host not found\x1b[31m: x" + "y" * 500)

    monkeypatch.setattr(upstreams, "_call", refusing)
    with pytest.raises(upstreams.UpstreamError) as caught:
        await upstreams.acall(ctx, "fleet", "get_host", {"identifier": "x"}, "tester")
    message = str(caught.value)
    assert (
        "answered with an error (untrusted): Host not found" in message and "\x1b" not in message and len(message) < 400
    )
    entries = [json.loads(line) for line in ctx.home.ledger_file.read_text().splitlines()]
    assert entries[-1]["detail"]["outcome"] == "upstream error"


@pytest.mark.asyncio
async def test_only_the_allowed_fleet_tools_are_registered(ctx, tmp_path, monkeypatch):
    from src.posture.server import build_server

    _configure(ctx, tmp_path, ["get_software", "get_vulnerability_hosts"])
    seen = []

    async def fake(c, name, tool, arguments, actor):
        seen.append((tool, arguments))
        return {"upstream": name, "tool": tool, "untrusted": "ok", "truncated": False}

    monkeypatch.setattr(upstreams, "acall", fake)
    async with Client(build_server()) as client:
        tools = {t.name: t for t in await client.list_tools() if t.name.startswith("fleet_")}
        assert sorted(tools) == ["fleet_get_software", "fleet_get_vulnerability_hosts"]
        assert tools["fleet_get_software"].annotations.readOnlyHint is True
        await client.call_tool("fleet_get_vulnerability_hosts", {"cve_id": "CVE-2024-3094", "status": "online"})
        with pytest.raises(ToolError, match="CVE id"):
            await client.call_tool("fleet_get_vulnerability_hosts", {"cve_id": "x"})
    assert seen == [("get_vulnerability_hosts", {"cve_id": "CVE-2024-3094", "status": "online"})]


def test_setup_copies_the_pinned_binary_in_and_refuses_another(ctx, tmp_path):
    from src.posture.setup.steps.upstreams import UpstreamsStep

    upstream = _configure(ctx, tmp_path, ["get_labels"])
    setup = SimpleNamespace(home=ctx.home, check=False, actor="tester")
    changes = UpstreamsStep()._binaries(setup)
    assert [c.action for c in changes] == ["import_binary"]
    UpstreamsStep()._import(setup, Path(changes[0].target))
    target = Path(changes[0].target)
    assert (
        target.read_bytes() == Path(upstream["binary"]).read_bytes() and oct(target.stat().st_mode & 0o777) == "0o500"
    )
    assert UpstreamsStep()._binaries(setup) == (), "a rerun changes nothing"
    Path(upstream["binary"]).write_bytes(b"another build")
    target.chmod(0o700)
    target.write_bytes(b"changed")
    with pytest.raises(StepError, match="does not match"):
        UpstreamsStep()._import(setup, Path(UpstreamsStep()._binaries(setup)[0].target))


def test_setup_says_what_to_do_without_a_binary(ctx, tmp_path):
    from src.posture.setup.steps.upstreams import UpstreamsStep

    upstream = _configure(ctx, tmp_path, ["get_labels"])
    config_file = ctx.home.config_dir / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["upstreams"] = [{k: v for k, v in upstream.items() if k != "binary"}]
    config_file.write_text(yaml.safe_dump(document))
    with pytest.raises(StepError, match="build fleet-mcp"):
        UpstreamsStep()._binaries(SimpleNamespace(home=ctx.home, check=False))


def test_the_token_file_is_read_safely(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("ownership checks need a non-root user")
    good = _token(tmp_path)
    assert upstreams._secret(good) == "secret-token-value"
    link = tmp_path / "link.token"
    link.symlink_to(good)
    with pytest.raises(upstreams.UpstreamError, match="cannot be read"):
        upstreams._secret(link)  # never through a link
    fifo = tmp_path / "fifo.token"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(upstreams.UpstreamError, match="regular file"):
        upstreams._secret(fifo)  # never blocks on a pipe
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    with pytest.raises(upstreams.UpstreamError, match="folder no one else can write"):
        upstreams._secret(_token(shared))


def test_the_binary_must_be_a_regular_file(tmp_path):
    fifo = tmp_path / "fleet-mcp"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(upstreams.UpstreamError, match="not a regular file"):
        upstreams.copy_verified(fifo, tmp_path / "copy", "a" * 64)


# ── direct tests (CI policy: every public function named by a test) ──


@pytest.mark.asyncio
async def test_register_fleet_adds_only_allowed_read_tools_named_after_the_upstream(ctx, monkeypatch):
    from fastmcp import FastMCP

    from src.posture.tools.upstreams_fleet import register_fleet

    seen = []

    async def fake(c, name, tool, arguments, actor):
        seen.append((name, tool, arguments))
        return {"upstream": name, "tool": tool, "untrusted": "ok", "truncated": False}

    monkeypatch.setattr(upstreams, "acall", fake)
    mcp = FastMCP("direct")
    register_fleet(mcp, ctx, "corpfleet", ("get_host", "get_labels", "run_live_query"))
    async with Client(mcp) as client:
        tools = {t.name: t for t in await client.list_tools()}
        assert sorted(tools) == ["corpfleet_get_host", "corpfleet_get_labels"], "never a live query"
        assert all(t.annotations.readOnlyHint and t.annotations.openWorldHint for t in tools.values())
        await client.call_tool("corpfleet_get_host", {"host_id": "12"})
        with pytest.raises(ToolError):
            await client.call_tool("corpfleet_get_host", {"host_id": "../1"})
    assert seen == [("corpfleet", "get_host", {"host_id": "12"})], "a refusal never reaches the upstream"

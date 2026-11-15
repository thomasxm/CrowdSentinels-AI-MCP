"""P5 slice 1: the upstream gateway (src/posture/upstreams.py, src/posture/tools/upstreams.py). The
live run against OSV-Scanner 2.7.1 `experimental-mcp` (allowed tools work, ignore_vulnerability
never offered, bad ids and outside paths refused, every call ledgered) is in the commit."""

from __future__ import annotations

import json
import sys

import pytest
import yaml
from fastmcp import Client
from fastmcp.exceptions import ToolError

from src.posture import upstreams

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")


@pytest.fixture
def ctx(configured_home):
    from src.posture.service import ServiceContext

    return ServiceContext.from_env()


def _configure(ctx, allow: list[str] | None) -> None:
    config_file = ctx.home.config_dir / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["upstreams"] = [] if allow is None else [{"name": "osv", "preset": "osv", "allow": allow}]
    config_file.write_text(yaml.safe_dump(document))


class TestPolicy:
    @pytest.mark.parametrize(
        "good", ["CVE-2024-3094", "GHSA-xxxx-xxxx-xxxx".replace("x", "c"), "PYSEC-2021-66", "RUSTSEC-2023-0071"]
    )
    def test_vulnerability_ids(self, good):
        assert upstreams.check_vuln_id(good) == good

    @pytest.mark.parametrize("bad", ["../../etc/passwd", "CVE-2024", "cve-2024-3094; rm -rf /", "A" * 90, ""])
    def test_bad_ids_are_refused(self, bad):
        with pytest.raises(upstreams.UpstreamError):
            upstreams.check_vuln_id(bad)

    def test_paths_must_stay_in_the_artefacts_directory(self, ctx, tmp_path):
        root = upstreams.artefacts_dir(ctx, "osv")
        (root / "demo").mkdir()
        assert upstreams.check_paths(ctx, "osv", ["demo"]) == [str((root / "demo").resolve())]
        (root / "escape").symlink_to(tmp_path)
        for bad in (["/etc"], ["../../.."], ["escape"], [], ["demo"] * 21):
            with pytest.raises(upstreams.UpstreamError):
                upstreams.check_paths(ctx, "osv", bad)


class TestCall:
    def test_only_allowed_tools_are_called_and_every_call_is_audited(self, ctx, monkeypatch):
        _configure(ctx, ["get_vulnerability_details"])
        monkeypatch.setattr(upstreams, "_materialize", lambda c, tool_id, dest: "/bin/true")
        seen = {}

        async def fake_call(command, args, cwd, tool, arguments):
            seen.update(command=command, args=args, tool=tool, arguments=arguments, cwd=str(cwd))
            return "x" * (upstreams.MAX_OUTPUT_CHARS + 10)

        monkeypatch.setattr(upstreams, "_call", fake_call)
        result = upstreams.call(ctx, "osv", "get_vulnerability_details", {"vuln_id": "CVE-2024-3094"}, "tester")
        assert seen["args"] == ("experimental-mcp",) and seen["cwd"].endswith("/upstreams/osv")
        assert result["truncated"] and len(result["untrusted"]) == upstreams.MAX_OUTPUT_CHARS
        with pytest.raises(upstreams.UpstreamError, match="not allowed"):
            upstreams.call(ctx, "osv", "scan_vulnerable_dependencies", {"paths": []}, "tester")
        entries = [json.loads(line) for line in ctx.home.ledger_file.read_text().splitlines()]
        audit = [e for e in entries if e["action"] == "upstream_call"]
        assert audit[-2]["detail"]["outcome"] == "ok" and "CVE-2024-3094" not in json.dumps(audit[-2])
        assert len(audit[-2]["detail"]["arguments_sha256"]) == 64
        assert audit[-1]["detail"]["outcome"] == "refused: not allowed", "a refused call is in the ledger too"

    def test_upstream_failures_are_reported_and_audited(self, ctx, monkeypatch):
        _configure(ctx, ["get_vulnerability_details"])
        monkeypatch.setattr(upstreams, "_materialize", lambda c, tool_id, dest: "/bin/true")

        async def broken(*args):
            raise RuntimeError("secret internals")

        monkeypatch.setattr(upstreams, "_call", broken)
        with pytest.raises(upstreams.UpstreamError, match=r"failed \(RuntimeError\)") as caught:
            upstreams.call(ctx, "osv", "get_vulnerability_details", {"vuln_id": "CVE-2024-3094"}, "tester")
        assert "secret internals" not in str(caught.value)
        last = json.loads(ctx.home.ledger_file.read_text().splitlines()[-1])
        assert last["detail"]["outcome"] == "failed: RuntimeError"

    def test_an_uninstalled_upstream_binary_is_refused(self, ctx, monkeypatch):
        _configure(ctx, ["get_vulnerability_details"])
        monkeypatch.setattr(upstreams, "_installed", lambda c, tool_id: False)
        with pytest.raises(upstreams.UpstreamError, match="not installed"):
            upstreams.call(ctx, "osv", "get_vulnerability_details", {"vuln_id": "CVE-2024-3094"}, "tester")


@pytest.mark.asyncio
async def test_only_allowlisted_upstream_tools_are_registered(ctx, monkeypatch):
    from src.posture.server import build_server

    _configure(ctx, None)
    async with Client(build_server()) as client:
        assert not [t for t in await client.list_tools() if t.name.startswith("osv")], "nothing by default"
    _configure(ctx, ["get_vulnerability_details"])
    async with Client(build_server()) as client:
        tools = {t.name: t for t in await client.list_tools()}
        assert [n for n in tools if n.startswith("osv")] == ["osv_get_vulnerability_details"]
        assert tools["osv_get_vulnerability_details"].annotations.readOnlyHint is True
        with pytest.raises(ToolError, match="vuln_id"):
            await client.call_tool("osv_get_vulnerability_details", {"vuln_id": "../x"})


def test_upstream_config_is_validated():
    from pydantic import ValidationError

    from src.posture.config.models import UpstreamConfig

    for bad in ({"name": "osv", "preset": "fleet"}, {"name": "osv", "preset": "osv", "allow": ["ignore_vulnerability"]},
                {"name": "Bad Name", "preset": "osv"}):  # fmt: skip
        with pytest.raises(ValidationError):
            UpstreamConfig(**bad)


def test_doctor_reports_upstreams(ctx, monkeypatch):
    from src.posture import doctor

    _configure(ctx, ["get_vulnerability_details"])
    monkeypatch.setattr(upstreams, "_installed", lambda c, tool_id: True)
    check = doctor._upstreams(ctx)
    assert check.status == "ok" and "osv (osv, read-only): get_vulnerability_details" in check.detail

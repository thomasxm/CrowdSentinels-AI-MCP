"""In-process CLI, renderer and entry-point checks.

The subprocess tests (test_cli.py) prove the same paths end to end; these run in-process so
coverage is measured, and the stdio test drives the installed server entry point over a real
MCP session.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from src.cli.main import main
from src.posture.output import render
from src.posture.service import ServiceContext, doctor, inventory_resolve, scope_import, scope_summary

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11 (ansible-core controller floor)"
)


def _cli(monkeypatch, capsys, *args: str) -> tuple[int, str, str]:
    monkeypatch.setattr(sys, "argv", ["crowdsentinel", *args])
    with pytest.raises(SystemExit) as exit_info:
        main()
    captured = capsys.readouterr()
    return exit_info.value.code, captured.out, captured.err


@pytest.fixture
def live_scope(tmp_path, write_yaml, make_scope) -> Path:
    return write_yaml(tmp_path / "incoming" / "scope.yaml", make_scope(datetime.now(timezone.utc)))


def test_resolve_table_in_process(configured_home, monkeypatch, capsys):
    code, out, _ = _cli(monkeypatch, capsys, "posture", "inventory", "resolve", "group:linux", "-o", "table")
    assert code == 0
    assert "IN SCOPE  web01.corp.example" in out
    assert "asset_class_excluded:ot_ics" in out


def test_doctor_summary_in_process(configured_home, monkeypatch, capsys):
    code, out, _ = _cli(monkeypatch, capsys, "posture", "doctor", "-o", "summary")
    assert code == 0
    assert out.startswith("Posture doctor: READY")


def test_scope_import_then_show_in_process(posture_home, live_scope, monkeypatch, capsys):
    code, out, _ = _cli(monkeypatch, capsys, "posture", "scope", "import", str(live_scope), "-o", "table")
    assert code == 0 and "imported" in out
    code, out, _ = _cli(monkeypatch, capsys, "posture", "scope", "show", "-o", "summary")
    assert code == 0 and out.startswith("Scope active until")


def test_usage_error_in_process(configured_home, monkeypatch, capsys):
    code, _, err = _cli(monkeypatch, capsys, "posture", "inventory", "resolve", "host:a b")
    assert code == 2
    assert "invalid selector" in err


def test_missing_scope_show_exits_1(posture_home, monkeypatch, capsys):
    code, out, _ = _cli(monkeypatch, capsys, "posture", "scope", "show", "-o", "table")
    assert code == 1
    assert "missing" in out


@pytest.mark.parametrize("fmt", ["json", "table", "summary"])
def test_every_renderer(configured_home, live_scope, fmt):
    ctx = ServiceContext.from_env()
    results = {
        "doctor": doctor(ctx),
        "scope": scope_summary(ctx),
        "resolve": inventory_resolve(ctx, "all"),
        "scope_import": scope_import(ctx, live_scope, actor="tester@test"),
    }
    for kind, data in results.items():
        text = render(kind, data, fmt)
        assert text.strip(), kind
        if fmt == "json":
            assert json.loads(text) == json.loads(json.dumps(data, default=str))


def test_empty_selection_renders(configured_home):
    data = inventory_resolve(ServiceContext.from_env(), "group:nope")
    assert render("resolve", data, "table") == "group:nope: no hosts matched"


@pytest.mark.asyncio
async def test_installed_entry_point_over_stdio(configured_home):
    entry_point = Path(sys.executable).parent / "crowdsentinel-posture-mcp-server"
    transport = StdioTransport(
        command=str(entry_point), args=[], env={"CROWDSENTINEL_POSTURE_HOME": str(configured_home)}
    )
    async with Client(transport) as client:
        tools = await client.list_tools()
        content = await client.call_tool("posture_inventory_resolve", {"selector": "group:windows"})
    assert {tool.name for tool in tools} == {
        "posture_doctor",
        "posture_scope_summary",
        "posture_inventory_resolve",
        "posture_findings_query",
    }
    assert [host["name"] for host in json.loads(content[0].text)["in_scope"]] == ["ws01.corp.example"]
    assert (configured_home / "logs" / "mcp-server.log").exists(), "posture must log into its own home"

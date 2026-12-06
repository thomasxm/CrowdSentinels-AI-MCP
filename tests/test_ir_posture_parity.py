"""Every IR-side tool of the IR <-> posture bridge has its CLI command, and every `handoff` command
its tool (the posture server's own tools: tests/posture/test_cli_mcp_parity.py)."""

from __future__ import annotations

import argparse
import asyncio
import json
from types import SimpleNamespace

import pytest
from fastmcp import Client, FastMCP

from src.cli import handoff_cli
from src.storage import posture_activity
from src.tools.posture_bridge_tools import PostureBridgeTools
from src.tools.posture_context_tools import PostureContextTools

TOOL_TO_COMMAND = {
    "posture_handoff_candidates": "handoff candidates",
    "export_posture_handoff": "handoff export",
    "import_posture_report": "handoff import-report",
    "posture_activity_check": "handoff activity",
    "posture_context": "handoff context",
    "place_ir_hold": "handoff hold",
    "release_ir_hold": "handoff release",
    "list_ir_holds": "handoff holds",
}


def _tools() -> set[str]:
    mcp = FastMCP("ir-posture")
    PostureBridgeTools().register_tools(mcp)
    PostureContextTools(None).register_tools(mcp)

    async def names() -> set[str]:
        async with Client(mcp) as client:
            return {tool.name for tool in await client.list_tools()}

    return asyncio.run(names())


def _commands() -> set[str]:
    parser = argparse.ArgumentParser()
    handoff_cli.register(parser.add_subparsers())
    handoff = parser._subparsers._group_actions[0].choices["handoff"]  # type: ignore[union-attr]
    return {f"handoff {name}" for name in handoff._subparsers._group_actions[0].choices}  # type: ignore[union-attr]


def test_every_ir_posture_tool_has_its_command_and_every_command_its_tool():
    assert _tools() == set(TOOL_TO_COMMAND)
    assert _commands() == set(TOOL_TO_COMMAND.values())


class _Search:
    def __init__(self, reply):
        self.reply, self.asked = reply, []

    def search_documents(self, index, body, raw=False):
        self.asked.append(index)
        return self.reply


WINDOW = {"_source": {"related": {"hosts": ["ws-042"]}, "event": {"start": "2026-11-17T20:10:00Z",
          "end": "2026-11-17T20:15:00Z"}, "posture": {"activity": {"id": "r1", "kind": "run",
          "playbook": "scan_linux.yml", "identity": "scan"}}}}  # fmt: skip


def _run(monkeypatch, capsys, argv, search):
    monkeypatch.setattr(handoff_cli, "_search_client", lambda: search)
    parser = argparse.ArgumentParser()
    handoff_cli.register(parser.add_subparsers())
    args = parser.parse_args(argv)
    code = args.func(args)
    return code, json.loads(capsys.readouterr().out)


def test_the_activity_command_gives_what_the_tool_gives(monkeypatch, capsys):
    search = _Search({"hits": {"hits": [WINDOW]}})
    code, out = _run(monkeypatch, capsys, ["handoff", "activity", "--host", "ws-042", "--start",
                                           "2026-11-17T20:12:30Z"], search)  # fmt: skip
    assert code == 0 and out == posture_activity.activity("ws-042", "2026-11-17T20:12:30Z", None, search)
    assert out["windows"][0]["run"] == "r1" and search.asked[0].endswith("-activity-*")


def test_the_context_command_gives_what_the_tool_gives(monkeypatch, capsys):
    search = _Search({"hits": {"total": {"value": 0}}, "aggregations": {}})
    code, out = _run(monkeypatch, capsys, ["handoff", "context", "--host", "ws-042"], search)
    assert code == 0 and out == posture_activity.context("ws-042", search)
    assert out["label"] == posture_activity.CONTEXT_LABEL and search.asked[0].endswith("-findings-*")


def test_a_time_that_cannot_be_read_is_an_error_not_an_empty_answer(monkeypatch, capsys):
    search = _Search({"hits": {"hits": [WINDOW]}})
    code, out = _run(monkeypatch, capsys, ["handoff", "activity", "--host", "ws-042", "--start", "yesterday"], search)
    assert code == 2 and "start" in out["error"] and search.asked == []
    code, out = _run(monkeypatch, capsys, ["handoff", "activity", "--host", "ws-042", "--start",
                                           "2026-11-17T20:12:30Z", "--end", "later"], search)  # fmt: skip
    assert code == 2 and "end" in out["error"] and search.asked == []


def test_activity_without_a_host_or_a_client_is_an_error(monkeypatch):
    assert "host" in posture_activity.activity("  ", "2026-11-17T20:12:30Z", None, _Search({}))["error"]
    monkeypatch.setattr(posture_activity, "_client", None)
    assert "off" in posture_activity.activity("ws-042", "2026-11-17T20:12:30Z")["error"]


@pytest.mark.parametrize(
    ("argv", "word"),
    [
        (["--host", "ws-042", "--start", "nonsense"], "start"),
        (["--host", "ws-042", "--start", "0001-01-01T00:00:00Z"], "start"),
        (["--host", "ws-042", "--start", "9999-12-31T23:59:59Z"], "start"),
        (["--host", "ws-042", "--start", "2026-11-17T20:12:30Z", "--end", "2026-11-17T20:00:00Z"], "before start"),
        (["--host", " ", "--start", "2026-11-17T20:12:30Z"], "host"),
    ],
)
def test_bad_activity_input_is_reported_before_elasticsearch_is_asked(monkeypatch, capsys, argv, word):
    monkeypatch.setattr(handoff_cli, "_search_client", lambda: pytest.fail("Elasticsearch is not asked"))
    parser = argparse.ArgumentParser()
    handoff_cli.register(parser.add_subparsers())
    args = parser.parse_args(["handoff", "activity", *argv])
    assert args.func(args) == 2 and word in json.loads(capsys.readouterr().out)["error"]


def test_context_without_a_host_is_an_error_not_no_findings(monkeypatch, capsys):
    monkeypatch.setattr(handoff_cli, "_search_client", lambda: pytest.fail("Elasticsearch is not asked"))
    parser = argparse.ArgumentParser()
    handoff_cli.register(parser.add_subparsers())
    args = parser.parse_args(["handoff", "context", "--host", "  "])
    assert args.func(args) == 2 and "host" in json.loads(capsys.readouterr().out)["error"]
    assert "host" in posture_activity.context("", _Search({}))["error"]


def test_a_time_without_a_zone_is_utc():
    assert posture_activity._time("2026-11-17T20:12:30") == posture_activity._time("2026-11-17T20:12:30Z")


def test_the_mcp_tool_gives_the_same_error_for_an_unreadable_time():
    mcp = FastMCP("ir-posture")
    PostureContextTools(SimpleNamespace(search_documents=lambda *a, **k: {"hits": {"hits": [WINDOW]}})).register_tools(
        mcp
    )

    async def call():
        async with Client(mcp) as client:
            return await client.call_tool("posture_activity_check", {"host": "ws-042", "start": "yesterday"})

    answer = asyncio.run(call())  # this fastmcp gives the content list
    assert "start" in json.loads(answer[0].text)["error"]

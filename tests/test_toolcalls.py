"""Tests for the TracedFastMCP tool-call logger (src/toolcalls.py)."""

from __future__ import annotations

import asyncio
import logging
from unittest.mock import patch

import pytest


def test_redact_secret_named_keys_are_replaced():
    from src.toolcalls import _redact

    assert _redact({"query": "x", "password": "p"}) == {"query": "x", "password": "<redacted>"}
    assert _redact({"API_KEY": "zzz", "host": "h"}) == {"API_KEY": "<redacted>", "host": "h"}
    assert _redact({"Authorization": "Bearer x"}) == {"Authorization": "<redacted>"}


def test_redact_regex_catches_common_token_shapes():
    from src.toolcalls import _redact

    pypi = "pypi-AgEIcHlwaS5vcmcFAKEtokenFORtestsONLY0000"
    jwt = "eyJhbGciOiJIUzI1NiIs.eyJzdWIiOiJ4IiwibmFtZSI6Inl5In0.4JkpvW1YFnD3bQ"
    ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOXnRAYEQbcbpuye33R6vjbpy9nFFKqtHcVi"
    ghp = "ghp_AbC0123456789XYZabcdefghij"
    basic = "https://alice:s3cr3t@es.local:9200/_cluster/health"
    out = _redact({"q": pypi, "jwt": jwt, "ssh": ssh, "gh": ghp, "url": basic})
    assert "<redacted>" in out["q"] and "pypi-" not in out["q"]
    assert "<redacted>" in out["jwt"]
    assert "<redacted>" in out["ssh"]
    assert "<redacted>" in out["gh"]
    assert "<redacted>" in out["url"] and "s3cr3t" not in out["url"]


def test_redact_clips_long_strings():
    from src.toolcalls import _MAX_STRING, _redact

    big = "A" * (10 * _MAX_STRING)
    out = _redact({"blob": big})
    assert len(out["blob"]) < _MAX_STRING + 40, "a megabyte arg must be head-clipped"
    assert out["blob"].startswith("A" * (_MAX_STRING // 2))
    assert "...(+" in out["blob"]


def test_redact_recurses_into_lists_and_dicts():
    from src.toolcalls import _redact

    out = _redact({"outer": {"token": "x", "nested": ["pypi-AgEIcHlwaS5vcmcFAKEtokenFORtestsONLY0000"]}})
    assert out["outer"]["token"] == "<redacted>"
    assert "<redacted>" in out["outer"]["nested"][0]


def test_redact_never_raises_on_bad_input():
    from src.toolcalls import _redact

    class Explodes:
        def __iter__(self):
            raise RuntimeError("bad input")

        def __str__(self):
            raise RuntimeError("bad input")

    out = _redact({"ok": Explodes()})
    # the surrounding caller catches the failure and returns something safe
    assert isinstance(out, dict), out


def test_result_bytes_and_caller_handle_none():
    from src.toolcalls import _caller, _result_bytes

    assert _result_bytes(None) == len("None")
    assert _result_bytes({"a": 1}) > 0
    assert _caller(None) == "-"


async def _fake_parent_ok(self, key, arguments):
    return {"hits": 42}


async def _fake_parent_raises(self, key, arguments):
    raise RuntimeError("boom")


async def _fake_parent_stringy(self, key, arguments):
    return "ok"


@pytest.fixture
def toolcall_log(caplog):
    """caplog listening on the tool-call logger itself. Once any test has run
    configure_logging, the `crowdsentinel` tree stops propagating to the root
    logger, where caplog's handler sits, and caplog alone would see nothing."""
    log = logging.getLogger("crowdsentinel.toolcalls")
    log.addHandler(caplog.handler)
    try:
        yield caplog
    finally:
        log.removeHandler(caplog.handler)


def test_tracing_emits_call_and_done_lines_on_success(toolcall_log):
    from src.toolcalls import FastMCP, TracedFastMCP

    caplog = toolcall_log
    traced = TracedFastMCP.__new__(TracedFastMCP)

    async def _run():
        with (
            patch.object(FastMCP, "_call_tool", new=_fake_parent_ok),
            caplog.at_level(logging.INFO, logger="crowdsentinel.toolcalls"),
        ):
            return await TracedFastMCP._call_tool(
                traced, "hunt_by_timeframe", {"index": "winlogbeat-*", "password": "secret"}
            )

    result = asyncio.run(_run())
    assert result == {"hits": 42}
    messages = [r.getMessage() for r in caplog.records]
    assert any(">>> tool=hunt_by_timeframe" in m for m in messages), messages
    assert any("<<< tool=hunt_by_timeframe" in m and "status=ok" in m for m in messages), messages
    for m in messages:  # the password value never appears in any log line
        assert "secret" not in m, m


def test_tracing_emits_call_and_error_lines_on_failure(toolcall_log):
    from src.toolcalls import FastMCP, TracedFastMCP

    caplog = toolcall_log
    traced = TracedFastMCP.__new__(TracedFastMCP)

    async def _run():
        with (
            patch.object(FastMCP, "_call_tool", new=_fake_parent_raises),
            caplog.at_level(logging.INFO, logger="crowdsentinel.toolcalls"),
            pytest.raises(RuntimeError, match="boom"),
        ):
            await TracedFastMCP._call_tool(traced, "bad_tool", {"q": "x"})

    asyncio.run(_run())
    messages = [r.getMessage() for r in caplog.records]
    assert any(">>> tool=bad_tool" in m for m in messages)
    assert any("<<< tool=bad_tool" in m and "status=error" in m and "RuntimeError" in m for m in messages), messages


def test_env_var_silences_the_tracer(toolcall_log, monkeypatch):
    from src.toolcalls import FastMCP, TracedFastMCP

    caplog = toolcall_log
    traced = TracedFastMCP.__new__(TracedFastMCP)
    monkeypatch.setenv("CROWDSENTINEL_TOOLCALL_LOG", "0")

    async def _run():
        with (
            patch.object(FastMCP, "_call_tool", new=_fake_parent_stringy),
            caplog.at_level(logging.INFO, logger="crowdsentinel.toolcalls"),
        ):
            return await TracedFastMCP._call_tool(traced, "silent_tool", {"q": "x"})

    assert asyncio.run(_run()) == "ok"
    assert not any("silent_tool" in r.getMessage() for r in caplog.records)

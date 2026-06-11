"""Phase 3 — correlate_siem_with_endpoint expansion: hash / scheduled-task / user."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.storage.models import IoC, IoCType


def _register_correlate():
    """Register CrossCorrelationTools on a capturing mock; return (tools, correlate_fn)."""
    from src.tools.cross_correlation import CrossCorrelationTools

    tools = CrossCorrelationTools()
    captured: dict = {}

    def mock_tool(*a, **k):
        def deco(func):
            captured[func.__name__] = func
            return func

        return deco

    mcp = MagicMock()
    mcp.tool = mock_tool
    tools.register_tools(mcp)
    return tools, captured["correlate_siem_with_endpoint"]


def _fake_investigation(iocs):
    inv = MagicMock()
    inv.iocs.iocs = iocs
    inv.manifest.id = "INV-test"
    return inv


def _run_correlate(correlate, tools, iocs, collect_return):
    """Drive correlate with a mocked investigation + VR client."""
    vr = MagicMock()
    vr.collect_realtime = AsyncMock(return_value=collect_return)
    state = MagicMock()
    state._get_investigation.return_value = _fake_investigation(iocs)
    with (
        patch("src.tools.cross_correlation.get_client", return_value=state),
        patch.object(tools, "_get_vr_client", return_value=vr),
    ):
        result = asyncio.run(correlate(client_id="C.123"))
    return result, vr


HASH = "a" * 40
IOCS = [
    IoC(type=IoCType.HASH, value=HASH),
    IoC(type=IoCType.SCHEDULED_TASK, value="EvilTask"),
    IoC(type=IoCType.USER, value="eviladmin"),
    IoC(type=IoCType.PROCESS, value="evil.exe"),
]


def test_checks_by_type_has_new_keys():
    tools, correlate = _register_correlate()
    result, _ = _run_correlate(correlate, tools, IOCS, [{"SHA1": HASH, "FullPath": "C:/evil"}])
    checked = result["checks_by_type"]
    # New keys present
    for k in ("hashes", "scheduled_tasks", "users"):
        assert k in checked, f"missing checks_by_type key: {k}"
    # Existing keys preserved (regression)
    for k in ("processes", "ips", "services"):
        assert k in checked, f"existing checks_by_type key dropped: {k}"


def test_hash_block_uses_amcache():
    tools, correlate = _register_correlate()
    result, vr = _run_correlate(correlate, tools, [IoC(type=IoCType.HASH, value=HASH)],
                                [{"SHA1": HASH, "FullPath": "C:/evil.exe"}])
    artefacts = [c.args[1] for c in vr.collect_realtime.call_args_list]
    assert any("Amcache" in a for a in artefacts), artefacts
    assert result["checks_by_type"]["hashes"] == 1
    corr = [c for c in result["correlations"] if c["ioc_type"] == "hash"]
    assert corr and corr[0]["confirmed"] and corr[0]["ioc_value"] == HASH


def test_scheduled_task_block_uses_taskscheduler_clientside_match():
    tools, correlate = _register_correlate()
    rows = [{"TaskName": "EvilTask", "Command": "evil.exe"}, {"TaskName": "GoodTask"}]
    result, vr = _run_correlate(correlate, tools, [IoC(type=IoCType.SCHEDULED_TASK, value="EvilTask")], rows)
    artefacts = [c.args[1] for c in vr.collect_realtime.call_args_list]
    assert any("TaskScheduler" in a for a in artefacts), artefacts
    corr = [c for c in result["correlations"] if c["ioc_type"] == "scheduled_task"]
    assert corr and corr[0]["confirmed"]


def test_user_block_uses_sys_users():
    tools, correlate = _register_correlate()
    rows = [{"Name": "eviladmin", "UUID": "S-1-5-..."}]
    result, vr = _run_correlate(correlate, tools, [IoC(type=IoCType.USER, value="eviladmin")], rows)
    artefacts = [c.args[1] for c in vr.collect_realtime.call_args_list]
    assert any("Users" in a for a in artefacts), artefacts
    corr = [c for c in result["correlations"] if c["ioc_type"] == "user"]
    assert corr and corr[0]["confirmed"]


def test_no_match_not_confirmed():
    tools, correlate = _register_correlate()
    # hash collected but SHA1 doesn't match -> for regex-param artefacts empty results = no match
    result, _ = _run_correlate(correlate, tools, [IoC(type=IoCType.HASH, value=HASH)], [])
    assert result["checks_by_type"]["hashes"] == 1
    assert not [c for c in result["correlations"] if c["ioc_type"] == "hash"]


def test_hash_cap_honoured():
    tools, correlate = _register_correlate()
    many = [IoC(type=IoCType.HASH, value=f"{i:040x}") for i in range(30)]
    result, vr = _run_correlate(correlate, tools, many, [{"SHA1": "x"}])
    assert result["checks_by_type"]["hashes"] == 20, "hash cap of 20 not honoured"


def test_grpc_error_breaks_block(tmp_path):
    tools, correlate = _register_correlate()
    vr = MagicMock()
    vr.collect_realtime = AsyncMock(side_effect=RuntimeError("gRPC channel dead"))
    state = MagicMock()
    state._get_investigation.return_value = _fake_investigation([IoC(type=IoCType.HASH, value=HASH)])
    with (
        patch("src.tools.cross_correlation.get_client", return_value=state),
        patch.object(tools, "_get_vr_client", return_value=vr),
    ):
        result = asyncio.run(correlate(client_id="C.123"))
    assert "errors" in result and any("gRPC" in e for e in result["errors"])


def test_no_investigation_error():
    tools, correlate = _register_correlate()
    state = MagicMock()
    state._get_investigation.return_value = None
    with patch("src.tools.cross_correlation.get_client", return_value=state):
        result = asyncio.run(correlate(client_id="C.123"))
    assert "error" in result

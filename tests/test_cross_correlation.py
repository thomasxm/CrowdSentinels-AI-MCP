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


def _run_correlate(correlate, tools, iocs, collect_return, os_type="windows"):
    """Drive correlate with a mocked investigation + VR client."""
    vr = MagicMock()
    vr.collect_realtime = AsyncMock(return_value=collect_return)
    state = MagicMock()
    state._get_investigation.return_value = _fake_investigation(iocs)
    with (
        patch("src.tools.cross_correlation.get_client", return_value=state),
        patch.object(tools, "_get_vr_client", return_value=vr),
    ):
        result = asyncio.run(correlate(client_id="C.123", os_type=os_type))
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


# ---------------------------------------------------------------------------
# Linux path (os_type="linux") — caught by the adversarial review
# ---------------------------------------------------------------------------


def test_linux_process_uses_linux_pslist_collected_once():
    tools, correlate = _register_correlate()
    result, vr = _run_correlate(correlate, tools, [IoC(type=IoCType.PROCESS, value="evil")],
                                [{"Name": "evil"}], os_type="linux")
    call = vr.collect_realtime.call_args_list[0]
    assert call.args[1] == "Linux.Sys.Pslist", call.args
    # Collected ONCE with no per-IoC regex param; matching is client-side.
    assert call.args[2] == "", call.args[2]
    corr = [c for c in result["correlations"] if c["ioc_type"] == "process"]
    assert corr and corr[0]["confirmed"]


def test_process_block_collects_pslist_once_not_per_ioc():
    tools, correlate = _register_correlate()
    procs = [IoC(type=IoCType.PROCESS, value=f"p{i}.exe") for i in range(10)]
    result, vr = _run_correlate(correlate, tools, procs, [{"Name": "p0.exe", "Exe": "C:/p0.exe"}])
    pslist_calls = [c for c in vr.collect_realtime.call_args_list if c.args[1] == "Windows.System.Pslist"]
    assert len(pslist_calls) == 1, f"expected 1 pslist collection for 10 IoCs, got {len(pslist_calls)}"
    assert result["checks_by_type"]["processes"] == 10
    corr = [c for c in result["correlations"] if c["ioc_type"] == "process"]
    assert any(c["ioc_value"] == "p0.exe" and c["confirmed"] for c in corr)


def test_ip_block_collects_netstat_once_not_per_ioc():
    tools, correlate = _register_correlate()
    ips = [IoC(type=IoCType.IP, value=f"10.0.0.{i}") for i in range(10)]
    result, vr = _run_correlate(correlate, tools, ips, [{"Raddr": "10.0.0.3", "Rport": 443}])
    net_calls = [c for c in vr.collect_realtime.call_args_list if "Netstat" in c.args[1]]
    assert len(net_calls) == 1, f"expected 1 netstat collection for 10 IoCs, got {len(net_calls)}"
    corr = [c for c in result["correlations"] if c["ioc_type"] == "ip"]
    assert any(c["ioc_value"] == "10.0.0.3" and c["confirmed"] for c in corr)


def test_hash_block_collects_amcache_once_not_per_ioc():
    tools, correlate = _register_correlate()
    hashes = [IoC(type=IoCType.HASH, value=f"{i:040x}") for i in range(10)]
    target = hashes[3].value
    result, vr = _run_correlate(correlate, tools, hashes, [{"SHA1": target, "EntryName": "evil.exe"}])
    amcache_calls = [c for c in vr.collect_realtime.call_args_list if "Amcache" in c.args[1]]
    assert len(amcache_calls) == 1, f"expected 1 Amcache collection for 10 IoCs, got {len(amcache_calls)}"
    corr = [c for c in result["correlations"] if c["ioc_type"] == "hash"]
    assert any(c["ioc_value"] == target and c["confirmed"] for c in corr)


def test_linux_user_matches_via_wildcard_on_User_column():
    tools, correlate = _register_correlate()
    # Linux.Sys.Users emits the login in 'User' (not 'Name'); '*' fields keep it present
    rows = [{"User": "attacker", "Uid": "1001", "Shell": "/bin/bash"}]
    result, vr = _run_correlate(correlate, tools, [IoC(type=IoCType.USER, value="attacker")],
                                rows, os_type="linux")
    call = next(c for c in vr.collect_realtime.call_args_list if c.args[1] == "Linux.Sys.Users")
    assert call.args[3] == "*", "user lookup must request '*' so the login column is present"
    corr = [c for c in result["correlations"] if c["ioc_type"] == "user"]
    assert corr and corr[0]["confirmed"], "username IoC must confirm on Linux via the User column"


def test_linux_skips_windows_only_checks():
    tools, correlate = _register_correlate()
    iocs = [
        IoC(type=IoCType.HASH, value=HASH),
        IoC(type=IoCType.SCHEDULED_TASK, value="t"),
        IoC(type=IoCType.SERVICE, value="s"),
        IoC(type=IoCType.IP, value="10.0.0.5"),
    ]
    result, vr = _run_correlate(correlate, tools, iocs, [{"x": "y"}], os_type="linux")
    checked = result["checks_by_type"]
    assert checked["hashes"] == 0 and checked["scheduled_tasks"] == 0
    assert checked["services"] == 0 and checked["ips"] == 0
    artefacts = [c.args[1] for c in vr.collect_realtime.call_args_list]
    assert not any("Windows" in a for a in artefacts), artefacts


def test_scheduled_task_and_user_caps_honoured():
    tools, correlate = _register_correlate()
    tasks = [IoC(type=IoCType.SCHEDULED_TASK, value=f"task{i}") for i in range(15)]
    users = [IoC(type=IoCType.USER, value=f"user{i}") for i in range(15)]
    result, _ = _run_correlate(correlate, tools, tasks + users, [{"x": "y"}])
    assert result["checks_by_type"]["scheduled_tasks"] == 10
    assert result["checks_by_type"]["users"] == 10


def test_clientside_blocks_collect_once_not_per_ioc():
    tools, correlate = _register_correlate()
    services = [IoC(type=IoCType.SERVICE, value=f"svc{i}") for i in range(5)]
    _, vr = _run_correlate(correlate, tools, services, [{"DisplayName": "svc0"}])
    svc_calls = [c for c in vr.collect_realtime.call_args_list if c.args[1] == "Windows.System.Services"]
    assert len(svc_calls) == 1, f"expected 1 services collection for 5 IoCs, got {len(svc_calls)}"


def test_scheduled_task_collects_base_artifact_with_analysis_scope():
    # collect_client collects by BASE artifact name; the named source is selected via the
    # result_scope arg. Passing "…/Analysis" as the artifact collects a non-existent
    # artifact, so scheduled-task IoCs are never confirmed.
    tools, correlate = _register_correlate()
    rows = [{"OSPath": "\\EvilTask", "Command": "evil.exe"}]
    _, vr = _run_correlate(correlate, tools, [IoC(type=IoCType.SCHEDULED_TASK, value="EvilTask")], rows)
    task_calls = [c for c in vr.collect_realtime.call_args_list if "TaskScheduler" in c.args[1]]
    assert task_calls, "no TaskScheduler collection call"
    call = task_calls[0]
    assert call.args[1] == "Windows.System.TaskScheduler", f"must collect base artifact, got {call.args[1]!r}"
    # result_scope is the 5th positional arg
    assert len(call.args) >= 5 and call.args[4] == "/Analysis", f"must read /Analysis source, got {call.args}"


# ---------------------------------------------------------------------------
# endpoint_hunt_from_ioc — client_id handling
# ---------------------------------------------------------------------------


def _register_endpoint_hunt():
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
    return tools, captured["endpoint_hunt_from_ioc"]


def test_endpoint_hunt_invalid_client_id_returns_clean_error():
    # An empty/invalid client_id makes collect_realtime raise ValueError (the C.xxxx
    # sanitizer). The tool must return a clean error dict, not let it propagate.
    tools, hunt = _register_endpoint_hunt()
    vr = MagicMock()
    vr.collect_realtime = AsyncMock(side_effect=ValueError("Invalid client_id format: ''"))
    with patch.object(tools, "_get_vr_client", return_value=vr):
        out = asyncio.run(hunt(ioc_value="evil.exe", ioc_type="process", client_id=""))
    assert isinstance(out, dict) and "error" in out, out
    assert "client_id" in out["error"].lower(), out["error"]

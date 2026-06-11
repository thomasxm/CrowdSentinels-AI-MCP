"""Phase 4 — bidirectional pivot loop: endpoint_hunt_from_ioc, endpoint_to_siem_pivot
(auto_search), correlate_by_time, and CrossCorrelationTools(search_client=...)."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.storage.models import SourceType


def _register(search_client=None):
    from src.tools.cross_correlation import CrossCorrelationTools

    tools = CrossCorrelationTools(search_client=search_client)
    captured: dict = {}

    def mock_tool(*a, **k):
        def deco(func):
            captured[func.__name__] = func
            return func

        return deco

    mcp = MagicMock()
    mcp.tool = mock_tool
    tools.register_tools(mcp)
    return tools, captured


# ---------------------------------------------------------------------------
# __init__ backward compatibility
# ---------------------------------------------------------------------------


def test_init_accepts_no_args_backward_compatible():
    from src.tools.cross_correlation import CrossCorrelationTools

    t = CrossCorrelationTools()  # existing no-arg call (server.py before the gated change)
    assert t.search_client is None


def test_init_accepts_search_client():
    from src.tools.cross_correlation import CrossCorrelationTools

    sc = MagicMock()
    assert CrossCorrelationTools(search_client=sc).search_client is sc


# ---------------------------------------------------------------------------
# endpoint_hunt_from_ioc (Elastic -> endpoint)
# ---------------------------------------------------------------------------


def _run_hunt(fn, tools, ioc_value, ioc_type, vr_rows):
    vr = MagicMock()
    vr.collect_realtime = AsyncMock(return_value=vr_rows)
    with (
        patch.object(tools, "_get_vr_client", return_value=vr),
        patch("src.tools.cross_correlation.auto_capture_velociraptor_results",
              return_value={"capture_info": {"captured": True}}) as cap,
    ):
        result = asyncio.run(fn(ioc_value=ioc_value, ioc_type=ioc_type, client_id="C.1"))
    return result, vr, cap


def test_endpoint_hunt_hash_uses_amcache():
    tools, caps = _register()
    fn = caps["endpoint_hunt_from_ioc"]
    result, vr, _ = _run_hunt(fn, tools, "a" * 40, "hash", [{"SHA1": "a" * 40}])
    call = vr.collect_realtime.call_args
    assert call.args[1] == "Windows.Detection.Amcache"
    assert "SHA1Regex=" in call.args[2]
    assert result["direction"] == "elastic->endpoint"
    assert result["endpoint_matches"] == 1


def test_endpoint_hunt_process_and_ip_and_filepath():
    tools, caps = _register()
    fn = caps["endpoint_hunt_from_ioc"]
    for ioc_type, artefact in [
        ("process", "Windows.System.Pslist"),
        ("ip", "Windows.Network.NetstatEnriched/Netstat"),
        ("file_path", "Windows.NTFS.MFT"),
    ]:
        _, vr, _ = _run_hunt(fn, tools, "x", ioc_type, [{"a": 1}])
        assert vr.collect_realtime.call_args.args[1] == artefact, ioc_type


def test_endpoint_hunt_unknown_type_errors():
    tools, caps = _register()
    fn = caps["endpoint_hunt_from_ioc"]
    result, _, _ = _run_hunt(fn, tools, "x", "registry_key", [])
    assert "error" in result


def test_endpoint_hunt_captures_to_active_investigation():
    tools, caps = _register()
    fn = caps["endpoint_hunt_from_ioc"]
    _, _, cap = _run_hunt(fn, tools, "a" * 40, "hash", [{"SHA1": "a" * 40}])
    cap.assert_called_once()
    assert cap.call_args.args[1] == "endpoint_hunt_from_ioc"


# ---------------------------------------------------------------------------
# endpoint_to_siem_pivot(auto_search)
# ---------------------------------------------------------------------------


def _run_pivot(fn, tools, endpoint_rows, auto_search=False, state=None):
    vr = MagicMock()
    vr.collect_realtime = AsyncMock(return_value=endpoint_rows)
    state = state or MagicMock()
    with (
        patch.object(tools, "_get_vr_client", return_value=vr),
        patch("src.tools.cross_correlation.get_client", return_value=state),
        patch("src.tools.cross_correlation.auto_capture_velociraptor_results",
              return_value={"capture_info": {"captured": True}}) as cap,
    ):
        result = asyncio.run(fn(client_id="C.1", artifact_type="amcache", auto_search=auto_search))
    return result, cap, state


def test_pivot_persists_endpoint_iocs_velociraptor_leg():
    tools, caps = _register()
    fn = caps["endpoint_to_siem_pivot"]
    rows = [{"SHA1": "b" * 40}]
    result, cap, _ = _run_pivot(fn, tools, rows)
    # endpoint IoCs auto-captured as the VELOCIRAPTOR leg
    cap.assert_called_once()
    assert "capture_info" in result
    # without auto_search there is no siem_matches but next_step stays
    assert "siem_matches" not in result
    assert "next_step" in result


def test_pivot_auto_search_false_no_search_client():
    tools, caps = _register(search_client=None)
    fn = caps["endpoint_to_siem_pivot"]
    result, _, _ = _run_pivot(fn, tools, [{"SHA1": "c" * 40}], auto_search=True)
    # auto_search requested but no search_client -> degrade to next_step, no crash
    assert "siem_matches" not in result
    assert "next_step" in result


def test_pivot_auto_search_runs_hunt_and_adds_findings():
    sc = MagicMock()
    sc.hunt_for_ioc.return_value = {"ioc": "d" * 40, "ioc_type": "hash",
                                    "total_hits": 3, "events": [{"_source": {}}]}
    tools, caps = _register(search_client=sc)
    fn = caps["endpoint_to_siem_pivot"]
    state = MagicMock()
    state.add_findings.return_value = {"iocs_added": 2}
    result, _, _ = _run_pivot(fn, tools, [{"SHA1": "d" * 40}], auto_search=True, state=state)
    assert "siem_matches" in result
    assert sc.hunt_for_ioc.called
    # ELASTICSEARCH leg persisted via add_findings
    assert state.add_findings.called
    src_arg = state.add_findings.call_args.args[0]
    assert src_arg == SourceType.ELASTICSEARCH
    assert result["siem_matches"][0]["siem_hits"] == 3


def test_pivot_auto_search_one_failed_search_does_not_abort():
    # A transient ES error on one IoC must be recorded, not crash the whole pivot
    # (the endpoint leg / result must still return).
    sc = MagicMock()
    sc.hunt_for_ioc.side_effect = ConnectionError("ES unreachable")
    tools, caps = _register(search_client=sc)
    fn = caps["endpoint_to_siem_pivot"]
    result, _, _ = _run_pivot(fn, tools, [{"SHA1": "e" * 40}], auto_search=True)
    assert "siem_matches" in result  # pivot completed
    assert result["siem_matches"][0].get("error"), "per-IoC error must be recorded"
    assert "capture_info" in result  # endpoint leg preserved


# ---------------------------------------------------------------------------
# correlate_by_time
# ---------------------------------------------------------------------------


def test_correlate_by_time_groups_window_by_host_user():
    tools, caps = _register()
    fn = caps["correlate_by_time"]
    from datetime import datetime, timezone

    def ev(ts, host, user, source):
        e = MagicMock()
        e.timestamp = datetime.fromisoformat(ts).replace(tzinfo=timezone.utc)
        e.host = host
        e.user = user
        e.source = MagicMock(value=source)
        e.event_type = "x"
        e.summary = "s"
        return e

    inv = MagicMock()
    inv.timeline = [
        ev("2026-06-10T10:00:00", "WIN-01", "admin", "elasticsearch"),
        ev("2026-06-10T10:05:00", "WIN-01", "admin", "velociraptor"),
        ev("2026-06-09T01:00:00", "WIN-02", "bob", "elasticsearch"),  # outside window
    ]
    inv.manifest.id = "INV-1"
    state = MagicMock()
    state._get_investigation.return_value = inv
    with patch("src.tools.cross_correlation.get_client", return_value=state):
        result = fn(start="2026-06-10T09:00:00", end="2026-06-10T11:00:00")
    # WIN-01/admin co-occurs across ES + VR in the window; WIN-02 excluded
    assert "co_occurring" in result
    hosts = {c.get("host") for c in result["co_occurring"]}
    assert "WIN-01" in hosts and "WIN-02" not in hosts
    win01 = next(c for c in result["co_occurring"] if c["host"] == "WIN-01")
    assert win01["cross_source"] and set(win01["sources"]) == {"elasticsearch", "velociraptor"}


# ---------------------------------------------------------------------------
# Core dedup acceptance — the same hash from BOTH legs merges into ONE IoC
# (real store, no mocks)
# ---------------------------------------------------------------------------


def test_endpoint_and_siem_hash_merge_into_one_ioc(tmp_path):
    from src.storage.config import StorageConfig
    from src.storage.investigation_state import InvestigationStateClient
    from src.storage.models import Severity

    cfg = StorageConfig(base_path=tmp_path / "store")
    cfg.ensure_directories()
    client = InvestigationStateClient(config=cfg)
    client.create_investigation(name="pivot", description="dedup", severity=Severity.MEDIUM)

    sha = "d" * 40
    # BOTH legs persist under the SAME source_tool in production
    # ('endpoint_to_siem_pivot') — this is the realistic scenario. Deduping sources
    # by tool alone would drop the ELASTICSEARCH leg here (the bug the review caught).
    tool = "endpoint_to_siem_pivot"
    client.add_findings(SourceType.VELOCIRAPTOR, tool, {"events": [{"SHA1": sha}]}, "endpoint")
    client.add_findings(SourceType.ELASTICSEARCH, tool,
                        {"hits": {"hits": [{"_source": {"file": {"hash": {"sha1": sha}}}}]}}, "siem")

    hash_iocs = [i for i in client.active_investigation.iocs.iocs if i.value == sha]
    assert len(hash_iocs) == 1, "endpoint+SIEM hash must dedup to a single IoC"
    sources = {s.source_type for s in hash_iocs[0].sources}
    assert SourceType.VELOCIRAPTOR in sources and SourceType.ELASTICSEARCH in sources, (
        f"both legs must survive the merge; got {sources}"
    )

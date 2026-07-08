"""Velociraptor live-state rows must not be silently truncated away.

Regression (Defect 2, live-reproduced 2026-07-07 on the range):
  * `velociraptor_netstat` (linux) returned **10 of 25** connections
  * `velociraptor_pslist`  (linux) returned **50 of 115** processes
and the host was then called "clean" on 40 % / 43 % of the data.

Root cause: each netstat row carried a full ``ProcInfo`` dict AND a
``ChildrenTree`` that DUPLICATES it (+ zero-filled Times/MemoryInfo) ~2.3KB/row;
pslist rows carried a full Hash{MD5,SHA1,SHA256} dict. The 32KB response cap then
dropped the tail — with no attacker-priority ordering.

`slim_velociraptor_event` drops that bloat while preserving every huntable field,
so the whole list fits under the cap. These tests use the REAL row shapes
captured from the live range and assert the fix is a strict improvement (more
rows returned, never fewer) and IoC-neutral.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.utils.response_handler import limit_response_size, slim_velociraptor_event  # noqa: E402

# --- fixtures modelled on real captured range output ----------------------


def _proc_info(pid: str, name: str, cmd: str) -> dict:
    """A ProcInfo dict shaped exactly like Linux.Network.NetstatEnriched output."""
    return {
        "Pid": pid,
        "Name": name,
        "Ppid": "1",
        "CommandLine": cmd,
        "CreateTime": "2026-07-07T19:15:47Z",
        "Times": {
            "cpu": "cpu",
            "user": 0.24,
            "system": 0.15,
            "idle": 0,
            "nice": 0,
            "iowait": 0,
            "irq": 0,
            "softirq": 0,
            "steal": 0,
            "guest": 0,
            "guestNice": 0,
        },
        "Exe": f"/usr/bin/{name}",
        "Cwd": "/",
        "Username": "root",
        "MemoryInfo": {"rss": 14782464, "vms": 26972160, "hwm": 0, "data": 0, "stack": 0, "locked": 0, "swap": 0},
        "StartTime": "2026-07-07T19:15:47Z",
        "EndTime": "0001-01-01T00:00:00Z",
    }


def _netstat_row(i: int) -> dict:
    proc = _proc_info(str(1000 + i), f"proc{i}", f"/usr/bin/proc{i} --serve --config /etc/proc{i}/config.yaml")
    return {
        "Laddr": f"10.50.1.{i % 250}",
        "Lport": 40000 + i,
        "Raddr": f"10.50.2.{i % 250}",
        "Rport": 443,
        "Pid": 1000 + i,
        "Status": "ESTABLISHED",
        "ProcInfo": proc,
        "CallChain": f"proc{i}",
        "ChildrenTree": {
            "name": f"proc{i}",
            "id": str(1000 + i),
            "start_time": "2026-07-07T19:15:47Z",
            "data": proc,
            "children": None,
        },  # <-- exact duplicate of ProcInfo
    }


def _pslist_row(i: int) -> dict:
    return {
        "Pid": str(i),
        "Ppid": "1",
        "Name": f"proc{i}",
        "CommandLine": f"/usr/bin/proc{i} --flag --config /etc/proc{i}/config.yaml",
        "Exe": f"/usr/bin/proc{i}",
        "Hash": {
            "MD5": "af365abfbfe80a8f06a9014d39d039e8",
            "SHA1": "39608e4fbd3068f34d4961697d65031026de72fb",
            "SHA256": "fc2804a65f384de1fcda75d03d2cdd7770f5e5966f496ff24d4716d5bad824d4",
        },
        "Username": "root",
        "CreatedTime": None,
        "RSS": None,
        "Deleted": False,
    }


# --- unit: the slim transform --------------------------------------------


def test_drops_childrentree_duplicate():
    row = _netstat_row(1)
    out = slim_velociraptor_event(row)
    assert "ChildrenTree" not in out
    # network 5-tuple + process identity all preserved
    assert out["Laddr"] == row["Laddr"] and out["Raddr"] == row["Raddr"]
    assert out["ProcInfo"]["Name"] == "proc1"
    assert out["ProcInfo"]["CommandLine"].startswith("/usr/bin/proc1")


def test_drops_zero_filled_procinfo_subdicts():
    out = slim_velociraptor_event(_netstat_row(1))
    assert "Times" not in out["ProcInfo"]
    assert "MemoryInfo" not in out["ProcInfo"]
    # but real process fields stay
    for k in ("Name", "CommandLine", "Username", "Exe"):
        assert k in out["ProcInfo"]


def test_collapses_hash_to_sha256():
    out = slim_velociraptor_event(_pslist_row(3))
    assert out["Hash"] == {"SHA256": "fc2804a65f384de1fcda75d03d2cdd7770f5e5966f496ff24d4716d5bad824d4"}


def test_collapses_hash_with_hyphen_key():
    row = {"Name": "x", "Hash": {"SHA-256": "abc"}}
    assert slim_velociraptor_event(row)["Hash"] == {"SHA256": "abc"}


def test_noop_on_plain_and_nondict_rows():
    plain = {"Pid": "1", "Name": "systemd", "CommandLine": "/sbin/init"}
    assert slim_velociraptor_event(plain) == plain
    assert slim_velociraptor_event("not a dict") == "not a dict"
    assert slim_velociraptor_event({"Hash": "already-a-string"}) == {"Hash": "already-a-string"}


def test_slim_is_immutable():
    row = _netstat_row(1)
    before = json.dumps(row, sort_keys=True)
    slim_velociraptor_event(row)
    assert json.dumps(row, sort_keys=True) == before, "input row must not be mutated"


# --- end-to-end: strict improvement in rows returned ----------------------


def _events_returned(resp: dict) -> int:
    inner = resp["response"]
    if isinstance(inner, dict) and "events" in inner:
        return len(inner["events"])
    return 0


def test_netstat_all_25_connections_survive_after_slim():
    raw = [_netstat_row(i) for i in range(25)]

    # BEFORE: fat rows overflow and get truncated well below 25 (reproduces the bug)
    before = limit_response_size({"events": raw, "total_hits": 25, "source": "velociraptor"})
    assert _events_returned(before) < 25, "precondition: fat rows are truncated"

    # AFTER: slim rows fit -> all 25 connections returned
    slim = [slim_velociraptor_event(r) for r in raw]
    after = limit_response_size({"events": slim, "total_hits": 25, "source": "velociraptor"})
    assert _events_returned(after) == 25, "all connections must survive"
    assert _events_returned(after) > _events_returned(before), "must only improve"
    # IoC-relevant fields still present on every returned row
    for row in after["response"]["events"]:
        assert "Laddr" in row and "Raddr" in row and row["ProcInfo"]["Name"]


def test_pslist_returns_more_than_50_after_slim():
    raw = [_pslist_row(i) for i in range(115)]
    before = limit_response_size({"events": raw, "total_hits": 115, "source": "velociraptor"})
    slim = [slim_velociraptor_event(r) for r in raw]
    after = limit_response_size({"events": slim, "total_hits": 115, "source": "velociraptor"})
    assert _events_returned(after) > _events_returned(before), "must only improve"
    assert _events_returned(after) > 50, "the old hard clamp at 50 must be lifted"


def test_lean_projected_pslist_all_115_fit_whole():
    # Mirrors what the 2a Fields projection produces (no Hash dict / RSS / CreatedTime):
    # the whole list should come back untruncated.
    lean = [
        {
            "Pid": str(i),
            "Ppid": "1",
            "Name": f"proc{i}",
            "CommandLine": f"/usr/bin/proc{i} -c /etc/p{i}.yml",
            "Exe": f"/usr/bin/proc{i}",
            "Username": "root",
            "Deleted": False,
        }
        for i in range(115)
    ]
    out = limit_response_size({"events": lean, "total_hits": 115, "source": "velociraptor"})
    assert out["metadata"]["truncated"] is False
    assert _events_returned(out) == 115


def test_cap_ceiling_lifted_returns_more_than_50():
    # Rows that in aggregate exceed 32KB but where >50 comfortably fit — the old
    # (50, 25, ...) ceiling capped these at 50; the new ceiling returns ~100.
    rows = [{"Pid": str(i), "Name": f"p{i}", "CommandLine": "x" * 260} for i in range(120)]
    out = limit_response_size({"events": rows, "total_hits": 120, "source": "velociraptor"})
    assert 50 < _events_returned(out) <= 120

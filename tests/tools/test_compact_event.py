"""Unit tests for _compact_event — the quick_triage top_events projection.

Full winlogbeat/auditbeat ``_source`` docs are 2-5 KB each; embedding five
verbose hits per finding overflows the MCP response-size cap and the JSON
comes back truncated/unparseable (the historic quick_triage "false CLEAR"
regression once results actually existed). _compact_event keeps the report
small and deterministic while preserving the fields an analyst triages on.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from src.tools.investigation_prompts import _compact_event


def _winlogbeat_hit():
    """A representative (verbose) winlogbeat process-creation hit."""
    return {
        "_index": "winlogbeat-8.17.2",
        "_id": "abc123",
        "_score": 1.0,
        "_source": {
            "@timestamp": "2026-06-13T17:33:29.408Z",
            "host": {"name": "EC2AMAZ-IKOCI3J", "os": {"family": "windows"}},
            "user": {"name": "Administrator"},
            "event": {"code": "1", "action": "Process Create", "module": "sysmon"},
            "process": {
                "name": "powershell.exe",
                "pid": 4242,
                "command_line": "powershell.exe -enc ZQBjAGgAbwA=",
                "parent": {"name": "cmd.exe"},
            },
            "winlog": {"event_id": 1, "event_data": {"x": "y" * 2000}},
            "message": "Process Create:\nImage: C:\\Windows\\System32\\powershell.exe\n" + "noise " * 200,
        },
    }


def test_compact_event_extracts_key_fields():
    out = _compact_event(_winlogbeat_hit())
    assert out["@timestamp"] == "2026-06-13T17:33:29.408Z"
    assert out["host"] == "EC2AMAZ-IKOCI3J"
    assert out["user"] == "Administrator"
    assert out["process"] == "powershell.exe"
    assert out["command_line"] == "powershell.exe -enc ZQBjAGgAbwA="
    assert out["parent"] == "cmd.exe"
    assert out["pid"] == 4242
    assert "1" in out["event"] and "Process Create" in out["event"]


def test_compact_event_truncates_message_and_drops_bulk():
    out = _compact_event(_winlogbeat_hit())
    # message capped at 200 chars
    assert len(out["message"]) <= 200
    # the heavy winlog.event_data blob must NOT survive
    assert "winlog" not in out
    serialized = json.dumps(out)
    assert "y" * 100 not in serialized
    # a compact projection is small (the whole point — fits under the response cap)
    assert len(serialized) < 1000


def test_compact_event_falls_back_to_process_args():
    """auditbeat/Linux events carry process.args (a list), not command_line."""
    hit = {
        "_source": {
            "@timestamp": "2026-06-13T17:00:00.000Z",
            "host": {"name": "ip-10-50-1-98"},
            "process": {"name": "bash", "args": ["bash", "-c", "cat /etc/shadow"]},
        }
    }
    out = _compact_event(hit)
    assert out["command_line"] == "bash -c cat /etc/shadow"
    assert out["process"] == "bash"


def test_compact_event_omits_absent_fields_and_handles_garbage():
    assert _compact_event({}) == {}
    assert _compact_event({"_source": {}}) == {}
    # no spurious keys for missing data
    out = _compact_event({"_source": {"host": {"name": "h1"}}})
    assert out == {"host": "h1"}

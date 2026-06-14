"""osquery results must declare WHERE they ran: local osqueryi runs on the MCP host
(the analyst workstation), not a remote victim. Surfacing this prevents a local result
from being mistaken for endpoint validation of an investigated host (the bug a live IR hit:
"Linux endpoint validation" actually enumerated the analyst's own Kali box)."""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.clients.common.osquery_client import OsqueryClient


def test_local_query_marks_execution_host():
    c = OsqueryClient()
    c.binary = "/usr/bin/osqueryi"        # force local mode
    c.fleet_url = None
    fake = MagicMock(returncode=0, stdout='[{"pid": 1, "name": "init"}]', stderr="")
    with patch("src.clients.common.osquery_client.subprocess.run", return_value=fake):
        res = c.live_query("SELECT pid, name FROM processes")
    assert res["success"] is True
    assert res["executed_on"]                       # the local hostname
    assert "local-mcp-host" in res["target"]
    assert "NOT a remote endpoint" in res["target"]

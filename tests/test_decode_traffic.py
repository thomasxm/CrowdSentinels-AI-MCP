"""decode_traffic must call TSharkExecutor.execute(cmd_list), not execute(pcap_path=...).

Regression: `_decode_traffic` called
`self.executor.execute(pcap_path=..., display_filter=..., decode_as=..., timeout=...)`
but `TSharkExecutor.execute(cmd, timeout)` takes a command *list* and returns
`(returncode, stdout, stderr)` — so every call raised
`TSharkExecutor.execute() got an unexpected keyword argument 'pcap_path'`.
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))


def _tools_with_mock_executor(execute_return):
    from src.tools.wireshark_tools import WiresharkTools

    tools = WiresharkTools()
    mock = MagicMock()
    mock.build_command.return_value = ["tshark", "-r", "x.pcap", "-d", "tcp.port==53,dns"]
    mock.execute.return_value = execute_return
    tools._executor = mock  # inject before the lazy property builds a real one
    return tools, mock


def test_decode_traffic_calls_execute_with_command_list():
    tools, mock = _tools_with_mock_executor((0, "pkt1\npkt2\n", ""))
    result = tools._decode_traffic(str(Path(__file__)), port=53, protocol="dns")

    # execute() must be called positionally with a command *list*, never pcap_path=...
    assert mock.execute.called
    args, kwargs = mock.execute.call_args
    assert "pcap_path" not in kwargs
    assert isinstance(args[0], list)
    # the decode-as (-d) flag must be threaded through build_command
    assert mock.build_command.call_args.kwargs["additional_args"] == ["-d", "tcp.port==53,dns"]

    assert "error" not in result
    assert result["decoded_packets"] == 2
    assert result["protocol"] == "dns"


def test_decode_traffic_reports_tshark_failure():
    tools, _ = _tools_with_mock_executor((2, "", "tshark: bad decode-as filter"))
    result = tools._decode_traffic(str(Path(__file__)), port=8080, protocol="http")
    assert "error" in result
    assert "bad decode-as filter" in result["error"]


def test_decode_traffic_missing_file():
    from src.tools.wireshark_tools import WiresharkTools

    result = WiresharkTools()._decode_traffic("/no/such/file.pcap", port=80, protocol="http")
    assert "not found" in result["error"].lower()

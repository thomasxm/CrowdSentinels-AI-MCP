"""A1 — Velociraptor-gate split.

correlate_by_time and build_unified_timeline are VR-free (they read
investigation.timeline, populated by ES/osquery/Chainsaw/Wireshark) and must
register WITHOUT Velociraptor. The pivot trio (correlate_siem_with_endpoint,
endpoint_to_siem_pivot, endpoint_hunt_from_ioc) needs VR and stays gated.
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

VR_TOOLS = {
    "correlate_siem_with_endpoint",
    "endpoint_to_siem_pivot",
    "endpoint_hunt_from_ioc",
}
TIMELINE_TOOLS = {"correlate_by_time", "build_unified_timeline"}


def _register(*, include_vr_tools=None, include_timeline_tools=None):
    from src.tools.cross_correlation import CrossCorrelationTools

    tools = CrossCorrelationTools()
    if include_vr_tools is not None:
        tools.include_vr_tools = include_vr_tools
    if include_timeline_tools is not None:
        tools.include_timeline_tools = include_timeline_tools

    captured: dict = {}

    def mock_tool(*a, **k):
        def deco(func):
            captured[func.__name__] = func
            return func

        return deco

    mcp = MagicMock()
    mcp.tool = mock_tool
    tools.register_tools(mcp)
    return set(captured)


def test_default_registers_all_five_backward_compatible():
    names = _register()
    assert names >= VR_TOOLS
    assert names >= TIMELINE_TOOLS


def test_timeline_only_excludes_vr_trio():
    """The unconditional (no-VR) server path: timeline tools only."""
    names = _register(include_vr_tools=False, include_timeline_tools=True)
    assert names >= TIMELINE_TOOLS, "timeline tools must register without VR"
    assert not (VR_TOOLS & names), f"VR trio must NOT register without VR, got {VR_TOOLS & names}"


def test_vr_only_excludes_timeline_pair():
    """The VR-gated server path: pivot trio only (timeline registered elsewhere)."""
    names = _register(include_vr_tools=True, include_timeline_tools=False)
    assert names >= VR_TOOLS
    assert not (TIMELINE_TOOLS & names), "timeline tools must not double-register in the VR block"

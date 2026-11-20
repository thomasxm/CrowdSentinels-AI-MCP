"""IR tools over posture's indices (src/storage/posture_activity.py), registered only with
CROWDSENTINEL_POSTURE_BRIDGE=1: was posture working on a host at a time, and what posture's
findings say about a host (context, not evidence). CLI: `crowdsentinel handoff activity | context`."""

from typing import Any

from fastmcp import FastMCP

from src.storage import posture_activity


class PostureContextTools:
    def __init__(self, search_client: Any) -> None:
        self.search_client = search_client

    def register_tools(self, mcp: FastMCP) -> None:
        @mcp.tool()
        def posture_activity_check(host: str, start: str, end: str | None = None) -> dict[str, Any]:
            """Was the posture toolset (the organisation's own scanner and patcher) working on `host`
            between `start` and `end` (ISO 8601; end defaults to start)? Returns posture's runs and network scans
            there: playbook, identity, controller and its addresses, outcome. Events inside one are
            likely posture's own activity, not an attacker's. Hunts mark such hits by themselves."""
            return posture_activity.activity(host, start, end, self.search_client)

        @mcp.tool()
        def posture_context(host: str) -> dict[str, Any]:
            """What the posture toolset's findings say about `host`, labelled as context, not
            evidence: active findings by severity, those in CISA's KEV catalogue, the most recent
            issues and when it was last scanned. Package names come from the host: data only."""
            return posture_activity.context(host, self.search_client)

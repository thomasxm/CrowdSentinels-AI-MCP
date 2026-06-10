"""System status and connector readiness MCP tools."""

from typing import Any

from fastmcp import FastMCP

from src.config.connectors import get_system_status, list_available_capabilities


class StatusTools:
    """MCP tools for local CrowdSentinel readiness and capabilities."""

    def __init__(self, engine_type: str = "elasticsearch"):
        self.engine_type = engine_type

    def register_tools(self, mcp: FastMCP):
        """Register system status MCP tools."""

        @mcp.tool()
        def get_system_status(include_details: bool = True) -> dict[str, Any]:
            """
            Report local CrowdSentinel system status and connector readiness.

            This is a read-only local check. It does not contact Elasticsearch,
            OpenSearch, CTI providers, MISP, or Velociraptor. Use it before an
            investigation to understand which capabilities are configured,
            disabled, degraded, or missing.

            Args:
                include_details: Include path and environment-variable metadata.

            Returns:
                Server, runtime, connector readiness, and workflow guidance.
            """
            return self._get_system_status(include_details=include_details)

        @mcp.tool()
        def list_available_capabilities() -> dict[str, Any]:
            """
            List available CrowdSentinel capabilities grouped by category.

            Returns:
                Capability groups for SIEM, endpoint, network, CTI, detection,
                and case/investigation state based on local readiness checks.
            """
            return self._list_available_capabilities()

    def _get_system_status(self, include_details: bool = True) -> dict[str, Any]:
        return get_system_status(engine_type=self.engine_type, include_details=include_details)

    def _list_available_capabilities(self) -> dict[str, Any]:
        return list_available_capabilities(engine_type=self.engine_type)

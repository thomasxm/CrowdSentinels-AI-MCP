"""`connect_velociraptor`: always on the IR server, so an assistant can connect CrowdSentinel to the
user's Velociraptor server when the user gives the API client config (CLI: `crowdsentinel
velociraptor connect|status`; src/clients/velociraptor_setup.py)."""

from typing import Any

from fastmcp import FastMCP

from src.clients import velociraptor_setup


class VelociraptorConnectTools:
    def __init__(self) -> None:
        self.logger = None

    def register_tools(self, mcp: FastMCP) -> None:
        @mcp.tool()
        async def connect_velociraptor(api_client_path: str | None = None) -> dict[str, Any]:
            """Connect CrowdSentinel to the user's Velociraptor server (usually a remote IR host),
            or, with no path, say whether one is configured.

            The user makes an API client config on that server (`velociraptor config api_client
            --name crowdsentinel --role administrator,api api_client.yaml`) and copies it to this
            machine; ask them for its path. This checks it with one real API call (the enrolled
            clients) and keeps a private copy that the server loads at start: restart the
            CrowdSentinel MCP server afterwards for the 25 Velociraptor tools and 3 pivot tools.
            A config the server rejects is not kept; when the server cannot be reached the result
            says how to reach it (a tunnel, or a reachable API address)."""
            if not api_client_path:
                return velociraptor_setup.status()
            return await velociraptor_setup.connect_async(api_client_path)

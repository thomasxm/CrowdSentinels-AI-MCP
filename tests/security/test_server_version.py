"""The MCP handshake must report OUR version, not the mcp SDK's.

The mcp SDK's lowlevel Server falls back to `pkg_version("mcp")` when no version is
set, and FastMCP 2.8.0 has no `version` constructor parameter — so without an
explicit assignment every client sees the SDK version instead of ours.
"""

from importlib.metadata import version as pkg_version

from fastmcp import FastMCP

from src.server import apply_server_version
from src.version import __version__


class TestApplyServerVersion:
    def test_sets_our_version_on_the_lowlevel_server(self):
        mcp = FastMCP("test-server")
        apply_server_version(mcp, __version__)
        assert mcp._mcp_server.version == __version__

    def test_handshake_reports_our_version_not_the_sdk_version(self):
        """This is what clients actually display in serverInfo."""
        mcp = FastMCP("test-server")
        apply_server_version(mcp, __version__)

        options = mcp._mcp_server.create_initialization_options()

        assert options.server_version == __version__
        assert options.server_version != pkg_version("mcp")

    def test_without_the_fix_the_sdk_version_leaks(self):
        """Guards the regression: proves the fallback we are correcting is real."""
        mcp = FastMCP("test-server")

        options = mcp._mcp_server.create_initialization_options()

        assert options.server_version != __version__

    def test_missing_private_attr_degrades_gracefully(self):
        """A future FastMCP without _mcp_server must not crash server startup."""

        class FakeMCP:
            pass

        apply_server_version(FakeMCP(), __version__)  # must not raise

"""osquery MCP tools — always-on SQL telemetry as a second endpoint confirmation source.

Wrapped like the Chainsaw/Velociraptor side tools: a small tool class with a lazy client,
each tool runs a read-only osquery query and auto-captures IoCs (SourceType.OSQUERY) to the
active investigation. The named tools use fixed SQL (no interpolation) + client-side filtering;
the free-form osquery_query enforces the allowlist validator (single SELECT, allowlisted tables).
"""
from __future__ import annotations

import logging
from typing import Any

from fastmcp import FastMCP

from src.storage.auto_capture import auto_capture_osquery_results

logger = logging.getLogger(__name__)


class OsqueryTools:
    """MCP tools for osquery host telemetry."""

    def __init__(self) -> None:
        self.logger = logger
        self._client = None

    def _get_client(self):
        if self._client is None:
            from src.clients.common.osquery_client import OsqueryClient

            self._client = OsqueryClient()
        return self._client

    def _run_and_capture(
        self, sql: str, tool_name: str, description: str,
        filter_value: str = "", filter_cols: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        client = self._get_client()
        res = client.live_query(sql)
        if not res.get("success"):
            return res
        rows = res.get("data", [])
        if filter_value and filter_cols:
            needle = filter_value.lower()
            rows = [r for r in rows if any(needle in str(r.get(c, "")).lower() for c in filter_cols)]
        wrapped = {"data": rows, "total_hits": len(rows), "source": "osquery", "tool": tool_name}
        return auto_capture_osquery_results(wrapped, tool_name, description)

    def register_tools(self, mcp: FastMCP) -> None:
        tools = self

        @mcp.tool()
        def osquery_processes(name_filter: str = "") -> dict:
            """
            List running processes via osquery (current host state).

            Complements Velociraptor's historical view with 'what is running now'.
            Captures process/path/commandline IoCs to the active investigation.

            Args:
                name_filter: Case-insensitive substring to filter on name/path/cmdline.

            Returns:
                Process rows with auto-captured IoCs (or an error dict if osquery is unavailable).
            """
            return tools._run_and_capture(
                "SELECT pid, name, path, cmdline, uid FROM processes",
                "osquery_processes", "process list",
                name_filter, ("name", "path", "cmdline"),
            )

        @mcp.tool()
        def osquery_sockets(ip_filter: str = "") -> dict:
            """
            List process network sockets via osquery (active connections + listeners).

            Args:
                ip_filter: Case-insensitive substring to filter on remote/local address.

            Returns:
                Socket rows with auto-captured IP IoCs.
            """
            return tools._run_and_capture(
                "SELECT pid, family, protocol, local_address, local_port, remote_address, remote_port "
                "FROM process_open_sockets",
                "osquery_sockets", "open sockets",
                ip_filter, ("remote_address", "local_address"),
            )

        @mcp.tool()
        def osquery_users() -> dict:
            """
            List user accounts via osquery. Captures username IoCs.

            Returns:
                User rows with auto-captured IoCs.
            """
            return tools._run_and_capture(
                "SELECT uid, gid, username, description, directory, shell FROM users",
                "osquery_users", "user accounts",
            )

        @mcp.tool()
        def osquery_query(sql: str) -> dict:
            """
            Run an ad-hoc READ-ONLY osquery SQL query.

            Only a single SELECT over known osquery virtual tables is permitted — stacked
            statements, non-SELECT verbs, non-allowlisted tables, and file-write/read/
            extension-load functions are rejected (validated with a real SQL parser).
            See the osquery schema at https://osquery.io/schema for table/column names.

            Capability note: allowlisted tables such as ``file``, ``hash``, ``registry``,
            ``sudoers`` and ``authorized_keys`` can read sensitive host data (e.g. file
            hashes under any path, SSH keys, sudo rules). This is intended DFIR capability
            (e.g. spotting attacker-added keys/persistence), but it is an information-
            disclosure surface — use on systems you are authorised to investigate.

            Args:
                sql: A single SELECT statement over allowlisted osquery tables.

            Returns:
                Query rows with auto-captured IoCs, or an error dict if the SQL is rejected.
            """
            return tools._run_and_capture(sql, "osquery_query", "ad-hoc osquery query")

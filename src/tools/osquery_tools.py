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
        self,
        sql: str,
        tool_name: str,
        description: str,
        filter_value: str = "",
        filter_cols: tuple[str, ...] = (),
        limit: int = 0,
        offset: int = 0,
    ) -> dict[str, Any]:
        client = self._get_client()
        res = client.live_query(sql)
        if not res.get("success"):
            return res
        rows = res.get("data", [])
        if filter_value and filter_cols:
            needle = filter_value.lower()
            rows = [r for r in rows if any(needle in str(r.get(c, "")).lower() for c in filter_cols)]
        total = len(rows)

        # IoC capture runs over the FULL matched set so paging never drops
        # indicators; the response only carries one page so a large dump can't
        # blow the 32KB tool-response cap.
        wrapped = {"data": rows, "total_hits": total, "source": "osquery", "tool": tool_name}
        # osquery runs locally; pass the execution host so auto-capture can refuse to
        # pollute a remote-host investigation with analyst-box accounts/processes.
        captured = auto_capture_osquery_results(wrapped, tool_name, description, execution_host=res.get("executed_on"))

        # Carry the execution target through so callers can never mistake a local-host
        # osquery result for endpoint validation of an investigated (remote) victim.
        for k in ("executed_on", "target"):
            if k in res:
                captured[k] = res[k]

        if limit and limit > 0:
            start = max(0, offset)
            page = rows[start : start + limit]
            end = start + len(page)
            captured["data"] = page
            captured["pagination"] = {
                "total": total,
                "returned": len(page),
                "offset": start,
                "limit": limit,
                "truncated": end < total,
                "next_offset": end if end < total else None,
            }
        return captured

    def register_tools(self, mcp: FastMCP) -> None:
        tools = self

        @mcp.tool()
        def osquery_processes(name_filter: str = "", limit: int = 100, offset: int = 0) -> dict:
            """
            List running processes via osquery (current host state).

            Complements Velociraptor's historical view with 'what is running now'.
            Captures process/path/commandline IoCs to the active investigation.

            Args:
                name_filter: Case-insensitive substring to filter on name/path/cmdline.
                limit: Max rows per page (default 100) so large dumps don't truncate.
                offset: Row offset for paging; use pagination.next_offset to continue.

            Returns:
                Process rows + a `pagination` block ({total, returned, truncated,
                next_offset}). IoCs are captured from the FULL match set, not just
                the page. Error dict if osquery is unavailable.
            """
            return tools._run_and_capture(
                "SELECT pid, name, path, cmdline, uid FROM processes",
                "osquery_processes",
                "process list",
                name_filter,
                ("name", "path", "cmdline"),
                limit=limit,
                offset=offset,
            )

        @mcp.tool()
        def osquery_sockets(ip_filter: str = "", limit: int = 100, offset: int = 0) -> dict:
            """
            List process network sockets via osquery (active connections + listeners).

            Args:
                ip_filter: Case-insensitive substring to filter on remote/local address.
                limit: Max rows per page (default 100) so large dumps don't truncate.
                offset: Row offset for paging; use pagination.next_offset to continue.

            Returns:
                Socket rows + a `pagination` block. IP IoCs are captured from the FULL
                match set, not just the page.
            """
            return tools._run_and_capture(
                "SELECT pid, family, protocol, local_address, local_port, remote_address, remote_port "
                "FROM process_open_sockets",
                "osquery_sockets",
                "open sockets",
                ip_filter,
                ("remote_address", "local_address"),
                limit=limit,
                offset=offset,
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
                "osquery_users",
                "user accounts",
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

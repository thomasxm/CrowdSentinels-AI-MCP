"""osquery side-tool client (always-on SQL telemetry; complements Velociraptor).

Resolution order: a Fleet endpoint (OSQUERY_FLEET_URL + OSQUERY_FLEET_TOKEN) > a local
``osqueryi`` binary (shutil.which). Read-only by construction — osquery cannot mutate
host state — and the free-form SQL tool is further constrained by an allowlist validator
(single SELECT over known osquery virtual tables).

Licensing: osquery is Apache-2.0; Fleet *core* is MIT (the paid ``/ee`` features are
commercial). Prefer the local ``osqueryi`` path unless Fleet's server-managed features
are required.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
from typing import Any

import sqlglot
from sqlglot import exp

# osquery virtual tables the free-form osquery_query tool may read. Allowlist, not
# denylist — anything not here is rejected. High-signal IR/telemetry tables only.
OSQUERY_TABLE_ALLOWLIST: set[str] = {
    "processes",
    "process_open_sockets",
    "process_open_files",
    "process_memory_map",
    "process_envs",
    "users",
    "groups",
    "logged_in_users",
    "user_groups",
    "listening_ports",
    "etc_hosts",
    "etc_services",
    "file",
    "hash",
    "shell_history",
    "crontab",
    "launchd",
    "services",
    "scheduled_tasks",
    "startup_items",
    "autoexec",
    "kernel_modules",
    "loaded_drivers",
    "kernel_info",
    "os_version",
    "system_info",
    "interface_addresses",
    "interface_details",
    "arp_cache",
    "routes",
    "dns_resolvers",
    "chrome_extensions",
    "firefox_addons",
    "browser_plugins",
    "authorized_keys",
    "sudoers",
    "last",
    "registry",
    "wmi_cli_event_consumers",
    "appcompat_shims",
    "drivers",
    "certificates",
    "programs",
}

# Functions that turn a "read-only" SELECT into file write / file read / native-code
# load. Rejected anywhere in the AST regardless of where they appear. osquery's own
# authorizer is a second line of defence; we enforce here too (defence in depth).
DANGEROUS_FUNCTIONS: set[str] = {
    "writefile",
    "readfile",
    "load_extension",
    "load_module",
    "edit_distance",
    "system",
    "eval",
    "fileiterator",
    "carve",
}


def validate_readonly_sql(sql: str) -> str:
    """Validate ``sql`` as a SINGLE read-only SELECT over allowlisted osquery tables.

    Returns the original SQL when valid; raises ValueError otherwise. THE security
    boundary for the free-form osquery_query tool. Uses a real SQLite-dialect parser
    (sqlglot) — NOT regex — so string literals, comments, subqueries, CTEs and every
    join form are understood structurally (no parser-differential / comment-smuggling
    bypass). Fails CLOSED on any parse error. Checks:
      1. parses as exactly ONE statement (no stacked/';'-separated queries);
      2. the statement root is a SELECT (rejects ATTACH/PRAGMA/INSERT/UPDATE/DELETE/
         CREATE/DROP/ALTER/UNION/CTE-of-non-select/etc);
      3. every real table (incl. subqueries, comma-joins, JOIN …) is in the allowlist
         (CTE aliases are excluded from the table check);
      4. no DANGEROUS_FUNCTIONS appear anywhere in the AST.
    """
    if not sql or not sql.strip():
        raise ValueError("empty SQL")
    try:
        statements = [s for s in sqlglot.parse(sql, dialect="sqlite") if s is not None]
    except Exception as exc:  # noqa: BLE001 — fail closed on any parse error
        raise ValueError(f"unparseable SQL: {exc}") from exc
    if len(statements) != 1:
        raise ValueError("only a single SQL statement is allowed (no stacked queries)")
    stmt = statements[0]
    if not isinstance(stmt, exp.Select):
        raise ValueError("only a single SELECT statement is allowed (read-only)")

    # CTE alias names are not real tables — exclude them from the allowlist check.
    cte_names = {cte.alias_or_name.lower() for cte in stmt.find_all(exp.CTE)}
    tables = [t.name for t in stmt.find_all(exp.Table) if t.name.lower() not in cte_names]
    if not tables:
        raise ValueError("a FROM clause referencing an osquery table is required")
    for table in tables:
        if table.lower() not in OSQUERY_TABLE_ALLOWLIST:
            raise ValueError(f"table not in the osquery allowlist: {table!r}")

    for fn in stmt.find_all(exp.Func, exp.Anonymous):
        # Unknown funcs parse as exp.Anonymous (.name = the function name); known funcs
        # expose sql_name(). Check both so writefile/readfile/load_extension are caught.
        candidates = {str(getattr(fn, "name", "") or "").lower()}
        if hasattr(fn, "sql_name"):
            candidates.add(fn.sql_name().lower())
        bad = candidates & DANGEROUS_FUNCTIONS
        if bad:
            raise ValueError(f"disallowed function: {sorted(bad)[0]}")
    return sql


# osquery virtual table -> likely ATT&CK technique (hand-curated; for enrichment).
OSQUERY_TABLE_TO_TECHNIQUE: dict[str, str] = {
    "scheduled_tasks": "T1053.005",
    "crontab": "T1053.003",
    "services": "T1543.003",
    "startup_items": "T1547",
    "autoexec": "T1547",
    "shell_history": "T1059",
    "process_open_sockets": "T1071",
    "listening_ports": "T1571",
    "chrome_extensions": "T1176",
}


class OsqueryClient:
    """Run osquery SQL via a local osqueryi binary or a Fleet endpoint."""

    def __init__(self) -> None:
        self.fleet_url = os.environ.get("OSQUERY_FLEET_URL")
        self.fleet_token = os.environ.get("OSQUERY_FLEET_TOKEN")
        self.binary = shutil.which(os.environ.get("OSQUERY_BIN", "osqueryi"))

    @property
    def mode(self) -> str:
        if self.fleet_url and self.fleet_token:
            return "fleet"
        if self.binary:
            return "local"
        return "unavailable"

    @property
    def fleet_configured(self) -> bool:
        """True when a Fleet endpoint is configured (URL + token present)."""
        return bool(self.fleet_url and self.fleet_token)

    @property
    def can_execute(self) -> bool:
        """Whether a query can actually run.

        The Fleet live-query path is not implemented yet, so only a local
        osqueryi binary counts as executable. Callers (e.g. server tool
        registration) use this to avoid advertising osquery tools that would
        return "not implemented" on every call in a Fleet-only environment.
        """
        return bool(self.binary)

    def live_query(self, sql: str) -> dict[str, Any]:
        """Run a validated read-only SELECT. Returns {success,data,command} or {error,...}."""
        try:
            validate_readonly_sql(sql)
        except ValueError as exc:
            return {"error": f"rejected unsafe SQL: {exc}", "success": False}

        # Prefer a local osqueryi whenever one exists — even in Fleet-configured
        # environments — since the Fleet live-query path is not implemented yet.
        # Without this, setting OSQUERY_FLEET_* made every osquery tool unusable.
        if self.binary:
            return self._local_query(sql)
        if self.mode == "fleet":
            return {"error": "Fleet live query not implemented; set local osqueryi for now.", "success": False}
        return {"error": "osquery unavailable (no OSQUERY_FLEET_URL and no osqueryi binary).", "success": False}

    def _local_query(self, sql: str) -> dict[str, Any]:
        cmd = [self.binary, "--json", "--disable_events", sql]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        except (subprocess.TimeoutExpired, OSError) as exc:
            return {"error": f"osqueryi execution failed: {exc}", "success": False}
        if proc.returncode != 0:
            return {"error": f"osqueryi error: {proc.stderr.strip()[:300]}", "success": False}
        try:
            data = json.loads(proc.stdout or "[]")
        except json.JSONDecodeError as exc:
            return {"error": f"osqueryi returned invalid JSON: {exc}", "success": False}
        # Be explicit about WHERE this ran: local osqueryi executes on the MCP host (the
        # analyst workstation), NOT a remote victim. Surfacing this stops osquery results
        # from being mistaken for endpoint validation of an investigated host — for that,
        # use the velociraptor_* tools (remote) or pass a client_id once VR-osquery lands.
        return {
            "success": True,
            "data": data,
            "command": "osqueryi --json <sql>",
            "executed_on": socket.gethostname(),
            "target": "local-mcp-host (analyst workstation) — NOT a remote endpoint",
        }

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
import re
import shutil
import subprocess
from typing import Any

# osquery virtual tables the free-form osquery_query tool may read. Allowlist, not
# denylist — anything not here is rejected. High-signal IR/telemetry tables only.
OSQUERY_TABLE_ALLOWLIST: set[str] = {
    "processes", "process_open_sockets", "process_open_files", "process_memory_map",
    "process_envs", "users", "groups", "logged_in_users", "user_groups",
    "listening_ports", "etc_hosts", "etc_services", "file", "hash", "shell_history",
    "crontab", "launchd", "services", "scheduled_tasks", "startup_items", "autoexec",
    "kernel_modules", "loaded_drivers", "kernel_info", "os_version", "system_info",
    "interface_addresses", "interface_details", "arp_cache", "routes", "dns_resolvers",
    "chrome_extensions", "firefox_addons", "browser_plugins", "authorized_keys",
    "sudoers", "last", "registry", "wmi_cli_event_consumers",
    "appcompat_shims", "drivers", "certificates", "programs",
}

_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT = re.compile(r"--[^\n]*")
_LEADING_VERB = re.compile(r"^\s*([A-Za-z]+)")
# A FROM clause up to the next clause keyword. The body may be a comma-separated
# table list (an implicit cross join) — each part must be allowlist-checked, so
# matching only the first table after FROM (the old bug) let `FROM a, secret` through.
_FROM_CLAUSE = re.compile(
    r"\bFROM\b(.*?)(?=\bWHERE\b|\bGROUP\b|\bORDER\b|\bLIMIT\b|\bHAVING\b|\bUNION\b|"
    r"\bJOIN\b|\bON\b|\bUSING\b|$)",
    re.IGNORECASE | re.DOTALL,
)
_JOIN_TABLE = re.compile(r"\bJOIN\s+([A-Za-z_][A-Za-z0-9_.]*)", re.IGNORECASE)
_LEADING_IDENT = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_.]*)")


def _strip_comments(sql: str) -> str:
    """Remove block + line comments so they can't smuggle past the verb/table checks."""
    return _LINE_COMMENT.sub(" ", _BLOCK_COMMENT.sub(" ", sql))


def _extract_tables(stmt: str) -> list[str]:
    """Every table referenced by the statement — FROM (incl. comma lists + subquery
    FROMs) and JOIN. A dotted/quoted name is returned whole so it fails the allowlist."""
    tables: list[str] = []
    for clause in _FROM_CLAUSE.findall(stmt):
        for part in clause.split(","):
            ident = _LEADING_IDENT.match(part)
            if ident:
                tables.append(ident.group(1))
    tables.extend(_JOIN_TABLE.findall(stmt))
    return tables


def validate_readonly_sql(sql: str) -> str:
    """Validate ``sql`` as a SINGLE read-only SELECT over allowlisted osquery tables.

    Returns the original SQL when valid; raises ValueError otherwise. This is the
    security boundary for the free-form osquery_query tool. Checks, in order:
      1. comments are stripped first (no comment-based bypass);
      2. exactly one top-level statement (no stacked/';'-separated queries);
      3. the leading verb is SELECT (rejects ATTACH/PRAGMA/INSERT/UPDATE/DELETE/
         CREATE/DROP/ALTER/etc — they cannot be the statement);
      4. every FROM/JOIN table reference is in OSQUERY_TABLE_ALLOWLIST.
    """
    if not sql or not sql.strip():
        raise ValueError("empty SQL")
    stripped = _strip_comments(sql).strip()
    statements = [s for s in stripped.split(";") if s.strip()]
    if len(statements) != 1:
        raise ValueError("only a single SQL statement is allowed (no stacked queries)")
    stmt = statements[0].strip()

    verb = _LEADING_VERB.match(stmt)
    if not verb or verb.group(1).upper() != "SELECT":
        raise ValueError("only SELECT statements are allowed (read-only)")

    tables = _extract_tables(stmt)
    # Drop subquery-leading artefacts (a '(' part yields no ident); require a real table.
    tables = [t for t in tables if t]
    if not tables:
        raise ValueError("a FROM clause referencing an osquery table is required")
    for table in tables:
        if table.lower() not in OSQUERY_TABLE_ALLOWLIST:
            raise ValueError(f"table not in the osquery allowlist: {table!r}")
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

    def live_query(self, sql: str) -> dict[str, Any]:
        """Run a validated read-only SELECT. Returns {success,data,command} or {error,...}."""
        try:
            validate_readonly_sql(sql)
        except ValueError as exc:
            return {"error": f"rejected unsafe SQL: {exc}", "success": False}

        if self.mode == "local":
            return self._local_query(sql)
        if self.mode == "fleet":
            return {"error": "Fleet live query not implemented; set local osqueryi for now.",
                    "success": False}
        return {"error": "osquery unavailable (no OSQUERY_FLEET_URL and no osqueryi binary).",
                "success": False}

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
        return {"success": True, "data": data, "command": "osqueryi --json <sql>"}

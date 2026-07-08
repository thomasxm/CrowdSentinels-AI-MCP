"""Schema introspection tools and MCP resources.

This module provides MCP resources and tools for schema discovery,
field mapping lookups, and schema-aware query building.
"""

import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..clients.common.schemas import (
    SCHEMA_REGISTRY,
    LogSourceSchema,
    detect_schema_from_index,
    get_schema,
    list_schemas,
)
from ..clients.common.schemas.registry import SchemaResolver

logger = logging.getLogger(__name__)


# Schema overview for MCP resource
SCHEMA_OVERVIEW = """
# CrowdSentinel Schema Registry

The schema registry provides field name mappings for different log sources.
Use the appropriate schema to ensure ES|QL queries use correct field names.

## Available Schemas

### Sysmon (schema_id: "sysmon")
- **Index patterns**: `winlogbeat-*`, `sysmon-*`
- **Field prefix**: `winlog.event_data.`
- **Event types**: process_create (1), network_connection (3), file_create (11),
  registry_value_set (13), process_access (10), remote_thread (8), dns_query (22)

### ECS (schema_id: "ecs")
- **Index patterns**: `logs-endpoint.*`, `logs-*`
- **Field prefix**: (none - ECS fields at root)
- **Event types**: process_create, network_connection, file_create, dns_query

### Windows Security (schema_id: "windows_security")
- **Index patterns**: `winlogbeat-*`, `logs-windows.security*`
- **Field prefix**: `winlog.event_data.`
- **Event types**: logon_success (4624), logon_failure (4625),
  process_create (4688), service_install (4697)

## Usage

1. **Auto-detection**: The `hunt_suspicious_process_activity` tool auto-detects
   schemas from index patterns.

2. **Explicit hint**: Pass `schema_hint="sysmon"` to force a specific schema.

3. **Field lookup**: Use `get_field_mapping()` tool to find the actual field name
   for a semantic concept in a specific schema.

## Common Field Mappings

| Semantic Name    | Sysmon                        | ECS               | Windows Security |
|-----------------|-------------------------------|-------------------|------------------|
| source_process  | winlog.event_data.Image       | process.executable| NewProcessName   |
| parent_process  | winlog.event_data.ParentImage | process.parent.executable | - |
| command_line    | winlog.event_data.CommandLine | process.command_line | CommandLine |
| target_process  | winlog.event_data.TargetImage | -                 | -                |
| destination_ip  | winlog.event_data.DestinationIp | destination.ip  | -                |

## MITRE ATT&CK Coverage

The tool automatically detects these techniques based on event types found:
- T1059: Command and Scripting Interpreter (process creation with command line)
- T1055: Process Injection (remote thread creation, process access)
- T1003: OS Credential Dumping (LSASS process access)
- T1112: Modify Registry (registry events)
- T1071: Application Layer Protocol (network connections)
"""


class SchemaTools:
    """MCP tools and resources for schema introspection."""

    def __init__(self, es_client=None):
        """Initialise the schema tools.

        Args:
            es_client: Optional Elasticsearch client for field sampling
        """
        self.resolver = SchemaResolver(es_client)

    @staticmethod
    def _event_type_filter(schema: LogSourceSchema, event_type: str) -> dict[str, Any] | None:
        """Build an ES filter clause that scopes a population probe to a specific event type
        (e.g. ``event.code == "1"`` for Sysmon process_create). Scoping is ESSENTIAL: on a
        winlogbeat feed ``winlog.event_data.CommandLine`` is ~7% populated index-wide (logon
        events etc.) yet NULL for every process_create doc — an unscoped probe would wrongly
        report 'populated' and miss the false-negative."""
        code_field = getattr(schema, "event_code_field", None)
        et_def = schema.event_types.get(event_type) if schema.has_event_type(event_type) else None
        code = getattr(et_def, "event_code", None) if et_def else None
        if code_field and code:
            return {"term": {code_field: str(code)}}
        return None

    def _field_population(
        self, index: str, field: str, event_filter: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        """Best-effort check of how often ``field`` is actually populated in ``index``
        (optionally scoped to an event type via ``event_filter``).

        Returns ``{"field","docs_with_field","docs_total","ratio","populated"}`` or
        ``None`` when no ES client is available or the probe fails. This catches the
        silent FALSE-NEGATIVE where a schema maps a field (e.g.
        ``winlog.event_data.CommandLine``) that the live feed leaves null on the relevant
        event type because the data only lives in the analyzed ``message`` field — so
        field-filtered queries return 0 hits on a compromised host. Never raises.
        """
        es = getattr(self.resolver, "es_client", None)
        if es is None or not field or not index:
            return None
        present_query: dict[str, Any] = {"exists": {"field": field}}
        total_query: dict[str, Any] = {"match_all": {}}
        if event_filter:
            present_query = {"bool": {"must": [{"exists": {"field": field}}, event_filter]}}
            total_query = {"bool": {"must": [event_filter]}}
        try:
            present_res = es.search_documents(
                index=index,
                body={"size": 0, "track_total_hits": True, "query": present_query},
                raw=True,
            )
            total_res = es.search_documents(
                index=index,
                body={"size": 0, "track_total_hits": True, "query": total_query},
                raw=True,
            )
        except Exception as exc:  # noqa: BLE001 - best-effort probe, never break the tool
            logger.debug("field-population probe failed for %s in %s: %s", field, index, exc)
            return None

        def _total(res: Any) -> int:
            hits = (res or {}).get("hits") or {}
            total = hits.get("total")
            if isinstance(total, dict):
                return int(total.get("value", 0))
            return int(total or 0)

        present = _total(present_res)
        total = _total(total_res)
        if total <= 0:
            return None
        ratio = present / total
        return {
            "field": field,
            "docs_with_field": present,
            "docs_total": total,
            "ratio": round(ratio, 4),
            "populated": ratio >= 0.02,
        }

    def _ecs_normalization(self, index: str, event_filter: dict[str, Any] | None) -> dict[str, Any] | None:
        """Detect an ECS-NORMALISED winlogbeat feed before assuming message-only.

        When the raw ``winlog.event_data.CommandLine`` is empty on process_create, the
        feed is usually NOT message-only — the winlogbeat modules + the
        ``winlogbeat-*-routing`` ingest pipeline move the data to ECS ``process.*``
        fields. Probing the ECS command-line over the SAME docs (``event_filter``)
        distinguishes the two: if ECS is populated, the fix is "hunt process.* / use the
        ecs schema", not "hunt message". Returns the ECS recommendation, or None when the
        feed is genuinely not ECS-normalised (fall back to the message-only warning).
        """
        ecs_schema = get_schema("ecs")
        if not ecs_schema:
            return None
        ecs_field = ecs_schema.get_field("command_line", "process_create")
        if not ecs_field:
            return None
        pop = self._field_population(index, ecs_field, event_filter)
        if not pop or not pop["populated"]:
            return None
        recommended = {
            sem: ecs_schema.get_field(sem, "process_create")
            for sem in ("command_line", "source_process", "process", "user")
        }
        recommended = {sem: fld for sem, fld in recommended.items() if fld}
        return {
            "ecs_normalized": True,
            "recommended_schema": "ecs",
            "recommended_strategy": "use_ecs_fields",
            "recommended_fields": recommended,
            "ecs_field_population": pop,
            "hint": (
                f"This winlogbeat feed is ECS-NORMALISED (winlogbeat modules + the "
                f"winlogbeat-*-routing ingest pipeline): the structured data lives under ECS "
                f"'process.*' fields, NOT 'winlog.event_data.*' and NOT only 'message'. Hunt "
                f"'{ecs_field}' / process.name (or pass schema_hint='ecs') — the raw sysmon "
                f"fields are empty here and will FALSE-NEGATIVE."
            ),
        }

    @staticmethod
    def _population_warning(index: str, field: str, pop: dict) -> dict[str, Any]:
        """Build the warning/fallback payload for an unpopulated structured field."""
        return {
            "field_population": pop,
            "warning": (
                f"'{field}' is unpopulated in '{index}' "
                f"({pop['docs_with_field']}/{pop['docs_total']} docs). This feed stores the "
                f"data in the analyzed 'message' field, not the structured field — "
                f"field-filtered queries on '{field}' will FALSE-NEGATIVE (0 hits on real activity)."
            ),
            "recommended_fallback": (
                "Hunt the full-text 'message' field instead, e.g. "
                'message:("schtasks" OR "powershell") via threat_hunt_search / search_with_lucene.'
            ),
        }

    def register_tools(self, mcp: FastMCP):
        """Register schema tools and resources with MCP."""

        # =====================================================================
        # MCP Resources
        # =====================================================================

        @mcp.resource("crowdsentinel://schemas")
        def get_schemas_overview():
            """
            Overview of all available log source schemas.

            Read this resource to understand:
            - Available schemas and their index patterns
            - Field mappings between semantic names and actual field names
            - Event types supported by each schema
            - How to use schema-aware tools
            """
            return SCHEMA_OVERVIEW

        @mcp.resource("crowdsentinel://schemas/list")
        def get_schemas_list():
            """
            Machine-readable list of all available schemas.

            Returns JSON with schema details for programmatic use.
            """
            return list_schemas()

        # =====================================================================
        # MCP Tools
        # =====================================================================

        @mcp.tool()
        def list_available_schemas() -> dict[str, Any]:
            """
            List all available log source schemas in the registry.

            Returns summary information about each schema including:
            - Schema ID and name
            - Source type (sysmon, ecs, windows_security)
            - Index patterns the schema matches
            - Supported event types

            Use this to discover available schemas before running queries.

            Example:
                list_available_schemas()
            """
            schemas = list_schemas()
            return {
                "total_schemas": len(schemas),
                "schemas": schemas,
                "usage_hint": "Use schema_hint parameter in hunt_suspicious_process_activity "
                "to specify which schema to use",
            }

        @mcp.tool()
        def get_schema_details(schema_id: str) -> dict[str, Any]:
            """
            Get detailed information about a specific schema.

            Args:
                schema_id: The schema identifier ("sysmon", "ecs", "windows_security")

            Returns:
                Complete schema details including all event types and field mappings

            Example:
                get_schema_details("sysmon")
            """
            schema = get_schema(schema_id)
            if not schema:
                return {
                    "error": f"Schema '{schema_id}' not found",
                    "available_schemas": [s["schema_id"] for s in list_schemas()],
                }

            return {
                "schema_id": schema.schema_id,
                "name": schema.name,
                "description": schema.description,
                "source_type": schema.source_type.value,
                "index_patterns": schema.index_patterns,
                "field_prefix": schema.field_prefix,
                "timestamp_field": schema.timestamp_field,
                "host_field": schema.host_field,
                "event_code_field": schema.event_code_field,
                "event_types": {
                    event_type: {
                        "event_code": defn.event_code,
                        "description": defn.description,
                        "category": defn.category,
                        "fields": defn.fields,
                    }
                    for event_type, defn in schema.event_types.items()
                },
            }

        @mcp.tool()
        def get_field_mapping(
            semantic_field: str, event_type: str, schema_id: str | None = None, index: str | None = None
        ) -> dict[str, Any]:
            """
            Get the actual field name for a semantic field concept.

            Translates semantic field names (like "source_process") to the actual
            field path used in a specific schema (like "winlog.event_data.Image").

            Args:
                semantic_field: The semantic field name (e.g., "source_process",
                    "destination_ip", "command_line")
                event_type: The event type context (e.g., "process_create",
                    "network_connection", "file_create")
                schema_id: Optional explicit schema ID. If not provided, tries
                    to detect from index pattern
                index: Optional index pattern for auto-detection

            Returns:
                The actual field path and mapping details

            Examples:
                # Get field for Sysmon
                get_field_mapping("source_process", "process_create", schema_id="sysmon")
                # Returns: {"field": "winlog.event_data.Image", ...}

                # Auto-detect from index
                get_field_mapping("destination_ip", "network_connection", index="winlogbeat-*")
            """
            # Resolve schema
            schema: LogSourceSchema | None = None
            if schema_id:
                schema = get_schema(schema_id)
            if not schema and index:
                schema = detect_schema_from_index(index)

            if not schema:
                return {
                    "error": "Could not determine schema. Provide schema_id or index.",
                    "available_schemas": [s["schema_id"] for s in list_schemas()],
                }

            # Get the field mapping
            field = schema.get_field(semantic_field, event_type)

            if not field:
                # Get all available fields for this event type
                available_fields = []
                if schema.has_event_type(event_type):
                    event_def = schema.event_types[event_type]
                    available_fields = list(event_def.fields.keys())

                return {
                    "error": f"Field '{semantic_field}' not found for event type '{event_type}'",
                    "schema_id": schema.schema_id,
                    "event_type": event_type,
                    "available_fields": available_fields,
                }

            result: dict[str, Any] = {
                "semantic_field": semantic_field,
                "event_type": event_type,
                "schema_id": schema.schema_id,
                "actual_field": field,
                "full_field_path": field,  # Already includes prefix from schema
                "field_prefix": schema.field_prefix,
                "usage_example": f'| WHERE {field} LIKE "*suspicious*"',
            }

            # When an index was supplied, verify the mapped field is actually populated
            # there FOR THIS EVENT TYPE — otherwise the caller silently builds a query that
            # returns 0 hits (the field may be populated on other event types index-wide).
            if index:
                pop = self._field_population(index, field, self._event_type_filter(schema, event_type))
                if pop and not pop["populated"]:
                    result.update(self._population_warning(index, field, pop))
                elif pop:
                    result["field_population"] = pop

            return result

        @mcp.tool()
        def detect_schema_for_index(index_pattern: str) -> dict[str, Any]:
            """
            Detect which schema to use for an index pattern.

            Attempts to match the index pattern against known schema patterns.
            Use this to understand which schema will be auto-detected for a query.

            Args:
                index_pattern: The Elasticsearch index pattern (e.g., "winlogbeat-*")

            Returns:
                Detected schema information or available options if no match

            Examples:
                detect_schema_for_index("winlogbeat-*")
                detect_schema_for_index("logs-endpoint.events.process-*")
            """
            schema = detect_schema_from_index(index_pattern)

            if schema:
                result: dict[str, Any] = {
                    "detected": True,
                    "index_pattern": index_pattern,
                    "schema_id": schema.schema_id,
                    "schema_name": schema.name,
                    "source_type": schema.source_type.value,
                    "field_prefix": schema.field_prefix,
                    "event_types": list(schema.event_types.keys()),
                }

                # Probe a high-value structured field (command line on process creation).
                # If it is unpopulated, this feed keeps the data in `message` only and the
                # detected schema's field-filtered queries will FALSE-NEGATIVE — warn loudly.
                probe_field = schema.get_field("command_line", "process_create")
                if probe_field:
                    event_filter = self._event_type_filter(schema, "process_create")
                    pop = self._field_population(index_pattern, probe_field, event_filter)
                    if pop and not pop["populated"]:
                        result["structured_fields_populated"] = False
                        # The detected (sysmon/security) schema's raw field is empty. Before
                        # concluding "message-only", check whether the feed is ECS-normalised
                        # (data moved to process.*) — the common winlogbeat-modules case — and
                        # steer to the ECS fields instead of the message-fallback.
                        ecs = self._ecs_normalization(index_pattern, event_filter)
                        if ecs:
                            result.update(ecs)
                        else:
                            result.update(self._population_warning(index_pattern, probe_field, pop))
                    elif pop:
                        result["structured_fields_populated"] = True
                        result["field_population"] = pop

                return result
            return {
                "detected": False,
                "index_pattern": index_pattern,
                "message": "No schema auto-detected. Will fall back to Sysmon schema.",
                "suggestion": "Use schema_hint parameter to specify explicitly.",
                "available_schemas": [
                    {"schema_id": s["schema_id"], "index_patterns": s["index_patterns"]} for s in list_schemas()
                ],
            }

        @mcp.tool()
        def get_event_type_fields(event_type: str, schema_id: str | None = None) -> dict[str, Any]:
            """
            Get all fields available for a specific event type.

            Returns the complete field mapping for an event type, showing
            semantic names and their actual field paths.

            Args:
                event_type: The event type (e.g., "process_create", "network_connection")
                schema_id: Optional schema ID (shows all schemas if not specified)

            Returns:
                Field mappings for the event type across schemas

            Examples:
                # Get fields for specific schema
                get_event_type_fields("process_create", schema_id="sysmon")

                # Compare across all schemas
                get_event_type_fields("process_create")
            """
            if schema_id:
                schema = get_schema(schema_id)
                if not schema:
                    return {
                        "error": f"Schema '{schema_id}' not found",
                        "available_schemas": [s["schema_id"] for s in list_schemas()],
                    }

                if not schema.has_event_type(event_type):
                    return {
                        "error": f"Event type '{event_type}' not supported by schema '{schema_id}'",
                        "available_event_types": list(schema.event_types.keys()),
                    }

                event_def = schema.event_types[event_type]
                return {
                    "event_type": event_type,
                    "schema_id": schema_id,
                    "event_code": event_def.event_code,
                    "description": event_def.description,
                    "category": event_def.category,
                    "fields": event_def.fields,
                }

            # Return for all schemas
            results = {}
            for sid, schema in SCHEMA_REGISTRY.items():
                if schema.has_event_type(event_type):
                    event_def = schema.event_types[event_type]
                    results[sid] = {
                        "event_code": event_def.event_code,
                        "description": event_def.description,
                        "fields": event_def.fields,
                    }

            if not results:
                return {
                    "error": f"Event type '{event_type}' not found in any schema",
                    "available_event_types": {
                        sid: list(schema.event_types.keys()) for sid, schema in SCHEMA_REGISTRY.items()
                    },
                }

            return {"event_type": event_type, "schemas_supporting": list(results.keys()), "mappings": results}

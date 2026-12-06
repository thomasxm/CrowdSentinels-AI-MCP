"""EQL (Event Query Language) Client for threat hunting and incident response."""

import re

from src.clients.base import SearchClientBase
from src.clients.common.field_mapper import FieldMapper

_UNKNOWN_COLUMN = re.compile(r"Unknown column \[([^\]]+)\]")


class EQLQueryClient(SearchClientBase):
    """Client for executing EQL queries for threat hunting."""

    def __init__(self, config: dict, engine_type: str = "elasticsearch"):
        """
        Initialise the EQL query client.

        Args:
            config: Configuration dictionary with connection parameters
            engine_type: Backend type (elasticsearch or opensearch)
        """
        super().__init__(config, engine_type)
        # Initialise FieldMapper for field name substitution
        self._field_mapper: FieldMapper | None = None

    @property
    def field_mapper(self) -> FieldMapper:
        """Get or create the FieldMapper instance with ES client reference."""
        if self._field_mapper is None:
            self._field_mapper = FieldMapper(client=self.client)
        return self._field_mapper

    def eql_search(
        self,
        index: str,
        query: str,
        size: int = 100,
        filter_query: dict | None = None,
        timestamp_field: str = "@timestamp",
        start_time: str | None = None,
        end_time: str | None = None,
        field_substitution: bool = True,
        transport_options: dict | None = None,
    ) -> dict:
        """
        Execute an EQL query for threat hunting with automatic field substitution.

        Field substitution automatically adapts ECS field names to the actual
        field names in the target index (e.g., process.name -> winlog.event_data.Image).

        Args:
            index: Index pattern to search
            query: EQL query string (must be a valid EQL query, not just "any where ...")
            size: Maximum number of results
            filter_query: Optional filter to apply before EQL query
            timestamp_field: Timestamp field name
            start_time: Optional start time (e.g., "now-1h", "2024-01-01T00:00:00")
            end_time: Optional end time (defaults to "now")
            field_substitution: If True, substitute ECS fields with index-specific fields

        Returns:
            EQL query results with events, metadata, and field substitutions
        """
        field_substitutions = {}
        value_translations: list[str] = []
        available_fields: set[str] = set()

        # Apply field substitution if enabled
        if field_substitution:
            available_fields = self.field_mapper.get_index_fields(index)
            if available_fields:
                # Population-aware substitution: keep a populated ECS field rather than
                # pushing the query onto an empty winlog.* alias (winlogbeat false-negative).
                field_counts = self.field_mapper.get_query_field_counts(index, query, available_fields)
                sub_report = self.field_mapper.get_substitution_report(query, available_fields, field_counts)
                field_substitutions = sub_report.get("substitutions", {})

                # Value-semantics translation is DRIVEN BY the actual substitutions — the
                # EQL `process where` head + exact process.name match are only rewritten
                # when those fields are really being moved to winlog (a Sysmon feed). On an
                # ECS-populated feed nothing is substituted and the native EQL runs.
                query, value_translations = self.field_mapper.translate_value_semantics(
                    query, field_substitutions, "eql"
                )

                # Apply substitutions to the query
                query = self.field_mapper.substitute_fields_eql(query, available_fields, field_counts=field_counts)

                # Fields the alias table does not know: find them in the index's own mapping
                # (process.pe.original_file_name -> winlog.event_data.OriginalFileName). A field with
                # no equivalent makes the rule not applicable to this index: nothing is sent to ES.
                resolved = self.field_mapper.resolve_query_fields(query, "eql", available_fields, field_counts)
                query = resolved["query"]
                field_substitutions.update(resolved["substitutions"])
                if resolved["unresolved"]:
                    return self._not_applicable(index, resolved["unresolved"], field_substitutions)

        # Build time filter if specified
        if start_time or end_time:
            time_filter = {"range": {timestamp_field: {}}}

            if start_time:
                time_filter["range"][timestamp_field]["gte"] = start_time
            if end_time:
                time_filter["range"][timestamp_field]["lte"] = end_time

            # Combine with existing filter
            if filter_query:
                # Merge filters
                if "bool" not in filter_query:
                    filter_query = {"bool": {"must": [filter_query]}}
                if "must" not in filter_query["bool"]:
                    filter_query["bool"]["must"] = []
                elif not isinstance(filter_query["bool"]["must"], list):
                    filter_query["bool"]["must"] = [filter_query["bool"]["must"]]

                filter_query["bool"]["must"].append(time_filter)
            else:
                filter_query = time_filter

        body = {"query": query, "size": size, "timestamp_field": timestamp_field}

        if filter_query:
            body["filter"] = filter_query

        try:
            response = self._search_resolving_unknown_columns(
                index, body, available_fields, field_substitutions, transport_options
            )
            if response.get("not_applicable"):
                return response

            # Format response to be consistent with regular search
            # EQL returns hits in response["hits"]["events"]
            if "hits" in response:
                events = response["hits"].get("events", [])
                total_count = response["hits"].get("total", {})
                if isinstance(total_count, dict):
                    total_hits = total_count.get("value", len(events))
                else:
                    total_hits = total_count

                formatted_response = {
                    "total_hits": total_hits,
                    "events": events,
                    "execution_time_ms": response.get("took", 0),
                    "raw_response": response,  # Keep raw response for advanced use
                    # WORKFLOW HINT: Guide AI to use analysis tools
                    "workflow_hint": {
                        "next_step": "analyze_search_results",
                        "instruction": (
                            "MANDATORY: Use analyze_search_results() on these EQL results to "
                            "extract IoCs, map MITRE ATT&CK techniques, and get recommendations. "
                            "Then use analyze_kill_chain_stage() to position in kill chain."
                        ),
                        "final_step": "Use generate_investigation_report() before presenting findings",
                    },
                }

                # Add field substitution metadata
                if field_substitutions:
                    formatted_response["field_substitutions"] = {
                        "enabled": True,
                        "substitutions": field_substitutions,
                        "count": len(field_substitutions),
                    }
                elif field_substitution:
                    formatted_response["field_substitutions"] = {
                        "enabled": True,
                        "substitutions": {},
                        "count": 0,
                        "note": "No field substitutions needed - fields already match",
                    }

                if value_translations:
                    formatted_response["value_translations"] = {
                        "applied": value_translations,
                        "count": len(value_translations),
                        "note": (
                            "EQL adapted for winlogbeat value semantics: the category head and "
                            "exact process-name match return 0 on winlogbeat, so the head was "
                            "widened to `any where` and exact matches became wildcard() contains. "
                            "Cross-check with a Lucene hunt if results look thin."
                        ),
                    }

                return formatted_response
            return response

        except Exception as e:
            self.logger.error(f"EQL search failed: {e}")
            raise

    def _send(self, index: str, body: dict, transport_options: dict | None = None) -> dict:
        """transport_options (request_timeout, retry_on_timeout, ...) apply to this request only."""
        if self.engine_type == "elasticsearch":
            client = self.client.options(**transport_options) if transport_options else self.client
            return client.eql.search(index=index, body=body)
        # OpenSearch might not support EQL, fall back to general client
        return self.general_client.request(method="POST", path=f"/{index}/_eql/search", body=body)

    def _search_resolving_unknown_columns(
        self,
        index: str,
        body: dict,
        available_fields: set[str],
        field_substitutions: dict,
        transport_options: dict | None = None,
    ) -> dict:
        """Send the EQL search; when Elasticsearch answers "Unknown column [f]" (the mapping read
        listed f, e.g. from another index of the pattern), resolve f to the index's equivalent and
        retry once. A column with no equivalent makes the rule not applicable, not an error."""
        try:
            return self._send(index, body, transport_options)
        except Exception as exc:
            missing = _UNKNOWN_COLUMN.findall(str(exc))
            if not missing:
                raise
            narrowed = (available_fields or self.field_mapper.get_index_fields(index)) - set(missing)
            resolved = self.field_mapper.resolve_query_fields(body["query"], "eql", narrowed)
            if resolved["unresolved"] or resolved["query"] == body["query"]:
                return self._not_applicable(index, resolved["unresolved"] or missing, field_substitutions)
            field_substitutions.update(resolved["substitutions"])
            self.logger.info(f"EQL retry with the index's fields: {resolved['substitutions']}")
            return self._send(index, {**body, "query": resolved["query"]}, transport_options)

    @staticmethod
    def _not_applicable(index: str, missing: list[str], field_substitutions: dict) -> dict:
        """The rule needs fields this index does not have and no equivalent was found."""
        return {
            "total_hits": 0,
            "events": [],
            "not_applicable": {
                "missing_fields": missing,
                "reason": (
                    f"{index} has no field {', '.join(missing)} and no equivalent was found in its "
                    "mapping: this rule does not apply to this data (not run)"
                ),
            },
            "field_substitutions": {
                "enabled": True,
                "substitutions": field_substitutions,
                "count": len(field_substitutions),
            },
        }

    def eql_delete(self, eql_search_id: str) -> dict:
        """Delete an async EQL search."""
        try:
            return self.client.eql.delete(id=eql_search_id)
        except Exception as e:
            self.logger.error(f"Failed to delete EQL search: {e}")
            raise

    def get_eql_status(self, eql_search_id: str) -> dict:
        """Get status of an async EQL search."""
        try:
            return self.client.eql.get_status(id=eql_search_id)
        except Exception as e:
            self.logger.error(f"Failed to get EQL status: {e}")
            raise

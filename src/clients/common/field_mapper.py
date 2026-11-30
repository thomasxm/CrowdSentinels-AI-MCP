"""Field Mapper for adapting queries to different log schemas.

This module provides field name substitution to make hunting queries work with
different log formats (e.g., ECS vs winlogbeat vs CEF).
"""

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)


class FieldMapper:
    """Maps ECS field names to actual field names in target indices.

    Supports field substitution for:
    - ES|QL queries
    - EQL queries
    - Lucene queries

    Field aliases are defined from ECS (Elastic Common Schema) to common
    alternative field names found in different log sources.
    """

    # ECS field to alternative field mappings
    # Format: "ecs_field": ["alternative1", "alternative2", ...]
    # Order matters - first matching alternative is used
    FIELD_ALIASES: dict[str, list[str]] = {
        # Process fields
        "process.name": [
            "winlog.event_data.Image",
            "winlog.event_data.NewProcessName",
            "process.executable",
            "ProcessName",
        ],
        "process.executable": [
            "winlog.event_data.Image",
            "winlog.event_data.NewProcessName",
            "process.name",
        ],
        "process.command_line": [
            "winlog.event_data.CommandLine",
            "process.args",
            "CommandLine",
        ],
        "process.args": [
            "winlog.event_data.CommandLine",
            "process.command_line",
        ],
        "process.pid": [
            "winlog.event_data.ProcessId",
            "winlog.event_data.NewProcessId",
            "ProcessId",
        ],
        "process.parent.name": [
            "winlog.event_data.ParentImage",
            "winlog.event_data.ParentProcessName",
            "ParentProcessName",
        ],
        "process.parent.executable": [
            "winlog.event_data.ParentImage",
            "process.parent.name",
        ],
        "process.parent.command_line": [
            "winlog.event_data.ParentCommandLine",
        ],
        "process.parent.pid": [
            "winlog.event_data.ParentProcessId",
            "ParentProcessId",
        ],
        "process.hash.sha256": [
            "winlog.event_data.Hashes",
            "file.hash.sha256",
        ],
        "process.hash.md5": [
            "winlog.event_data.Hashes",
            "file.hash.md5",
        ],
        # User fields
        "user.name": [
            "winlog.event_data.User",
            "winlog.event_data.TargetUserName",
            "winlog.event_data.SubjectUserName",
            "UserName",
            "user",
        ],
        "user.id": [
            "winlog.event_data.TargetUserSid",
            "winlog.event_data.SubjectUserSid",
            "UserSid",
        ],
        "user.domain": [
            "winlog.event_data.TargetDomainName",
            "winlog.event_data.SubjectDomainName",
            "Domain",
        ],
        # Host fields
        "host.name": [
            "host.hostname",
            "agent.hostname",
            "ComputerName",
            "hostname",
        ],
        "host.hostname": [
            "host.name",
            "agent.hostname",
            "ComputerName",
        ],
        "host.ip": [
            "host.ipaddress",
            "IpAddress",
        ],
        "host.os.type": [
            "host.os.platform",
            "host.os.family",
        ],
        # Network fields
        "source.ip": [
            "winlog.event_data.SourceIp",
            "winlog.event_data.IpAddress",
            "sourceAddress",
            "src_ip",
            "SourceIP",
        ],
        "source.port": [
            "winlog.event_data.SourcePort",
            "sourcePort",
            "src_port",
        ],
        "destination.ip": [
            "winlog.event_data.DestinationIp",
            "destinationAddress",
            "dst_ip",
            "DestinationIP",
        ],
        "destination.port": [
            "winlog.event_data.DestinationPort",
            "destinationPort",
            "dst_port",
        ],
        # File fields
        "file.path": [
            "winlog.event_data.TargetFilename",
            "winlog.event_data.ObjectName",
            "file.target.path",
            "FilePath",
        ],
        "file.name": [
            "winlog.event_data.TargetFilename",
            "FileName",
        ],
        "file.hash.sha256": [
            "winlog.event_data.Hashes",
            "process.hash.sha256",
        ],
        # Registry fields
        "registry.path": [
            "winlog.event_data.TargetObject",
            "winlog.event_data.ObjectName",
            "RegistryKey",
        ],
        "registry.key": [
            "winlog.event_data.TargetObject",
        ],
        "registry.value": [
            "winlog.event_data.Details",
        ],
        # Event fields
        "event.code": [
            "winlog.event_id",
            "EventID",
            "eventId",
        ],
        "event.action": [
            "winlog.event_data.Action",
            "Action",
        ],
        "event.category": [
            "winlog.event_data.Category",
            "Category",
        ],
        "event.type": [
            "winlog.event_data.Type",
        ],
        # DNS fields
        "dns.question.name": [
            "winlog.event_data.QueryName",
            "query",
            "QueryName",
        ],
        "dns.answers.data": [
            "winlog.event_data.QueryResults",
        ],
        # Service fields
        "service.name": [
            "winlog.event_data.ServiceName",
            "ServiceName",
        ],
        # Agent fields
        "agent.id": [
            "agent.name",
            "beat.hostname",
        ],
    }

    def __init__(self, client: Any | None = None):
        """
        Initialise the FieldMapper.

        Args:
            client: Optional Elasticsearch client for fetching index mappings
        """
        self.client = client
        self._field_cache: dict[str, set[str]] = {}  # Cache index field mappings
        self._count_cache: dict[str, dict[str, int]] = {}  # Cache per-index field doc counts
        self.logger = logging.getLogger(__name__)

    def get_field_counts(self, index: str, fields: set[str] | list[str]) -> dict[str, int]:
        """Doc counts for candidate fields in an index (cached per index+field).

        Substitution uses this to pick the MOST-populated of an ECS field and its
        winlog.* aliases, so a query never lands on an empty/near-empty field (the
        root of the winlogbeat false-negative: process.name has data but its alias
        winlog.event_data.Image has 0 docs). A count of -1 means "unknown" (no client
        or the probe errored) and must never disqualify a field.
        """
        if not self.client:
            return dict.fromkeys(fields, -1)
        cache = self._count_cache.setdefault(index, {})
        counts: dict[str, int] = {}
        for field in fields:
            if field not in cache:
                try:
                    result = self.client.count(index=index, body={"query": {"exists": {"field": field}}})
                    cache[field] = int(result["count"])  # int() also guards mocks/unexpected shapes
                except Exception:
                    cache[field] = -1  # unknown -> don't disqualify
            counts[field] = cache[field]
        return counts

    def get_query_field_counts(self, index: str, query: str, available_fields: set[str]) -> dict[str, int]:
        """Doc counts for every ECS field in the query plus its present aliases.

        The candidate set for population-aware substitution — kept small (only the fields
        the query actually references) so this is a handful of cheap cached count probes.
        Returns {} when there is no client (substitution then falls back to name-only).
        """
        if not self.client:
            return {}
        candidates: set[str] = set()
        for ecs_field, aliases in self.FIELD_ALIASES.items():
            if ecs_field in query:
                if ecs_field in available_fields:
                    candidates.add(ecs_field)
                candidates.update(a for a in aliases if a in available_fields)
        if not candidates:
            return {}
        return self.get_field_counts(index, candidates)

    def get_index_fields(self, index: str) -> set[str]:
        """
        Get all field names from an index's mapping.

        Args:
            index: Index name or pattern

        Returns:
            Set of field names in the index
        """
        # Check cache first
        if index in self._field_cache:
            return self._field_cache[index]

        if not self.client:
            return set()

        try:
            # Handle wildcards by getting first matching index
            if "*" in index:
                # Get actual indices matching the pattern
                indices = self.client.cat.indices(index=index, format="json", h="index")
                if not indices:
                    return set()
                # Use first non-empty index
                for idx_info in indices:
                    idx_name = idx_info.get("index", "")
                    if not idx_name.startswith("."):
                        index = idx_name
                        break

            mapping = self.client.indices.get_mapping(index=index)

            # Extract all fields recursively
            fields = set()
            for idx_name, idx_mapping in mapping.items():
                self._extract_fields_recursive(idx_mapping.get("mappings", {}), "", fields)

            # Cache the result
            self._field_cache[index] = fields
            return fields

        except Exception as e:
            self.logger.warning(f"Failed to get index fields for {index}: {e}")
            return set()

    def _extract_fields_recursive(self, obj: dict, prefix: str, fields: set[str]) -> None:
        """Recursively extract field names from mapping."""
        if "properties" in obj:
            for field_name, field_def in obj["properties"].items():
                full_name = f"{prefix}{field_name}" if prefix else field_name
                fields.add(full_name)
                if isinstance(field_def, dict):
                    self._extract_fields_recursive(field_def, f"{full_name}.", fields)

    def find_substitute(
        self,
        ecs_field: str,
        available_fields: set[str],
        prefer_winlog: bool = True,
        field_counts: dict[str, int] | None = None,
    ) -> str | None:
        """
        Find a substitute field name for an ECS field.

        For winlogbeat indices, ECS fields may exist in the mapping but contain
        no data - the actual data is in winlog.event_data.* fields. When
        prefer_winlog=True, we substitute to winlog.* fields even if ECS fields
        exist in the mapping.

        With field_counts (doc counts per candidate field), the choice is
        POPULATION-AWARE: an ECS field is only substituted to a winlog.* alias that
        has STRICTLY MORE docs than the ECS field itself. This is the fix for the
        winlogbeat false-negative — on an ECS-populated feed process.name has data but
        winlog.event_data.Image has 0 docs, so blind substitution moved the query onto
        an empty field and matched nothing. Only winlog.* aliases are considered as
        substitution targets (never another ECS field, which may carry different value
        semantics, e.g. process.executable holds a full path vs process.name's basename).

        Args:
            ecs_field: ECS field name to substitute
            available_fields: Set of fields available in target index
            prefer_winlog: If True, prefer winlog.* fields over ECS fields
            field_counts: Optional {field: doc_count} (-1 = unknown) for population-aware choice

        Returns:
            Substitute field name, or None if no substitute found
        """
        aliases = self.FIELD_ALIASES.get(ecs_field, [])
        present_aliases = [a for a in aliases if a in available_fields]
        winlog_aliases = [a for a in present_aliases if a.startswith("winlog.")]
        ecs_present = ecs_field in available_fields

        # Population-aware choice (needs real counts).
        if field_counts:
            ecs_count = field_counts.get(ecs_field, -1)
            winlog_known = [(field_counts.get(a, -1), a) for a in winlog_aliases if field_counts.get(a, -1) >= 0]
            if ecs_present and ecs_count >= 0:
                # Keep the native ECS field unless a winlog alias is STRICTLY more populated.
                if winlog_known:
                    best_count, best_alias = max(winlog_known)
                    if best_count > ecs_count:
                        return best_alias
                return None
            # ECS field absent/unknown: use the most-populated present alias.
            known_aliases = [(field_counts.get(a, -1), a) for a in present_aliases if field_counts.get(a, -1) >= 0]
            if known_aliases:
                return max(known_aliases)[1]

        # Name-only fallback (original behaviour when no/unknown counts).
        if prefer_winlog and winlog_aliases:
            return winlog_aliases[0]
        if ecs_present:
            return None
        return present_aliases[0] if present_aliases else None

    def compute_substitutions(
        self, query: str, available_fields: set[str], field_counts: dict[str, int] | None = None
    ) -> dict[str, str]:
        """Return {ecs_field: substitute} for every ECS field present in the query.

        Population-aware when field_counts is given (see find_substitute). Shared by the
        substitute_fields_* appliers and by value-semantics translation, which must know
        exactly which fields are being moved to winlog.* before it decides what to rewrite.
        """
        substitutions: dict[str, str] = {}
        for ecs_field in self.FIELD_ALIASES.keys():
            if ecs_field in query:
                substitute = self.find_substitute(ecs_field, available_fields, field_counts=field_counts)
                if substitute:
                    substitutions[ecs_field] = substitute
        return substitutions

    @staticmethod
    def _apply_name_substitutions(query: str, substitutions: dict[str, str]) -> str:
        """Apply a precomputed name-substitution map to a query (longest ECS name first)."""
        result = query
        for ecs_field in sorted(substitutions.keys(), key=len, reverse=True):
            pattern = rf"\b{re.escape(ecs_field)}\b"
            result = re.sub(pattern, substitutions[ecs_field], result)
        return result

    def substitute_fields_esql(
        self, query: str, available_fields: set[str], enabled: bool = True, field_counts: dict[str, int] | None = None
    ) -> str:
        """
        Substitute ECS field names in an ES|QL query.

        Args:
            query: Original ES|QL query
            available_fields: Set of fields available in target index
            enabled: If False, return query unchanged
            field_counts: Optional per-field doc counts for population-aware substitution

        Returns:
            Query with substituted field names
        """
        if not enabled or not available_fields:
            return query

        substitutions = self.compute_substitutions(query, available_fields, field_counts)
        if not substitutions:
            return query

        result = self._apply_name_substitutions(query, substitutions)
        self.logger.debug(f"ES|QL field substitutions: {substitutions}")
        return result

    def substitute_fields_lucene(
        self, query: str, available_fields: set[str], enabled: bool = True, field_counts: dict[str, int] | None = None
    ) -> str:
        """
        Substitute ECS field names in a Lucene query.

        Lucene queries use field:value syntax, so we need to handle patterns like:
        - field.name:value
        - field.name:"quoted value"
        - field.name:(value1 OR value2)

        Args:
            query: Original Lucene query
            available_fields: Set of fields available in target index
            enabled: If False, return query unchanged
            field_counts: Optional per-field doc counts for population-aware substitution

        Returns:
            Query with substituted field names
        """
        if not enabled or not available_fields:
            return query

        substitutions = {}

        # Find all ECS fields that need substitution
        for ecs_field in self.FIELD_ALIASES.keys():
            # Look for field:value pattern
            pattern = rf"\b{re.escape(ecs_field)}:"
            if re.search(pattern, query):
                substitute = self.find_substitute(ecs_field, available_fields, field_counts=field_counts)
                if substitute:
                    substitutions[ecs_field] = substitute

        if not substitutions:
            return query

        # Apply substitutions
        result = query
        for ecs_field in sorted(substitutions.keys(), key=len, reverse=True):
            substitute = substitutions[ecs_field]
            # Replace field:value patterns
            pattern = rf"\b{re.escape(ecs_field)}:"
            replacement = f"{substitute}:"
            result = re.sub(pattern, replacement, result)

        self.logger.debug(f"Lucene field substitutions: {substitutions}")
        return result

    def substitute_fields_eql(
        self, query: str, available_fields: set[str], enabled: bool = True, field_counts: dict[str, int] | None = None
    ) -> str:
        """
        Substitute ECS field names in an EQL query.

        EQL queries use field names in expressions like:
        - process where process.name == "cmd.exe"
        - file.path like "*.exe"

        Args:
            query: Original EQL query
            available_fields: Set of fields available in target index
            enabled: If False, return query unchanged
            field_counts: Optional per-field doc counts for population-aware substitution

        Returns:
            Query with substituted field names
        """
        if not enabled or not available_fields:
            return query

        substitutions = self.compute_substitutions(query, available_fields, field_counts)
        if not substitutions:
            return query

        result = self._apply_name_substitutions(query, substitutions)
        self.logger.debug(f"EQL field substitutions: {substitutions}")
        return result

    # ECS "path-valued" fields whose winlogbeat targets store a FULL path (process.name
    # -> winlog.event_data.Image/NewProcessName holds "C:\\...\\powershell.exe"), so an
    # exact `== "powershell.exe"` never matches and must become a contains match.
    _WINLOG_PATH_FIELDS = (
        "process.name",
        "process.executable",
        "process.parent.name",
        "process.parent.executable",
        "file.name",
        "file.path",
    )

    # ECS category/type gates with no literal winlogbeat value equivalent: on winlogbeat
    # event.category maps to winlog.event_data.Category (a Sysmon numeric, never the
    # literal "process"), so the substituted predicate excludes everything.
    _WINLOG_CATEGORY_GATES = (("event.category", "process"), ("event.type", "start"))

    @staticmethod
    def _moved_to_winlog(substitutions: dict[str, str], field: str) -> bool:
        """True when `field` is being substituted to a winlog.* target (feed shape 2)."""
        return substitutions.get(field, "").startswith("winlog.")

    def translate_value_semantics(
        self, query: str, substitutions: dict[str, str], lang: str, enabled: bool = True
    ) -> tuple[str, list[str]]:
        """Rewrite ECS VALUE predicates that name-only substitution leaves broken on a
        winlogbeat/Sysmon feed. Returns (query, notes).

        DRIVEN BY THE SUBSTITUTION DECISION: a rewrite is applied to a field ONLY when
        that field is actually being moved to a winlog.* target. So on an ECS-populated
        feed — where population-aware substitution KEEPS process.name/event.category
        because their winlog aliases are empty — nothing is substituted and nothing is
        translated: the native ECS query runs and matches. Translation only fires on a
        classic Sysmon feed where the ECS predicate really is being pushed onto winlog.

        Rewrites, each gated on `field` being moved to winlog:
          * category/type gate (event.category == "process") -> process event-code gate
            (Sysmon 1 / Security 4688), since winlog.event_data.Category holds no
            literal "process" — the injected event.code is then renamed to winlog.event_id;
          * exact/no-wildcard match on a path-valued field (process.name == "x") ->
            contains (winlog.event_data.Image/NewProcessName store the full path);
          * EQL category head (`process where`) -> `any where`, only when event.category
            is being moved to winlog (i.e. the head cannot be satisfied natively).
        """
        if not enabled or lang not in ("esql", "eql") or not substitutions:
            return query, []

        notes: list[str] = []
        result = query
        or_kw = "OR" if lang == "esql" else "or"
        gate = f'(event.code == "1" {or_kw} event.code == "4688")'

        # A winlog feed is signalled by ANY field being pushed to winlog.*. On such a feed
        # the ECS category/type VALUES have no equivalent, so both gates must be neutralised
        # even when the specific field (e.g. event.type) has no winlog alias to substitute
        # to — otherwise a dead `event.type == "start"` predicate zero-hits the query.
        on_winlog_feed = any(t.startswith("winlog.") for t in substitutions.values())

        # 1) Category/type gate -> process-creation event-code gate (whenever on a winlog feed).
        if on_winlog_feed:
            for field, value in self._WINLOG_CATEGORY_GATES:
                pattern = rf'{re.escape(field)}\s*==\s*"{re.escape(value)}"'
                if re.search(pattern, result):
                    result = re.sub(pattern, gate, result)
                    notes.append(f'{field}=="{value}" -> {gate}')

        # 2) EQL category head -> `any where`. Widen only on a Sysmon/winlogbeat feed, where
        # the head's implicit event.category cannot be satisfied. On an ECS feed nothing is
        # substituted, the head is left intact, and the native `process where` matches.
        if lang == "eql" and on_winlog_feed:
            head = re.match(
                r"\s*(process|network|file|registry|authentication|library|dns|iam|threat)\s+where\b", result
            )
            if head:
                result = re.sub(
                    r"^(\s*)(?:process|network|file|registry|authentication|library|dns|iam|threat)(\s+where\b)",
                    r"\1any\2",
                    result,
                    count=1,
                )
                notes.append(f'"{head.group(1)} where" -> "any where"')

        # 3) Exact/no-wildcard match on a path-valued field -> contains (only if moved to winlog).
        for field in self._WINLOG_PATH_FIELDS:
            if field not in result or not self._moved_to_winlog(substitutions, field):
                continue
            pattern = rf'{re.escape(field)}\s*(?:==|like)\s*"([^"*?]+)"'

            def _to_contains(match, _field=field):
                val = match.group(1)
                if lang == "esql":
                    return f'{_field} LIKE "*{val}*"'
                return f'wildcard({_field}, "*{val}*")'

            new_result = re.sub(pattern, _to_contains, result, flags=re.IGNORECASE)
            if new_result != result:
                result = new_result
                notes.append(f"{field} exact-match -> contains (winlog stores full path)")

        if notes:
            self.logger.debug(f"{lang} winlogbeat value-semantics translations: {notes}")
        return result, notes

    def get_substitution_report(
        self, query: str, available_fields: set[str], field_counts: dict[str, int] | None = None
    ) -> dict[str, Any]:
        """
        Generate a report of field substitutions that would be applied.

        Useful for debugging and transparency.

        Args:
            query: Query to analyse
            available_fields: Set of fields available in target index
            field_counts: Optional per-field doc counts for population-aware substitution

        Returns:
            Report with original fields, substitutes, and unresolved fields
        """
        substitutions = {}
        unresolved = []

        for ecs_field in self.FIELD_ALIASES.keys():
            if ecs_field in query:
                substitute = self.find_substitute(ecs_field, available_fields, field_counts=field_counts)
                if substitute:
                    substitutions[ecs_field] = substitute
                elif ecs_field not in available_fields:
                    unresolved.append(ecs_field)

        return {
            "substitutions": substitutions,
            "unresolved_fields": unresolved,
            "substitution_count": len(substitutions),
            "unresolved_count": len(unresolved),
        }

    def clear_cache(self) -> None:
        """Clear the field mapping cache."""
        self._field_cache.clear()

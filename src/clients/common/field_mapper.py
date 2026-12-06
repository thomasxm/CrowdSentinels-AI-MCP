"""Field Mapper for adapting queries to different log schemas.

This module provides field name substitution to make hunting queries work with
different log formats (e.g., ECS vs winlogbeat vs CEF).
"""

import logging
import re
import time
from typing import Any

logger = logging.getLogger(__name__)


# Windows event fields that carry the same thing under a different name in another event or log
# (Security 4697 ServiceFileName / System 7045 ImagePath; Security 4688 NewProcessName / Sysmon 1 Image).
NATIVE_SYNONYMS: dict[str, tuple[str, ...]] = {
    "servicefilename": ("ImagePath",),
    "imagepath": ("ServiceFileName",),
    "newprocessname": ("Image",),
    "image": ("NewProcessName",),
    "parentprocessname": ("ParentImage",),
    "parentimage": ("ParentProcessName",),
}
# Leaf names too generic to match on their own ("service.name" matches ServiceName, never "name")
_GENERIC_LEAVES = frozenset(
    {"name", "type", "id", "path", "value", "hash", "code", "action", "category", "kind", "version", "size",
     "domain", "ip", "port", "address", "args", "pid", "user", "status"}
)  # fmt: skip
_QUOTED = re.compile(r'"""[\s\S]*?"""|\?"(?:[^"\\]|\\.)*"|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'')
_COMMENTS = re.compile(r"/\*[\s\S]*?\*/|//[^\n]*")  # EQL/ES|QL comments: their words are not fields
_OPTIONAL_FIELD = re.compile(r"\?([A-Za-z_@][\w@]*(?:\.[\w@-]+)+)")  # EQL ?field: may be missing
# Name matching only for entity fields: a category field (event.type "start") has a namesake in Sysmon
# (EventType "SetValue") with other values, and other products' fields (okta.*, data.*) are not Windows'.
_ENTITY_NAMESPACES = frozenset(
    {"process", "file", "dll", "registry", "service", "user", "host", "source", "destination", "dns", "url",
     "group", "driver", "powershell", "winlog"}
)  # fmt: skip
_CATEGORY_LEAVES = frozenset({"type", "category", "kind", "outcome", "direction", "protocol", "transport", "action"})
_FIELD_CACHE_SECONDS = 300.0  # a live index gains fields as new event types arrive
_DOTTED_FIELD = re.compile(r"(?<![\w.@`])([A-Za-z_@][\w@]*(?:\.[\w@-]+)+)(?![\w(])")
_LUCENE_FIELD = re.compile(r"(?<![\w.@\\])([A-Za-z_@][\w@-]*(?:\.[\w@-]+)+)\s*:(?!//)")


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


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
        self._field_cache_time: dict[str, float] = {}
        self._subfield_cache: dict[str, set[str]] = {}  # multi-fields (x.keyword) per index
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
        # Check cache first (kept _FIELD_CACHE_SECONDS: a live index gains fields as new events arrive)
        cached_at = self._field_cache_time.get(index)
        if index in self._field_cache and (cached_at is None or time.monotonic() - cached_at < _FIELD_CACHE_SECONDS):
            return self._field_cache[index]

        if not self.client:
            return set()

        try:
            # Every index the name or pattern covers (winlogbeat-* is several backing indices): a field
            # in any of them is a field Elasticsearch accepts. (Reading only the first index made
            # rules "not applicable" that another index of the pattern could answer.)
            mapping = self.client.indices.get_mapping(index=index)

            # Extract all fields recursively (multi-fields such as x.keyword kept apart)
            fields = set()
            subfields: set[str] = set()
            for idx_name, idx_mapping in mapping.items():
                self._extract_fields_recursive(idx_mapping.get("mappings", {}), "", fields, subfields)
            self._subfield_cache[index] = subfields

            # Cache the result
            self._field_cache[index] = fields
            self._field_cache_time[index] = time.monotonic()
            return fields

        except Exception as e:
            self.logger.warning(f"Failed to get index fields for {index}: {e}")
            return set()

    def _extract_fields_recursive(
        self, obj: dict, prefix: str, fields: set[str], subfields: set[str] | None = None
    ) -> None:
        """Recursively extract field names from mapping; multi-fields (x.keyword) into `subfields`."""
        if "properties" in obj:
            for field_name, field_def in obj["properties"].items():
                full_name = f"{prefix}{field_name}" if prefix else field_name
                fields.add(full_name)
                if isinstance(field_def, dict):
                    if subfields is not None:
                        subfields.update(f"{full_name}.{sub}" for sub in field_def.get("fields") or {})
                    self._extract_fields_recursive(field_def, f"{full_name}.", fields, subfields)

    def get_searchable_fields(self, index: str) -> set[str]:
        """The index's fields plus their multi-fields (x.keyword): what an aggregation or a
        keyword search may name. Dynamic mappings make strings text + .keyword, and a terms
        aggregation on the text field fails (2026-12-06 review)."""
        fields = self.get_index_fields(index)
        return fields | self._subfield_cache.get(index, set())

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

    # -- Fields a rule names that the index does not have: find them in the index's own mapping --

    @staticmethod
    def query_fields(query: str, syntax: str) -> list[str]:
        """The dotted field names a query uses, in order, ignoring quoted values. Lucene: `field:` tokens
        (not URLs, not escaped drive letters); EQL / ES|QL: identifiers outside string literals."""
        bare = _QUOTED.sub(" ", query)
        if syntax != "lucene":
            bare = _COMMENTS.sub(" ", bare)
        pattern = _LUCENE_FIELD if syntax == "lucene" else _DOTTED_FIELD
        return list(dict.fromkeys(pattern.findall(bare)))

    @staticmethod
    def _native_name_match(field: str, available_fields: set[str], field_counts: dict[str, int] | None) -> str | None:
        """A native field (winlog.*, or a CamelCase name: never another entity's lower-case ECS field)
        with the same name as `field`: original_file_name ~ OriginalFileName, service.name ~
        ServiceName (a generic leaf uses its parent's name too), ServiceFileName ~ ImagePath (a known
        Windows synonym). Parent and child fields are never swapped. Populated fields first."""
        segments = field.split(".")
        if segments[0] not in _ENTITY_NAMESPACES or segments[-1].lower() in _CATEGORY_LEAVES:
            return None
        leaf = _norm(segments[-1])
        keys = set() if leaf in _GENERIC_LEAVES else {leaf}
        if len(segments) >= 2:
            keys.add(_norm(segments[-2] + segments[-1]))
        keys = {k for k in keys if len(k) >= 6}
        synonyms = {_norm(s) for k in keys for s in NATIVE_SYNONYMS.get(k, ())}
        wants_parent = "parent" in field.lower()
        objects = {f.rsplit(".", 1)[0] for f in available_fields if "." in f and not f.endswith(".keyword")}
        candidates = []
        for name in available_fields:
            if name.endswith(".keyword") or name in objects:  # an object field (winlog.process) is no match
                continue
            cand_leaf = name.split(".")[-1]
            native = name.startswith("winlog.") or any(c.isupper() for c in cand_leaf)
            if not native or ("parent" in name.lower()) != wants_parent:
                continue
            key = _norm(cand_leaf)
            if key in keys or key in synonyms:
                count = (field_counts or {}).get(name, -1)
                candidates.append((key in synonyms, count == 0, not name.startswith("winlog."), len(name), name))
        return min(candidates)[-1] if candidates else None

    def resolve_query_fields(
        self, query: str, syntax: str, available_fields: set[str], field_counts: dict[str, int] | None = None
    ) -> dict[str, Any]:
        """Rewrite the fields `query` uses that the index does not have, to the index's equivalents.

        Each missing field: the alias table (find_substitute), else a native field of the same name
        or a known Windows synonym. EQL compares exactly, so it gets the .keyword multi-field where
        one exists. Returns {"query", "substitutions" {field: replacement}, "unresolved" [fields
        with no equivalent]}; quoted values and fields the index has are left untouched."""
        substitutions: dict[str, str] = {}
        unresolved: list[str] = []
        optional = (
            set(_OPTIONAL_FIELD.findall(_COMMENTS.sub(" ", _QUOTED.sub(" ", query)))) if syntax == "eql" else set()
        )
        for field in self.query_fields(query, syntax):
            if (
                field in available_fields
                or field.endswith(".keyword")
                and field[: -len(".keyword")] in available_fields
            ):
                continue
            target = self.find_substitute(field, available_fields, field_counts=field_counts)
            if target is None or target not in available_fields:
                target = self._native_name_match(field, available_fields, field_counts)
            if target is None:
                if field not in optional:  # an optional ?field may be missing: the rule still runs
                    unresolved.append(field)
                continue
            if syntax == "eql" and f"{target}.keyword" in available_fields:
                target = f"{target}.keyword"
            substitutions[field] = target
        rewritten = query
        for field in sorted(substitutions, key=len, reverse=True):
            boundary = r"(?=\s*:)" if syntax == "lucene" else r"(?![\w.@])"
            rewritten = self._replace_outside_quotes(
                rewritten, rf"(?<![\w.@]){re.escape(field)}{boundary}", substitutions[field]
            )
        return {"query": rewritten, "substitutions": substitutions, "unresolved": unresolved}

    def adapt_lucene(
        self, query: str, available_fields: set[str], field_counts: dict[str, int] | None = None
    ) -> dict[str, Any]:
        """A Lucene rule on this index: the alias table, then resolve_query_fields. A field Lucene
        cannot find matches nothing, in silence, so the result says which stay unresolved; the rule
        is not applicable only when none of its fields exist here (OR clauses can still match)."""
        report = self.get_substitution_report(query, available_fields, field_counts)
        aliased = self.substitute_fields_lucene(query, available_fields, field_counts=field_counts)
        resolved = self.resolve_query_fields(aliased, "lucene", available_fields, field_counts)
        fields = self.query_fields(aliased, "lucene")
        return {
            "query": resolved["query"],
            "substitutions": {**report.get("substitutions", {}), **resolved["substitutions"]},
            "unresolved": resolved["unresolved"],
            "not_applicable": bool(fields) and set(resolved["unresolved"]) == set(fields),
        }

    @staticmethod
    def _replace_outside_quotes(query: str, pattern: str, replacement: str) -> str:
        """re.sub(pattern) on the parts of `query` outside string literals only."""
        parts, last = [], 0
        for quoted in _QUOTED.finditer(query):
            parts.append(re.sub(pattern, replacement, query[last : quoted.start()]))
            parts.append(quoted.group())
            last = quoted.end()
        parts.append(re.sub(pattern, replacement, query[last:]))
        return "".join(parts)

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

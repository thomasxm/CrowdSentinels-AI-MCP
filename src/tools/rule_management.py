"""MCP Tools for Detection Rule Management."""

import re
import time

from fastmcp import FastMCP

from src.clients.common.lucene_bounds import query_string_clause
from src.tools.rule_suggestion import (
    MAX_FIRED,
    MAX_FIRED_NOT_LISTED,
    MAX_SUGGESTED,
    base_id,
    count_rule_hits,
    extra_log_sources,
    one_form_each,
    profile_aggs,
    profile_from_aggs,
    rank_rules,
    share_out,
    suggestion_entry,
    testable_forms,
)
from src.utils import sanitize_ip_field_wildcards

# --- execute_multiple_rules batch-summary tuning --------------------------------------------
# A batch over many rules must NOT embed full _source docs per hit — 10 rules x 50 auditd docs
# overflowed the 32 KB response cap and got lossily truncated. Instead the batch returns exact
# counts + distinct IoCs aggregated across ALL matching events + a small DEDUPLICATED sample.
# Because the IoC lists come from ES terms aggregations (which see every hit, not just the
# fetched window), a unique indicator can never be buried under a flood of repeated events.
_IOC_AGG_FIELDS = (
    "destination.ip",
    "source.ip",
    "process.name",
    "process.executable",
    "user.name",
    "file.path",
)
# Compact per-event projection for the readable (deduplicated) sample.
_IOC_SOURCE_FIELDS = (
    "@timestamp",
    "host.name",
    "user.name",
    "process.name",
    "process.executable",
    "process.title",
    "process.args",
    "process.command_line",
    "destination.ip",
    "destination.port",
    "source.ip",
    "file.path",
    "event.action",
    "event.code",
    "winlog.event_data.CommandLine",
    "winlog.event_data.Image",
)
_BATCH_SAMPLE_CAP = 5  # distinct sample events embedded per rule
_IOC_BUCKET_SIZE = 25  # distinct values kept per IoC field
_MAX_ERROR_CHARS = 400  # cap per-rule error text so a batch of broken rules can't overflow the cap


def _clip_error(msg) -> str:
    """Clip a per-rule error to keep the batch response bounded. ES verification/parsing
    exceptions can be multi-KB (and repeated), which would re-overflow the response cap."""
    text = str(msg)
    return text if len(text) <= _MAX_ERROR_CHARS else text[:_MAX_ERROR_CHARS] + " …[truncated]"


def _field(source: dict, path: str):
    """Read an ECS field that may be stored NESTED ({"host":{"os":{"type":...}}}) OR as a flat
    DOTTED key ("host.os.type") — raw-EVTX corpora (e.g. evtx-attack-samples) use the latter, so
    nested-only access classified them as 'unknown'. Returns the value or None."""
    if path in source:
        return source[path]
    cur: object = source
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _detect_platform_from_source(source: dict) -> str | None:
    """Classify a sample doc's OS platform (lowercased) or None.

    winlogbeat/auditbeat populate the ECS field ``host.os.type`` (and sometimes
    ``host.os.family``); ``host.os.platform`` is only one often-absent alias — checking only it
    made winlogbeat Windows data classify as 'unknown', so suggest_rules_for_data returned no
    rules. Reads nested OR flat-dotted (see _field). Falls back to agent.type / event.module /
    winlog presence so sparse docs (e.g. raw EVTX) still classify.
    """
    os_plat = _field(source, "host.os.type") or _field(source, "host.os.family") or _field(source, "host.os.platform")
    if os_plat:
        return str(os_plat).lower()
    agent_type = _field(source, "agent.type") or ""
    module = _field(source, "event.module") or ""
    if agent_type == "winlogbeat" or module == "sysmon" or _field(source, "winlog.channel") or source.get("winlog"):
        return "windows"
    if agent_type in ("auditbeat", "filebeat") or module in ("auditd", "system"):
        return "linux"
    return None


# Windows event channels / providers -> rule log_source (legacy Windows mapping).
WINDOWS_CHANNEL_LOG_SOURCES = {
    "Security": "builtin",
    "Microsoft-Windows-PowerShell/Operational": "powershell",
    "Microsoft-Windows-Sysmon/Operational": "sysmon",
    "System": "builtin",
    "Application": "builtin",
    "Microsoft-Windows-RPC": "rpc_firewall",
}
# Linux profiling -> rule log_source. ECS auditbeat carries NO winlog.channel, so the
# Windows mapping alone produced 0 Linux suggestions. The new ECS Linux rules live under
# log_source ``auditbeat`` (distinct from the 159 raw-auditd ``auditd`` rules, whose
# ``type:EXECVE``/``a0`` queries do NOT match ECS process.name/process.args).
LINUX_MODULE_LOG_SOURCES = {"auditd": "auditbeat"}
LINUX_AGENT_LOG_SOURCES = {"auditbeat": "auditbeat"}


def _suggested_log_sources(
    channels: dict | set,
    providers: dict | set,
    modules: dict | set | None = None,
    agent_types: dict | set | None = None,
) -> set[str]:
    """Map a sampled data profile to the rule log_sources that apply to it.

    Pure function (no I/O) so it is unit-testable. Windows data resolves via
    channel/provider; Linux ECS data (auditbeat) resolves via event.module /
    agent.type — without this, ``suggest_rules_for_data('auditbeat-*')`` returned 0.
    """
    sources: set[str] = set()
    for channel in channels or ():
        if channel in WINDOWS_CHANNEL_LOG_SOURCES:
            sources.add(WINDOWS_CHANNEL_LOG_SOURCES[channel])
    for provider in providers or ():
        if provider in WINDOWS_CHANNEL_LOG_SOURCES:
            sources.add(WINDOWS_CHANNEL_LOG_SOURCES[provider])
    for module in modules or ():
        if module in LINUX_MODULE_LOG_SOURCES:
            sources.add(LINUX_MODULE_LOG_SOURCES[module])
    for agent_type in agent_types or ():
        if agent_type in LINUX_AGENT_LOG_SOURCES:
            sources.add(LINUX_AGENT_LOG_SOURCES[agent_type])
    return sources


# Elasticsearch in distress (2026-12-05: a 1 GB range node tripped its memory breaker during a rule
# batch, then stopped answering): stop sending rules rather than knock it over.
_BREAKER = re.compile(r"circuit_breaking_exception|Data too large", re.IGNORECASE)
_UNREACHABLE = re.compile(
    r"ConnectionTimeout|Connection timed out|timed out|UNEXPECTED_EOF|TLS error|ConnectionError|"
    r"Connection refused|\b503\b",
    re.IGNORECASE,
)
_HEAP_STOP_PERCENT = 90
_HEAP_WAIT_SECONDS = 5.0


def _distress(error: str) -> str | None:
    """Why Elasticsearch cannot take more rules now, from an error message; None if it can."""
    if _BREAKER.search(error):
        return "Elasticsearch ran out of memory (its circuit breaker tripped)"
    if _UNREACHABLE.search(error):
        return "Elasticsearch stopped answering (timeout or dropped connection)"
    return None


def _not_applicable(index: str, missing: list[str]) -> dict:
    """A rule whose fields this index does not have, and that no equivalent field could replace."""
    return {
        "missing_fields": missing,
        "reason": f"{index} has no field {', '.join(missing)} and no equivalent: not run on this data",
    }


class RuleManagementTools:
    """Tools for managing and executing detection rules."""

    def _execute_single_rule(self, rule_id: str, index: str, timeframe_minutes: int = 15, size: int = 100) -> dict:
        """Execute a single detection rule (internal, no MCP wrapper)."""
        rule = self.rule_loader.get_rule(rule_id)
        if not rule:
            return {"error": f"Rule not found: {rule_id}"}

        try:
            if rule.rule_type == "lucene":
                result = self.search_client.search_with_lucene(
                    index=index,
                    lucene_query=rule.query,
                    timeframe_minutes=timeframe_minutes if timeframe_minutes > 0 else None,
                    size=min(size, 1000),
                )
            elif rule.rule_type == "eql":
                result = self.search_client.eql_search(
                    index=index,
                    query=rule.query,
                    start_time=f"now-{timeframe_minutes}m" if timeframe_minutes > 0 else None,
                    size=min(size, 1000),
                )
            else:
                return {"error": f"Unsupported rule type: {rule.rule_type}"}

            result["rule_info"] = {
                "rule_id": rule.rule_id,
                "name": rule.display_name,
                "platform": rule.platform,
                "log_source": rule.log_source,
                "type": rule.rule_type,
                "mitre_tactics": list(rule.mitre_tactics),
            }
            return result
        except Exception as e:
            return {"error": f"Failed to execute rule {rule_id}: {e}"}

    @staticmethod
    def _compact_hit(hit: dict) -> dict:
        """Flatten an ES hit to the few huntable dotted fields, normalising the command line
        across schemas (auditd uses process.title/args; winlog uses event_data.CommandLine)."""
        if not isinstance(hit, dict):
            return {}
        src = hit.get("_source", hit)

        def g(path: str):
            cur = src
            for part in path.split("."):
                if isinstance(cur, dict):
                    cur = cur.get(part)
                else:
                    return None
            return cur

        flat = {}
        for f in (
            "@timestamp",
            "host.name",
            "user.name",
            "process.name",
            "process.executable",
            "destination.ip",
            "destination.port",
            "source.ip",
            "file.path",
            "event.action",
            "event.code",
        ):
            v = g(f)
            if v is not None:
                flat[f] = v
        cmd = g("process.command_line") or g("process.title") or g("winlog.event_data.CommandLine")
        if cmd is None:
            args = g("process.args")
            if isinstance(args, list):
                cmd = " ".join(str(a) for a in args)
        if cmd is not None:
            flat["command"] = cmd
        return flat

    def _heap_percent(self) -> int | None:
        """The highest JVM heap use across the Elasticsearch nodes, or None when it cannot be read."""
        try:
            stats = self.search_client.client.nodes.stats(metric="jvm")
            used = [node["jvm"]["mem"]["heap_used_percent"] for node in stats.get("nodes", {}).values()]
        except Exception:  # noqa: BLE001 - no reading is no reason to stop
            return None
        return max(used) if used else None

    def _es_pressure(self) -> str | None:
        """Elasticsearch's heap stays at or above the stop threshold: why the batch should stop."""
        used = self._heap_percent()
        deadline = time.monotonic() + _HEAP_WAIT_SECONDS
        while used is not None and used >= _HEAP_STOP_PERCENT:
            if time.monotonic() >= deadline:
                return f"Elasticsearch heap at {used}% (stops at {_HEAP_STOP_PERCENT}%): memory pressure"
            time.sleep(1)  # give its garbage collector a moment
            used = self._heap_percent()
        return None

    @staticmethod
    def _stopped(reason: str, results: dict, rule_ids: list[str]) -> dict:
        return {
            "reason": reason,
            "ran": results["total_rules_executed"],
            "of": len(rule_ids),
            "not_run": rule_ids[results["total_rules_executed"] :],
            "advice": (
                "narrow the index or the time window (timeframe_minutes), or run fewer rules at a time, "
                "then run the rules in not_run"
            ),
        }

    def _summarize_rule_match(self, rule, index: str, timeframe_minutes: int | None, max_results_per_rule: int) -> dict:
        """Run one rule and return a COMPACT, coverage-preserving summary: exact hit count,
        distinct IoCs aggregated across ALL matching events, and a small deduplicated sample.
        Never embeds full _source docs, so the batch response stays well under the size cap."""
        tf = timeframe_minutes if (timeframe_minutes and timeframe_minutes > 0) else None
        sample_pool = min(max(max_results_per_rule, 1), 200)
        base = {"rule_name": rule.display_name, "mitre_tactics": list(rule.mitre_tactics)}
        distinct: dict = {}

        if rule.rule_type == "lucene":
            query = rule.query
            mapper = getattr(self.search_client, "field_mapper", None)
            available = mapper.get_index_fields(index) if mapper else set()
            if available:
                # The rule's fields as this index names them (an unknown Lucene field matches nothing,
                # in silence); a rule none of whose fields exist here is not run.
                try:  # doc counts: keep an ECS field that holds data over an empty winlog.* alias
                    counts = mapper.get_query_field_counts(index, query, available)
                except Exception:  # noqa: BLE001 - name-only substitution without counts
                    counts = None
                adapted = mapper.adapt_lucene(query, available, counts or None)
                if adapted["not_applicable"]:
                    return {**base, "hits": 0, "not_applicable": _not_applicable(index, adapted["unresolved"])}
                query = adapted["query"]
                if adapted["substitutions"]:
                    base["field_substitutions"] = adapted["substitutions"]
                if adapted["unresolved"]:
                    base["unresolved_fields"] = adapted["unresolved"]
            query = sanitize_ip_field_wildcards(query)
            flt = [{"range": {"@timestamp": {"gte": f"now-{tf}m"}}}] if tf else []
            body = {
                "size": sample_pool,
                "track_total_hits": True,
                "_source": list(_IOC_SOURCE_FIELDS),
                "query": {
                    "bool": {
                        "must": [query_string_clause(query, mapper.get_searchable_fields(index) if mapper else None)],
                        "filter": flt,
                    }
                },
                "sort": [{"@timestamp": {"order": "desc"}}],
                "aggs": {f"ioc__{f}": {"terms": {"field": f, "size": _IOC_BUCKET_SIZE}} for f in _IOC_AGG_FIELDS},
            }
            try:
                res = self.search_client.search_documents(index=index, body=body, raw=True)
            except Exception as first:
                if _distress(str(first)):  # never send again to an Elasticsearch in distress
                    return {**base, "hits": 0, "error": _clip_error(f"rule search failed: {first}")}
                # A field mapped non-aggregatable in this index can 400 the agg query; retry
                # without aggs so exact counts + sample still come back.
                body.pop("aggs", None)
                try:
                    res = self.search_client.search_documents(index=index, body=body, raw=True)
                except Exception as e:
                    return {**base, "hits": 0, "error": _clip_error(f"rule search failed: {e}")}
            hits_obj = res.get("hits") or {}
            total = hits_obj.get("total")
            exact = total.get("value", 0) if isinstance(total, dict) else (total or 0)
            raw_hits = hits_obj.get("hits", [])
            aggs = res.get("aggregations") or {}
            for f in _IOC_AGG_FIELDS:
                buckets = (aggs.get(f"ioc__{f}") or {}).get("buckets", [])
                vals = [{"value": b["key"], "count": b["doc_count"]} for b in buckets if b.get("key") not in (None, "")]
                if vals:
                    distinct[f] = vals
        else:  # eql — no aggregations available; dedup the returned sequence events
            rr = self._execute_single_rule(
                rule_id=rule.rule_id, index=index, timeframe_minutes=tf or 0, size=sample_pool
            )
            if "error" in rr:
                return {**base, "hits": 0, "error": _clip_error(rr["error"])}
            payload = rr.get("response") if isinstance(rr.get("response"), dict) else rr
            substituted = (payload.get("field_substitutions") or {}).get("substitutions")
            if substituted:
                base["field_substitutions"] = substituted
            if payload.get("not_applicable"):
                return {**base, "hits": 0, "not_applicable": payload["not_applicable"]}
            exact = payload.get("total_hits", 0)
            raw_hits = payload.get("events") or []

        # Deduplicate the sample by IoC signature: a flood of identical events collapses to one,
        # so the rare/distinct events are what survive into the capped sample.
        seen: set = set()
        sample: list = []
        for h in raw_hits:
            c = self._compact_hit(h)
            sig = (
                c.get("process.name"),
                c.get("command"),
                c.get("destination.ip"),
                c.get("file.path"),
                c.get("event.action"),
                c.get("event.code"),
            )
            if sig in seen:
                continue
            seen.add(sig)
            if len(sample) < _BATCH_SAMPLE_CAP:
                sample.append(c)

        # EQL has no aggs — derive distinct IoCs from the deduped pool as best-effort.
        if rule.rule_type != "lucene":
            tally: dict = {}
            for h in raw_hits:
                c = self._compact_hit(h)
                for f in ("destination.ip", "source.ip", "process.name", "file.path"):
                    v = c.get(f)
                    if v:
                        tally.setdefault(f, {})
                        tally[f][v] = tally[f].get(v, 0) + 1
            distinct = {
                f: [{"value": k, "count": n} for k, n in sorted(v.items(), key=lambda kv: -kv[1])[:_IOC_BUCKET_SIZE]]
                for f, v in tally.items()
            }

        out = {**base, "hits": exact, "distinct_iocs": distinct, "sample_events": sample}
        if len(seen) > len(sample) or exact > len(raw_hits):
            out["sample_note"] = (
                f"sample shows {len(sample)} of {len(seen)} distinct event(s); distinct_iocs aggregate "
                f"ALL {exact} matching events (no IoC is dropped). Use "
                f"execute_detection_rule('{rule.rule_id}', '{index}') for the full event list."
            )
        return out

    def __init__(self, rule_loader, search_client):
        """
        Initialize rule management tools.

        Args:
            rule_loader: RuleLoader instance with loaded rules
            search_client: Elasticsearch client for executing rules
        """
        self.rule_loader = rule_loader
        self.search_client = search_client

    def register_tools(self, mcp: FastMCP):
        @mcp.tool()
        def list_detection_rules(
            platform: str | None = None,
            log_source: str | None = None,
            rule_type: str | None = None,
            search_term: str | None = None,
            mitre_tactic: str | None = None,
            limit: int = 50,
        ) -> dict:
            """
            List available detection rules with optional filtering.

            This tool provides access to the comprehensive rule library
            containing 5000+ community detection rules for threat hunting.

            Args:
                platform: Filter by platform (windows, linux, macos, application, cloud, network)
                log_source: Filter by log source (powershell, process_creation, builtin, audit, etc.)
                rule_type: Filter by rule type (lucene, eql)
                search_term: Search in rule names, tags, and descriptions
                mitre_tactic: Filter by MITRE ATT&CK tactic
                    (execution, persistence, privilege_escalation, defense_evasion,
                     credential_access, discovery, lateral_movement, collection,
                     command_and_control, exfiltration, impact)
                limit: Maximum number of results (default: 50, max: 200)

            Returns:
                Dictionary containing:
                - total_found: Number of matching rules
                - rules: List of rule summaries
                - platforms: Available platforms
                - log_sources: Available log sources

            Examples:
                # List Windows PowerShell rules
                list_detection_rules(platform="windows", log_source="powershell")

                # Find credential access rules
                list_detection_rules(mitre_tactic="credential_access")

                # Search for mimikatz-related rules
                list_detection_rules(search_term="mimikatz")

                # Get all EQL rules for Linux
                list_detection_rules(platform="linux", rule_type="eql")
            """
            # Limit the maximum results
            limit = min(limit, 200)

            # Search for matching rules
            rules = self.rule_loader.search_rules(
                platform=platform,
                log_source=log_source,
                rule_type=rule_type,
                search_term=search_term,
                mitre_tactic=mitre_tactic,
                limit=limit,
            )

            # Get statistics for context
            stats = self.rule_loader.get_statistics()

            # Format rules for display
            rule_summaries = []
            for rule in rules:
                rule_summaries.append(
                    {
                        "rule_id": rule.rule_id,
                        "name": rule.display_name,
                        "platform": rule.platform,
                        "log_source": rule.log_source,
                        "type": rule.rule_type,
                        "category": rule.category,
                        "mitre_tactics": list(rule.mitre_tactics),
                        "tags": list(rule.tags)[:10],  # Limit tags displayed
                    }
                )

            return {
                "total_found": len(rules),
                "showing": len(rule_summaries),
                "rules": rule_summaries,
                "available_platforms": stats["platforms"],
                "available_log_sources": list(stats["by_log_source"].keys())[:20],
                "statistics": {
                    "total_rules_loaded": stats["total_rules"],
                    "by_platform": stats["by_platform"],
                    "by_type": stats["by_type"],
                },
            }

        @mcp.tool()
        def get_rule_details(rule_id: str) -> dict:
            """
            Get detailed information about a specific detection rule.

            Args:
                rule_id: The unique rule identifier

            Returns:
                Dictionary with complete rule details including query

            Example:
                get_rule_details("windows_powershell_posh_ps_potential_invoke_mimikatz_eql")
            """
            rule = self.rule_loader.get_rule(rule_id)

            if not rule:
                return {
                    "error": f"Rule not found: {rule_id}",
                    "suggestion": "Use list_detection_rules() to find available rules",
                }

            return {
                "rule_id": rule.rule_id,
                "name": rule.display_name,
                "platform": rule.platform,
                "log_source": rule.log_source,
                "category": rule.category,
                "type": rule.rule_type,
                "query": rule.query,
                "mitre_tactics": list(rule.mitre_tactics),
                "tags": list(rule.tags),
                "file_path": rule.file_path,
            }

        @mcp.tool()
        def execute_detection_rule(
            rule_id: str, index: str, timeframe_minutes: int | None = 15, size: int = 100
        ) -> dict:
            """
            Execute a specific detection rule against Elasticsearch.

            This tool runs a detection rule and returns matching events.

            Args:
                rule_id: The unique rule identifier (from list_detection_rules)
                index: Index pattern to search (e.g., "winlogbeat-*", "auditbeat-*")
                timeframe_minutes: Time window in minutes (default: 15, use 0 for no time filter)
                size: Maximum number of results to return (default: 100, max: 1000)

            Returns:
                Dictionary containing:
                - rule_info: Rule metadata
                - total_hits: Number of matching events
                - events: List of matching events
                - execution_time_ms: Query execution time

            Example:
                execute_detection_rule(
                    rule_id="windows_powershell_posh_ps_potential_invoke_mimikatz_eql",
                    index="winlogbeat-*",
                    timeframe_minutes=60
                )
            """
            # Get the rule
            rule = self.rule_loader.get_rule(rule_id)

            if not rule:
                return {
                    "error": f"Rule not found: {rule_id}",
                    "suggestion": "Use list_detection_rules() to find available rules",
                }

            # Execute based on rule type
            try:
                if rule.rule_type == "lucene":
                    # Execute as Lucene query
                    result = self.search_client.search_with_lucene(
                        index=index,
                        lucene_query=rule.query,
                        timeframe_minutes=timeframe_minutes if timeframe_minutes > 0 else None,
                        size=min(size, 1000),
                    )
                elif rule.rule_type == "eql":
                    # Execute as EQL query
                    result = self.search_client.eql_search(
                        index=index,
                        query=rule.query,
                        start_time=f"now-{timeframe_minutes}m" if timeframe_minutes > 0 else None,
                        size=min(size, 1000),
                    )
                else:
                    return {"error": f"Unsupported rule type: {rule.rule_type}"}

                # Add rule metadata to result
                result["rule_info"] = {
                    "rule_id": rule.rule_id,
                    "name": rule.display_name,
                    "platform": rule.platform,
                    "log_source": rule.log_source,
                    "type": rule.rule_type,
                    "mitre_tactics": list(rule.mitre_tactics),
                }

                return result

            except Exception as e:
                error_msg = str(e)
                # Provide more specific error messages based on error type
                if "timeout" in error_msg.lower() or "timed out" in error_msg.lower():
                    return {
                        "error": "Query timed out: The rule query may be too complex or the index too large",
                        "rule_id": rule_id,
                        "rule_type": rule.rule_type,
                        "query_preview": rule.query[:200] + "..." if len(rule.query) > 200 else rule.query,
                        "suggestions": [
                            "Try using a smaller timeframe (e.g., timeframe_minutes=5)",
                            "Use a more specific index pattern",
                            "Try search_with_lucene() with a simplified version of the query",
                            "Increase REQUEST_TIMEOUT environment variable",
                        ],
                    }
                if "parse" in error_msg.lower() or "syntax" in error_msg.lower():
                    return {
                        "error": f"Query parsing error: {error_msg}",
                        "rule_id": rule_id,
                        "rule_type": rule.rule_type,
                        "query": rule.query,
                        "suggestion": "The rule query may have syntax errors or use unsupported features",
                    }
                return {
                    "error": f"Failed to execute rule: {error_msg}",
                    "rule_id": rule_id,
                    "rule_type": rule.rule_type,
                    "query_preview": rule.query[:200] + "..." if len(rule.query) > 200 else rule.query,
                }

        @mcp.tool()
        def execute_multiple_rules(
            rule_ids: list[str], index: str, timeframe_minutes: int | None = 15, max_results_per_rule: int = 50
        ) -> dict:
            """
            Execute multiple detection rules in batch.

            This tool runs multiple rules and aggregates the results,
            useful for comprehensive threat hunting campaigns.

            Args:
                rule_ids: List of rule IDs to execute
                index: Index pattern to search
                timeframe_minutes: Time window in minutes (default: 15)
                max_results_per_rule: Maximum results per rule (default: 50, max: 200)

            Returns:
                Dictionary with results for each rule and summary statistics

            Example:
                execute_multiple_rules(
                    rule_ids=[
                        "windows_powershell_posh_ps_potential_invoke_mimikatz_eql",
                        "windows_process_creation_proc_creation_win_reg_screensaver_lucene"
                    ],
                    index="winlogbeat-*",
                    timeframe_minutes=60
                )
            """
            if len(rule_ids) > 50:
                return {"error": "Too many rules requested", "limit": 50, "requested": len(rule_ids)}

            results = {
                "total_rules_executed": 0,
                "total_hits": 0,
                "rules_with_findings": 0,
                "failed_rules": 0,
                "rules_not_applicable": 0,
                "results_by_rule": {},
            }

            results["time_window"] = (
                f"the last {timeframe_minutes} minutes"
                if timeframe_minutes and timeframe_minutes > 0
                else "none: the whole index was searched"
            )
            for rule_id in rule_ids:
                pressure = self._es_pressure()
                if pressure:
                    results["stopped_early"] = self._stopped(pressure, results, rule_ids)
                    break
                results["total_rules_executed"] += 1

                rule = self.rule_loader.get_rule(rule_id)
                if not rule:
                    results["failed_rules"] += 1
                    results["results_by_rule"][rule_id] = {"error": f"Rule not found: {rule_id}", "hits": 0}
                    continue

                # Coverage-preserving summary: exact count + distinct IoCs (aggregated over ALL
                # matching events) + a small deduplicated sample. Avoids the old behaviour of
                # embedding up to `max_results_per_rule` full _source docs per rule, which
                # overflowed the 32 KB response cap and got lossily truncated.
                summary = self._summarize_rule_match(rule, index, timeframe_minutes, max_results_per_rule)

                if "error" in summary:
                    results["failed_rules"] += 1
                    reason = _distress(summary["error"])
                    if reason:
                        results["results_by_rule"][rule_id] = summary
                        results["stopped_early"] = self._stopped(reason, results, rule_ids)
                        break
                elif "not_applicable" in summary:
                    # the rule needs fields this index lacks, with no equivalent: not run, not a failure
                    results["rules_not_applicable"] += 1
                else:
                    hit_count = summary.get("hits", 0)
                    results["total_hits"] += hit_count
                    if hit_count > 0:
                        results["rules_with_findings"] += 1

                results["results_by_rule"][rule_id] = summary

            return results

        @mcp.tool()
        def search_rules_by_mitre_attack(tactic: str, platform: str | None = None, limit: int = 50) -> dict:
            """
            Search detection rules by MITRE ATT&CK tactic.

            This tool helps find rules mapped to specific attack techniques.

            Args:
                tactic: MITRE ATT&CK tactic (e.g., "credential_access", "lateral_movement")
                    Valid tactics:
                    - execution
                    - persistence
                    - privilege_escalation
                    - defense_evasion
                    - credential_access
                    - discovery
                    - lateral_movement
                    - collection
                    - command_and_control
                    - exfiltration
                    - impact
                platform: Optional platform filter (windows, linux, macos)
                limit: Maximum number of results (default: 50)

            Returns:
                Dictionary with rules matching the MITRE tactic

            Example:
                search_rules_by_mitre_attack(
                    tactic="credential_access",
                    platform="windows"
                )
            """
            # Get rules by MITRE tactic
            rules = self.rule_loader.get_rules_by_mitre_tactic(tactic)

            # Apply platform filter if specified
            if platform:
                rules = [r for r in rules if r.platform.lower() == platform.lower()]

            # Limit results
            rules = rules[:limit]

            # Format results
            rule_summaries = []
            for rule in rules:
                rule_summaries.append(
                    {
                        "rule_id": rule.rule_id,
                        "name": rule.display_name,
                        "platform": rule.platform,
                        "log_source": rule.log_source,
                        "type": rule.rule_type,
                        "mitre_tactics": list(rule.mitre_tactics),
                    }
                )

            return {
                "tactic": tactic,
                "platform_filter": platform,
                "total_found": len(rule_summaries),
                "rules": rule_summaries,
            }

        @mcp.tool()
        def get_rule_statistics() -> dict:
            """
            Get comprehensive statistics about the detection rule library.

            Returns:
                Dictionary with statistics about loaded rules

            Example:
                get_rule_statistics()
            """
            return self.rule_loader.get_statistics()

        @mcp.tool()
        def hunt_with_rule_category(
            platform: str, category: str, index: str, timeframe_minutes: int = 15, max_rules: int = 10
        ) -> dict:
            """
            Execute all rules in a specific category for comprehensive hunting.

            This tool runs all rules matching a category/log source for
            thorough threat detection.

            Args:
                platform: Target platform (windows, linux, macos)
                category: Rule category or log source
                    (e.g., "powershell", "process_creation", "audit")
                index: Index pattern to search
                timeframe_minutes: Time window in minutes (default: 15)
                max_rules: Maximum number of rules to execute (default: 10, max: 25)

            Returns:
                Aggregated results from all matching rules

            Example:
                hunt_with_rule_category(
                    platform="windows",
                    category="powershell",
                    index="winlogbeat-*",
                    timeframe_minutes=60
                )
            """
            # Find matching rules
            rules = self.rule_loader.search_rules(platform=platform, log_source=category, limit=min(max_rules, 25))

            if not rules:
                return {
                    "error": f"No rules found for platform={platform}, category={category}",
                    "suggestion": "Use get_rule_statistics() to see available platforms and categories",
                }

            # Execute all rules
            rule_ids = [rule.rule_id for rule in rules]

            # Call internal method directly (not MCP wrapper)
            all_results = {"total_rules_executed": 0, "total_detections": 0, "results_by_rule": {}}
            for rid in rule_ids:
                r = self._execute_single_rule(rule_id=rid, index=index, timeframe_minutes=timeframe_minutes, size=20)
                all_results["total_rules_executed"] += 1
                if "error" not in r:
                    hits = r.get("response", {}).get("total_hits", 0)
                    if hits > 0:
                        all_results["total_detections"] += hits
                        all_results["results_by_rule"][rid] = r
            return all_results

        @mcp.tool()
        def validate_rule_for_data(rule_id: str, index: str, sample_size: int = 10) -> dict:
            """
            Validate if a detection rule is applicable to your data.

            This tool analyzes your data to check if it contains the log sources
            and fields that the rule expects. Use this before executing rules
            to understand if they will work with your data.

            Args:
                rule_id: The unique rule identifier
                index: Index pattern to analyze (e.g., "winlogbeat-*")
                sample_size: Number of sample events to analyze (default: 10)

            Returns:
                Dictionary containing:
                - rule_info: Basic rule information
                - compatibility: Whether rule is likely compatible
                - data_analysis: Analysis of your data structure
                - recommendations: Suggestions if not compatible

            Example:
                validate_rule_for_data(
                    rule_id="windows_builtin_win_security_petitpotam_network_share_lucene",
                    index="winlogbeat-*"
                )
            """
            # Get the rule
            rule = self.rule_loader.get_rule(rule_id)

            if not rule:
                return {
                    "error": f"Rule not found: {rule_id}",
                    "suggestion": "Use list_detection_rules() to find available rules",
                }

            # Analyze the rule query to extract expected fields/values
            query = rule.query
            expected_log_sources = []
            expected_event_codes = []
            expected_channels = []

            # Parse common patterns from Lucene queries
            if "winlog.channel:" in query.lower():
                import re

                channels = re.findall(r"winlog\.channel[:\s]+([^\s\)]+)", query, re.IGNORECASE)
                expected_channels.extend(channels)

            if "event.code:" in query.lower():
                import re

                codes = re.findall(r"event\.code[:\s]+(\d+)", query, re.IGNORECASE)
                expected_event_codes.extend(codes)

            if "EventLog:" in query:
                import re

                logs = re.findall(r"EventLog[:\s]+([^\s\)]+)", query, re.IGNORECASE)
                expected_log_sources.extend(logs)

            # Sample data from the index to check compatibility
            try:
                sample_result = self.search_client.search_with_lucene(index=index, lucene_query="*", size=sample_size)

                data_channels = set()
                data_event_codes = set()
                data_providers = set()

                events = sample_result.get("response", {}).get("events", [])
                if not events:
                    events = sample_result.get("events", [])

                for event in events:
                    source = event.get("_source", {})

                    # Extract winlog channel
                    winlog = source.get("winlog", {})
                    if winlog.get("channel"):
                        data_channels.add(winlog["channel"])

                    # Extract event code
                    event_data = source.get("event", {})
                    if event_data.get("code"):
                        data_event_codes.add(str(event_data["code"]))

                    # Extract provider
                    if event_data.get("provider"):
                        data_providers.add(event_data["provider"])

                # Determine compatibility
                compatibility_issues = []

                if expected_channels:
                    matching_channels = set(expected_channels) & data_channels
                    if not matching_channels:
                        compatibility_issues.append(
                            {
                                "issue": "Channel mismatch",
                                "rule_expects": expected_channels,
                                "data_has": list(data_channels),
                            }
                        )

                if expected_event_codes:
                    matching_codes = set(expected_event_codes) & data_event_codes
                    if not matching_codes:
                        compatibility_issues.append(
                            {
                                "issue": "Event code mismatch",
                                "rule_expects": expected_event_codes,
                                "data_has": list(data_event_codes),
                            }
                        )

                if expected_log_sources:
                    # Check if any expected log source is in data providers
                    if not any(ls.lower() in str(data_providers).lower() for ls in expected_log_sources):
                        compatibility_issues.append(
                            {
                                "issue": "Log source mismatch",
                                "rule_expects": expected_log_sources,
                                "data_providers": list(data_providers),
                            }
                        )

                # Field-population check: a rule that FILTERS on an unpopulated field can never
                # match, even when the channel/event-code look right (e.g. a feed that keeps the
                # command line in `message`, so winlog.event_data.CommandLine is 0/N populated).
                # Extract the dotted field names the rule queries and confirm at least one is
                # actually populated in the index.
                import re as _re

                rule_fields = set(_re.findall(r"([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\s*:", query))
                # Also the common single-token full-text field rules grep on.
                if _re.search(r"\bmessage\s*:", query):
                    rule_fields.add("message")
                rule_fields = sorted(rule_fields)[:8]
                unpopulated_fields = []
                populated_any = False
                for field in rule_fields:
                    try:
                        cnt = self.search_client.search_with_lucene(
                            index=index, lucene_query=f"_exists_:{field}", size=1
                        )
                        total = cnt.get("response", {}).get("total_hits", cnt.get("total_hits", 0)) or 0
                        if total > 0:
                            populated_any = True
                        else:
                            unpopulated_fields.append(field)
                    except Exception:
                        # A field-check failure shouldn't fail the whole validation.
                        pass
                if rule_fields and not populated_any:
                    compatibility_issues.append(
                        {
                            "issue": "Required fields unpopulated",
                            "rule_queries_fields": rule_fields,
                            "note": (
                                "None of the fields this rule filters on are populated in this "
                                "index — the rule cannot match here (structured fields may be "
                                "empty; check whether the data lives in `message`)."
                            ),
                        }
                    )

                is_compatible = len(compatibility_issues) == 0

                return {
                    "rule_info": {
                        "rule_id": rule.rule_id,
                        "name": rule.display_name,
                        "platform": rule.platform,
                        "log_source": rule.log_source,
                        "type": rule.rule_type,
                    },
                    "compatibility": {
                        "likely_compatible": is_compatible,
                        "issues": compatibility_issues if compatibility_issues else None,
                    },
                    "data_analysis": {
                        "sample_size": len(events),
                        "channels_found": list(data_channels),
                        "event_codes_found": list(data_event_codes),
                        "providers_found": list(data_providers),
                        "unpopulated_rule_fields": unpopulated_fields or None,
                    },
                    "rule_requirements": {
                        "expected_channels": expected_channels if expected_channels else None,
                        "expected_event_codes": expected_event_codes if expected_event_codes else None,
                        "expected_log_sources": expected_log_sources if expected_log_sources else None,
                    },
                    "recommendations": [
                        "Ensure your data contains the required event types",
                        "Check if the log source matches your ingestion pipeline",
                        f"For this rule, you may need: {rule.log_source} logs",
                    ]
                    if not is_compatible
                    else ["Rule appears compatible with your data"],
                }

            except Exception as e:
                return {
                    "error": f"Failed to analyze data: {str(e)}",
                    "rule_info": {"rule_id": rule.rule_id, "name": rule.display_name, "log_source": rule.log_source},
                }

        @mcp.tool()
        def suggest_rules_for_data(
            index: str,
            sample_size: int = 100,
            max_rules_per_source: int = 25,
            timeframe_minutes: int | None = None,
            test_rules: bool = True,
        ) -> dict:
            """
            Find the detection rules that fire on your data.

            Counts the event types in the index (Sysmon event ids map to their rule categories:
            process creation, registry, DNS, network, ...), takes every rule of those categories,
            and test-runs them (count only, 50 to a request, inside a time budget, stopping when
            Elasticsearch is under memory pressure). Rules that fire come first, with their hit
            counts; then untested candidates, ranked by the programs they name that ran here.

            Args:
                index: Index pattern to analyze (e.g., "winlogbeat-*")
                sample_size: Number of events to sample for the platform (default: 100)
                max_rules_per_source: Max untested candidates per category (default: 25)
                timeframe_minutes: Test-run the rules on this window (e.g. 1440 for 24 hours);
                    None = the whole index
                test_rules: False skips the test run (ranked suggestions only)

            Returns:
                Dictionary containing:
                - data_profile: Summary of your data characteristics
                - suggested_rules: rules that fired (with "hits"), then untested candidates
                - rules_tested: how many were test-run, how many fired, and why it stopped early
                - coverage: MITRE ATT&CK tactics covered by suggested rules

            Example:
                suggest_rules_for_data(index="winlogbeat-*")
            """
            try:
                # Sample data to understand its structure. Use a COMPACT _source projection
                # (only the fields we profile on) — fetching full docs via search_with_lucene
                # overflowed the response-size cap (e.g. 100 winlogbeat docs ~ 390KB > 32KB),
                # returning 0 usable events so EVERY field profiled as "unknown".
                profile_fields = [
                    "host.os.type",
                    "host.os.family",
                    "host.os.platform",
                    "agent.type",
                    "winlog.channel",
                    "event.code",
                    "event.provider",
                    "event.module",
                ]
                sample_body = {"size": sample_size, "query": {"match_all": {}}, "_source": profile_fields}
                # Whole-index counts of the event types and the programs that ran (the first
                # documents of an index are no cross-section of it): see rule_suggestion.
                mapper = getattr(self.search_client, "field_mapper", None)
                try:
                    aggs = profile_aggs(mapper.get_searchable_fields(index)) if mapper else {}
                except Exception:  # noqa: BLE001 - the sample alone still profiles the data
                    aggs = {}
                if aggs:
                    sample_body["aggs"] = aggs
                try:
                    sample_result = self.search_client.search_documents(index=index, body=sample_body, raw=True)
                except Exception as first:
                    if not aggs or _distress(str(first)):
                        raise
                    sample_body.pop("aggs")
                    sample_result = self.search_client.search_documents(index=index, body=sample_body, raw=True)

                events = (sample_result.get("hits") or {}).get("hits", [])
                if not events:
                    return {
                        "error": "No data found in the specified index",
                        "suggestion": "Check if the index pattern is correct",
                    }

                # Analyze data characteristics
                channels = {}
                event_codes = {}
                providers = {}
                modules = {}
                agent_types = {}
                platforms = set()

                for event in events:
                    source = event.get("_source", {})

                    # Read nested OR flat-dotted (see _field) so raw-EVTX corpora profile correctly.
                    channel = _field(source, "winlog.channel") or "unknown"
                    channels[channel] = channels.get(channel, 0) + 1

                    code = str(_field(source, "event.code") or "unknown")
                    event_codes[code] = event_codes.get(code, 0) + 1

                    provider = _field(source, "event.provider") or "unknown"
                    providers[provider] = providers.get(provider, 0) + 1

                    # Linux ECS profiling: event.module (auditd) + agent.type (auditbeat) are the
                    # discriminators auditbeat data carries instead of winlog.channel.
                    module = _field(source, "event.module") or "unknown"
                    modules[module] = modules.get(module, 0) + 1

                    agent_type = _field(source, "agent.type") or "unknown"
                    agent_types[agent_type] = agent_types.get(agent_type, 0) + 1

                    # Detect platform (field precedence + fallbacks in _detect_platform_from_source).
                    plat = _detect_platform_from_source(source)
                    if plat:
                        platforms.add(plat)

                # Determine primary platform (values are lowercased; sorted() for determinism)
                platform = "windows" if "windows" in platforms else (sorted(platforms)[0] if platforms else "unknown")

                # Whole-index counts replace the sample's where the aggregations ran
                whole = profile_from_aggs(sample_result.get("aggregations") or {})
                channels = whole.get("channels") or channels
                event_codes = whole.get("event_codes") or event_codes
                providers = whole.get("providers") or providers
                modules = whole.get("modules") or modules
                agent_types = whole.get("agent_types") or agent_types

                # Map the profile (Windows channels/providers AND Linux module/agent.type) to rule
                # log_sources, plus the category of each Sysmon event id the data has
                by_type = extra_log_sources({**whole, "channels": channels})
                sources = set(_suggested_log_sources(channels, providers, modules, agent_types)) | set(by_type)
                suggested_log_sources = sorted(sources, key=lambda s: (-by_type.get(s, 0), s))

                # Per category, the rules that fit the programs that ran here first
                pools = []
                for log_source in suggested_log_sources:
                    pool = self.rule_loader.search_rules(platform=platform, log_source=log_source, limit=100_000)
                    pools.append(one_form_each(rank_rules(pool, whole.get("programs") or set())))
                fits = {base_id(rule.rule_id): ran for pool in pools for rule, ran in pool}

                # Test-run every candidate: the rules that fire on this data come first
                tested = {"hits": {}, "tested": 0, "tested_ids": [], "of": 0, "errors": 0, "stopped": None}
                if test_rules:
                    candidates = testable_forms([rule for pool in pools for rule, _ in pool], self.rule_loader.rules)
                    tested = count_rule_hits(
                        self.search_client, candidates, index, timeframe_minutes, self._es_pressure
                    )
                tried = {base_id(rule_id) for rule_id in tested["tested_ids"]}
                fired = sorted(tested["hits"].items(), key=lambda item: (item[1], item[0]))[:MAX_FIRED]
                fired_rules = [
                    suggestion_entry(self.rule_loader.rules[rid], fits.get(base_id(rid)), hits=n) for rid, n in fired
                ]
                untested = [
                    [suggestion_entry(rule, ran) for rule, ran in pool if base_id(rule.rule_id) not in tried]
                    for pool in pools
                ]
                room = max(MAX_SUGGESTED - len(fired_rules), 0)
                suggested_rules = fired_rules + share_out(untested, max_rules_per_source, total=room)
                all_rules = [rule for pool in pools for rule in pool]

                # Get MITRE coverage
                mitre_coverage = set()
                for rule in suggested_rules:
                    mitre_coverage.update(rule.get("mitre_tactics", []))
                event_types = dict(by_type)

                return {
                    "data_profile": {
                        "total_sampled": len(events),
                        "platform": platform,
                        "channels": dict(sorted(channels.items(), key=lambda x: -x[1])[:10]),
                        "event_codes": dict(sorted(event_codes.items(), key=lambda x: -x[1])[:10]),
                        "providers": dict(sorted(providers.items(), key=lambda x: -x[1])[:10]),
                        "modules": dict(sorted(modules.items(), key=lambda x: -x[1])[:10]),
                    },
                    "event_types": event_types,
                    "suggested_log_sources": list(suggested_log_sources),
                    "suggested_rules": suggested_rules,
                    "rules_tested": {
                        "tested": tested["tested"],
                        "of": tested["of"],
                        "fired": len(tested["hits"]),
                        "listed": len(fired_rules),
                        "fired_not_listed": sorted(set(tested["hits"]) - {r["rule_id"] for r in fired_rules})[
                            :MAX_FIRED_NOT_LISTED
                        ],
                        "errors": tested["errors"],
                        "stopped_early": tested["stopped"],
                        "time_window": f"last {timeframe_minutes} minutes" if timeframe_minutes else "whole index",
                    },
                    "mitre_coverage": list(mitre_coverage),
                    "total_applicable_rules": len(all_rules),
                    "tips": [
                        "Rules with 'hits' fired on this data: run them with execute_multiple_rules (same "
                        "timeframe) for their events and IoCs. Rules tested silent are not listed.",
                        f"Your data appears to be from {platform} systems",
                        f"Found {len(channels)} different log channels",
                        f"Suggested rules cover {len(mitre_coverage)} MITRE ATT&CK tactics",
                    ],
                }

            except Exception as e:
                return {
                    "error": f"Failed to analyze data: {str(e)}",
                    "suggestion": "Check if the index exists and contains data",
                }

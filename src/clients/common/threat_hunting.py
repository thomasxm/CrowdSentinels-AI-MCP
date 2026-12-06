"""Threat Hunting Client for incident response and threat detection."""

import logging

from src.clients.base import SearchClientBase
from src.clients.common.field_mapper import FieldMapper
from src.clients.common.lucene_bounds import query_string_clause
from src.utils import limit_response_size, sanitize_ip_field_wildcards

logger = logging.getLogger(__name__)


def _dig(src: dict, *paths: str):
    """First non-empty value across dotted paths, tolerating nested or flat-dotted keys.

    Lets one summarizer read both Windows (winlog.event_data.*) and ECS/auditbeat
    (process.*, user.name) documents without caring which schema produced the hit.
    """
    for path in paths:
        if not isinstance(src, dict):
            break
        if path in src:
            value = src[path]
        else:
            value = src
            for key in path.split("."):
                value = value.get(key) if isinstance(value, dict) else None
                if value is None:
                    break
        if isinstance(value, list):
            value = " ".join(str(v) for v in value) if value else None
        if value not in (None, ""):
            return value
    return None


def _summarize_process_events(events: list[dict], top: int = 15) -> dict:
    """Aggregate process-creation hits into a compact, schema-agnostic summary.

    Surfaces the signal (top processes / command lines / hosts / users) instead of a
    raw ES-doc dump — the raw envelope (_index/_id/_score/sort) both bloated the
    response and buried the interesting rows past the size cap.
    """
    from collections import Counter

    procs: Counter = Counter()
    cmds: Counter = Counter()
    hosts: Counter = Counter()
    users: Counter = Counter()
    for src in events:
        proc = _dig(src, "process.name", "winlog.event_data.NewProcessName", "process.executable")
        cmd = _dig(src, "process.command_line", "winlog.event_data.CommandLine", "process.args")
        host = _dig(src, "host.name", "host.hostname")
        user = _dig(src, "user.name", "winlog.event_data.TargetUserName")
        if proc:
            procs[str(proc)] += 1
        if cmd:
            cmds[str(cmd)[:200]] += 1
        if host:
            hosts[str(host)] += 1
        if user:
            users[str(user)] += 1

    def fmt(counter: Counter) -> list[dict]:
        return [{"value": value, "count": count} for value, count in counter.most_common(top)]

    return {
        "event_count": len(events),
        "top_processes": fmt(procs),
        "top_command_lines": fmt(cmds),
        "hosts": fmt(hosts),
        "users": fmt(users),
    }


def _slim_process_hit(src: dict) -> dict:
    """Flatten an ES hit to the few fields an analyst reads, dropping the
    _index/_id/_score/sort envelope and the long raw winlog blob that bloat responses."""
    row = {
        "@timestamp": _dig(src, "@timestamp"),
        "host": _dig(src, "host.name", "host.hostname"),
        "user": _dig(src, "user.name", "winlog.event_data.TargetUserName"),
        "process": _dig(src, "process.name", "winlog.event_data.NewProcessName", "process.executable"),
        "command_line": (_dig(src, "process.command_line", "winlog.event_data.CommandLine", "process.args") or "")[
            :200
        ],
    }
    return {k: v for k, v in row.items() if v}


def _summarize_host_timeline(events: list[dict], top: int = 15) -> dict:
    """Compact, schema-agnostic summary of one host's activity.

    A host timeline of 1000+ raw hits hard-truncated past the 32KB cap; this surfaces
    the event-type distribution, time span and processes/users seen instead.
    """
    from collections import Counter

    types: Counter = Counter()
    procs: Counter = Counter()
    users: Counter = Counter()
    timestamps: list[str] = []
    for src in events:
        etype = _dig(src, "event.code", "event.action")
        if etype:
            types[str(etype)] += 1
        proc = _dig(src, "process.name", "winlog.event_data.NewProcessName", "process.executable")
        if proc:
            procs[str(proc)] += 1
        user = _dig(src, "user.name", "winlog.event_data.TargetUserName")
        if user:
            users[str(user)] += 1
        ts = _dig(src, "@timestamp")
        if ts:
            timestamps.append(str(ts))

    def fmt(counter: Counter) -> list[dict]:
        return [{"value": value, "count": count} for value, count in counter.most_common(top)]

    timestamps.sort()
    return {
        "event_count": len(events),
        "time_span": {"first": timestamps[0], "last": timestamps[-1]} if timestamps else {},
        "by_event_type": fmt(types),
        "top_processes": fmt(procs),
        "users": fmt(users),
    }


class ThreatHuntingClient(SearchClientBase):
    """Client for threat hunting operations and incident response."""

    def __init__(self, config: dict, engine_type: str = "elasticsearch"):
        """
        Initialise the threat hunting client.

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

    # Windows Security Event IDs
    WINDOWS_EVENT_IDS = {
        "4624": "Successful Logon",
        "4625": "Failed Logon",
        "4672": "Special Privileges Assigned",
        "4688": "Process Creation",
        "4689": "Process Termination",
        "4697": "Service Installed",
        "4698": "Scheduled Task Created",
        "4699": "Scheduled Task Deleted",
        "4700": "Scheduled Task Enabled",
        "4701": "Scheduled Task Disabled",
        "4702": "Scheduled Task Updated",
        "4720": "User Account Created",
        "4722": "User Account Enabled",
        "4724": "Password Reset Attempt",
        "4725": "User Account Disabled",
        "4726": "User Account Deleted",
        "4732": "User Added to Security Group",
        "4733": "User Removed from Security Group",
        "4738": "User Account Changed",
        "4740": "User Account Locked",
        "4756": "Member Added to Global Security Group",
        "4768": "Kerberos TGT Requested",
        "4769": "Kerberos Service Ticket Requested",
        "4776": "Domain Controller Credential Validation",
        "5140": "Network Share Accessed",
        "5145": "Network Share Object Access",
    }

    # Common attack patterns
    ATTACK_PATTERNS = {
        "brute_force": {
            "description": "Brute force authentication attempts",
            "event_codes": ["4625", "4776"],
            "threshold": 5,
            "timeframe_minutes": 5,
        },
        "privilege_escalation": {
            "description": "Privilege escalation attempts",
            "event_codes": ["4672", "4673", "4674"],
            "indicators": ["SeDebugPrivilege", "SeImpersonatePrivilege"],
        },
        "lateral_movement": {
            "description": "Lateral movement indicators",
            "event_codes": ["4624", "4648", "4672"],
            "logon_types": ["3", "10"],  # Network, Remote Interactive
        },
        "persistence": {"description": "Persistence mechanisms", "event_codes": ["4697", "4698", "4720", "4732"]},
        "suspicious_process": {
            "description": "Suspicious process execution",
            "event_codes": ["4688"],
            "processes": [
                "powershell.exe",
                "cmd.exe",
                "wscript.exe",
                "cscript.exe",
                "mshta.exe",
                "rundll32.exe",
                "regsvr32.exe",
                "certutil.exe",
                "bitsadmin.exe",
            ],
        },
        "encoded_commands": {
            "description": "Encoded PowerShell commands",
            "event_codes": ["4688"],
            "indicators": ["-EncodedCommand", "-enc", "-e ", "frombase64"],
        },
        "credential_access": {
            "description": "Credential dumping attempts",
            "event_codes": ["4688", "4656"],
            "processes": ["lsass.exe", "mimikatz", "procdump"],
        },
        "port_scan": {"description": "Port scanning activity", "threshold": 1000, "timeframe_minutes": 15},
    }

    def hunt_by_timeframe(
        self, index: str, attack_types: list[str], start_time: str, end_time: str | None = None, host: str | None = None
    ) -> dict:
        """
        Hunt for specific attack patterns within a timeframe.

        Args:
            index: Index pattern to search
            attack_types: List of attack types to hunt for
            start_time: Start time (e.g., "now-15m", "2024-01-01T00:00:00")
            end_time: End time (optional, defaults to "now")
            host: Specific host to investigate (optional)

        Returns:
            Dictionary with findings for each attack type
        """
        if end_time is None:
            end_time = "now"

        findings = {
            "search_timeframe": {"start": start_time, "end": end_time},
            "host_filter": host,
            "attack_patterns": {},
        }

        for attack_type in attack_types:
            if attack_type not in self.ATTACK_PATTERNS:
                self.logger.warning(f"Unknown attack type: {attack_type}")
                continue

            pattern = self.ATTACK_PATTERNS[attack_type]
            query = self._build_attack_query(pattern, start_time, end_time, host)

            try:
                result = self.client.search(index=index, body=query)
                # Strip the ES envelope and summarize instead of dumping raw hits: nested
                # under attack_patterns, the raw hits can't be structurally slimmed by
                # limit_response_size, so a busy pattern (575KB seen live) was hard-truncated
                # into an unparseable string. Aggregate + a compact slim sample keep it valid.
                events = [hit.get("_source", hit) for hit in result["hits"]["hits"]]
                findings["attack_patterns"][attack_type] = {
                    "description": pattern["description"],
                    "total_hits": result["hits"]["total"]["value"],
                    "summary": _summarize_process_events(events),
                    "sample_events": [_slim_process_hit(s) for s in events[:10]],
                }
            except Exception as e:
                self.logger.error(f"Failed to hunt for {attack_type}: {e}")
                findings["attack_patterns"][attack_type] = {"error": str(e)}

        # Structural size cap as a backstop (payload is already compact after slimming).
        return limit_response_size(findings)

    def _build_attack_query(self, pattern: dict, start_time: str, end_time: str, host: str | None = None) -> dict:
        """Build Elasticsearch query for attack pattern."""
        must_clauses = []
        should_clauses = []

        # Time range filter
        must_clauses.append({"range": {"@timestamp": {"gte": start_time, "lte": end_time}}})

        # Event code filter
        if "event_codes" in pattern:
            should_clauses.extend([{"term": {"event.code": code}} for code in pattern["event_codes"]])

        # Host filter
        if host:
            must_clauses.append(self._kw_match("host.name", host))

        # Process name filter — match BOTH Windows (winlog.event_data.NewProcessName) and
        # ECS/auditbeat (process.name/executable) fields so the process-based patterns
        # (suspicious_process, credential_access, ...) work on Linux, not just Windows.
        if "processes" in pattern:
            for proc in pattern["processes"]:
                for field in ("winlog.event_data.NewProcessName", "process.name", "process.executable"):
                    should_clauses.append({"wildcard": {field: f"*{proc}*"}})

        # Command-line indicators — Windows CommandLine + ECS/auditbeat process.command_line
        # and process.args (auditbeat stores the invocation in process.args).
        if "indicators" in pattern:
            for indicator in pattern["indicators"]:
                for field in ("winlog.event_data.CommandLine", "process.command_line", "process.args"):
                    should_clauses.append({"wildcard": {field: f"*{indicator}*"}})

        query = {
            "query": {
                "bool": {
                    "must": must_clauses,
                    "should": should_clauses,
                    "minimum_should_match": 1 if should_clauses else 0,
                }
            },
            "size": 100,
            "sort": [{"@timestamp": "desc"}],
        }

        return query

    def analyze_failed_logins(self, index: str, timeframe_minutes: int = 15, threshold: int = 5) -> dict:
        """
        Analyze failed login attempts (potential brute force).

        Args:
            index: Index pattern
            timeframe_minutes: Time window to analyze
            threshold: Minimum failed attempts to report

        Returns:
            Analysis results with suspicious accounts/hosts
        """
        query = {
            "query": {
                "bool": {
                    "must": [
                        {"term": {"event.code": "4625"}},
                        {"range": {"@timestamp": {"gte": f"now-{timeframe_minutes}m"}}},
                    ]
                }
            },
            "size": 0,
            # ECS keyword fields (no .keyword subfield) — aggregating on *.keyword returned
            # EMPTY buckets on winlogbeat/auditbeat. Use the raw ECS keyword field.
            "aggs": {
                "by_user": {
                    "terms": {"field": "user.name", "size": 50, "min_doc_count": threshold},
                    "aggs": {
                        "by_host": {"terms": {"field": "host.name", "size": 10}},
                        "by_source_ip": {"terms": {"field": "source.ip", "size": 10}},
                    },
                },
                "by_host": {"terms": {"field": "host.name", "size": 50, "min_doc_count": threshold}},
            },
        }

        try:
            result = self.client.search(index=index, body=query)
            return limit_response_size(
                {
                    "total_failed_logins": result["hits"]["total"]["value"],
                    "suspicious_users": result["aggregations"]["by_user"]["buckets"][:20],  # Limit buckets
                    "suspicious_hosts": result["aggregations"]["by_host"]["buckets"][:20],
                    "timeframe_minutes": timeframe_minutes,
                    "threshold": threshold,
                }
            )
        except Exception as e:
            self.logger.error(f"Failed to analyze failed logins: {e}")
            raise

    def analyze_process_creation(
        self, index: str, timeframe_minutes: int = 60, process_filter: list[str] | None = None
    ) -> dict:
        """
        Analyze process creation events for suspicious activity.

        Args:
            index: Index pattern
            timeframe_minutes: Time window
            process_filter: List of process names to filter (optional)

        Returns:
            Process creation analysis
        """
        # Match process creation across schemas, not just Windows Security 4688:
        # Sysmon EID 1, and ECS/auditbeat (event.category:process + event.type:start,
        # or an auditd execve action). Hardcoding 4688 made this Linux-blind — it
        # returned 0 on auditbeat even during an active intrusion.
        creation_should = [
            {"term": {"event.code": "4688"}},  # Windows Security
            {"term": {"event.code": "1"}},  # Sysmon process create
            {"bool": {"must": [{"term": {"event.category": "process"}}, {"term": {"event.type": "start"}}]}},  # ECS
            {"term": {"event.action": "executed"}},  # auditd execve
        ]
        must_clauses: list[dict] = [
            {"bool": {"should": creation_should, "minimum_should_match": 1}},
            {"range": {"@timestamp": {"gte": f"now-{timeframe_minutes}m"}}},
        ]

        # Add process filter if provided — match Windows AND ECS process-name fields.
        if process_filter:
            should_clauses = []
            for proc in process_filter:
                for field in ("winlog.event_data.NewProcessName", "process.name", "process.executable"):
                    should_clauses.append({"wildcard": {field: f"*{proc}*"}})
            must_clauses.append({"bool": {"should": should_clauses, "minimum_should_match": 1}})

        query = {
            "query": {"bool": {"must": must_clauses}},
            "size": 100,
            "sort": [{"@timestamp": "desc"}],
            "_source": [
                "@timestamp",
                "host.name",
                "user.name",
                "event.code",
                "event.action",
                "winlog.event_data.NewProcessName",
                "winlog.event_data.CommandLine",
                "winlog.event_data.ParentProcessName",
                "process.name",
                "process.executable",
                "process.args",
                "process.command_line",
                "process.parent.name",
            ],
        }

        try:
            result = self.client.search(index=index, body=query)
            # Strip the ES envelope (_index/_id/_score/sort) and surface an aggregated
            # summary + the documents under "events" so IoC auto-capture (which reads
            # results["events"]) works and the raw dump no longer buries the signal.
            events = [hit.get("_source", hit) for hit in result["hits"]["hits"]]
            return {
                "total_processes": result["hits"]["total"]["value"],
                "timeframe_minutes": timeframe_minutes,
                "summary": _summarize_process_events(events),
                "events": events,
            }
        except Exception as e:
            self.logger.error(f"Failed to analyze process creation: {e}")
            raise

    def hunt_for_ioc(self, index: str, ioc: str, ioc_type: str, timeframe_minutes: int | None = None) -> dict:
        """
        Hunt for a specific Indicator of Compromise (IoC).

        Args:
            index: Index pattern
            ioc: The IoC value (IP, domain, hash, filename, etc.)
            ioc_type: Type of IoC (ip, domain, hash, filename, process, user)
            timeframe_minutes: Optional time window

        Returns:
            IoC hunting results
        """
        # Map IoC type to field names
        field_mapping = {
            "ip": ["source.ip", "destination.ip", "client.ip", "server.ip"],
            "domain": ["dns.question.name", "url.domain", "destination.domain"],
            "hash": ["file.hash.md5", "file.hash.sha1", "file.hash.sha256"],
            "filename": ["file.name", "file.path", "winlog.event_data.TargetFilename"],
            "process": ["process.name", "winlog.event_data.NewProcessName"],
            "user": ["user.name", "winlog.event_data.TargetUserName"],
        }

        fields = field_mapping.get(ioc_type, [])
        if not fields:
            raise ValueError(f"Unknown IoC type: {ioc_type}")

        # Build query
        should_clauses = []
        if ioc_type == "ip":
            # ES `ip`-typed fields (source.ip / destination.ip / ...) REJECT wildcard
            # queries ("Can only use wildcard queries on keyword, text and wildcard
            # fields - not on [source.ip] which is of type [ip]"), which 400'd the whole
            # request. Use exact/CIDR term matching on the ip fields (term supports both
            # a bare IP and CIDR), plus a phrase match on `message` for IPs embedded in
            # log text (e.g. a C2 address inside a command line).
            for field in fields:
                should_clauses.append(self._kw_match(field, ioc))
            should_clauses.append({"match_phrase": {"message": ioc}})
        else:
            for field in fields:
                # Exact match (ECS keyword or text+.keyword) OR substring wildcard.
                should_clauses.append(self._kw_match(field, ioc))
                should_clauses.append({"wildcard": {field: f"*{ioc}*"}})

        must_clauses = [{"bool": {"should": should_clauses, "minimum_should_match": 1}}]

        # Add time filter if specified
        if timeframe_minutes:
            must_clauses.append({"range": {"@timestamp": {"gte": f"now-{timeframe_minutes}m"}}})

        query = {"query": {"bool": {"must": must_clauses}}, "size": 100, "sort": [{"@timestamp": "desc"}]}

        try:
            result = self.client.search(index=index, body=query)
            return {
                "ioc": ioc,
                "ioc_type": ioc_type,
                "total_hits": result["hits"]["total"]["value"],
                "events": result["hits"]["hits"],
            }
        except Exception as e:
            self.logger.error(f"Failed to hunt for IoC: {e}")
            raise

    def get_host_activity_timeline(
        self, index: str, hostname: str, start_time: str, end_time: str | None = None
    ) -> dict:
        """
        Get a timeline of all activity for a specific host.

        Args:
            index: Index pattern
            hostname: Hostname to investigate
            start_time: Start time
            end_time: End time (optional)

        Returns:
            Timeline of events
        """
        if end_time is None:
            end_time = "now"

        query = {
            "query": {
                "bool": {
                    "must": [
                        self._kw_match("host.name", hostname),
                        {"range": {"@timestamp": {"gte": start_time, "lte": end_time}}},
                    ]
                }
            },
            "size": 1000,
            "sort": [{"@timestamp": "asc"}],
            "_source": [
                "@timestamp",
                "event.code",
                "event.action",
                "host.name",
                "host.hostname",
                "user.name",
                "process.name",
                "process.executable",
                "process.args",
                "process.command_line",
                "process.parent.name",
                "winlog.event_data.NewProcessName",
                "winlog.event_data.CommandLine",
                "winlog.event_data.TargetUserName",
            ],
        }

        try:
            result = self.client.search(index=index, body=query)
            # Strip the ES envelope and surface an aggregated summary + the documents
            # under "events" (auto-capture and timeline extraction both read
            # results["events"]) instead of hard-truncating a 1000-hit raw dump.
            events = [hit.get("_source", hit) for hit in result["hits"]["hits"]]
            # The hunt is scoped to one host — guarantee every event carries it so timeline
            # extraction never records host "unknown" (some rows omit host.name).
            for ev in events:
                if isinstance(ev, dict) and not (ev.get("host") or {}).get("name"):
                    ev.setdefault("host", {})["name"] = hostname
            return {
                "hostname": hostname,
                "timeframe": {"start": start_time, "end": end_time},
                "total_events": result["hits"]["total"]["value"],
                "summary": _summarize_host_timeline(events),
                "events": events,
            }
        except Exception as e:
            self.logger.error(f"Failed to get host timeline: {e}")
            raise

    def search_with_lucene(
        self,
        index: str,
        lucene_query: str,
        timeframe_minutes: int | None = None,
        size: int = 100,
        field_substitution: bool = True,
    ) -> dict:
        """
        Execute a Lucene query string search with automatic field substitution.

        Field substitution automatically adapts ECS field names to the actual
        field names in the target index (e.g., process.name -> winlog.event_data.Image).

        Args:
            index: Index pattern
            lucene_query: Lucene query string
            timeframe_minutes: Optional time window
            size: Number of results
            field_substitution: If True, substitute ECS fields with index-specific fields

        Returns:
            Search results with field substitution metadata
        """
        field_substitutions = {}
        unresolved_fields: list[str] = []
        available_fields: set[str] = set()

        # Apply field substitution if enabled
        if field_substitution:
            available_fields = self.field_mapper.get_index_fields(index)
            if available_fields:
                # Apply substitutions to the query; fields the alias table does not know are found in
                # the index's own mapping, and a query none of whose fields exist here is not run
                adapted = self.field_mapper.adapt_lucene(lucene_query, available_fields)
                field_substitutions = adapted["substitutions"]
                if adapted["not_applicable"]:
                    return {
                        "lucene_query": lucene_query,
                        "total_hits": 0,
                        "events": [],
                        "not_applicable": {
                            "missing_fields": adapted["unresolved"],
                            "reason": f"{index} has none of the query's fields and no equivalent: not run",
                        },
                    }
                lucene_query = adapted["query"]
                if adapted["unresolved"]:
                    unresolved_fields = adapted["unresolved"]

        # ip-typed fields reject wildcard terms (e.g. destination.ip:10.*) — rewrite to CIDR so a
        # caller-supplied Lucene query never 400s. Central guard for the search_with_lucene tool
        # AND every rule/internal path that funnels through this method.
        lucene_query = sanitize_ip_field_wildcards(lucene_query)

        searchable = self.field_mapper.get_searchable_fields(index) if available_fields else None
        must_clauses = [query_string_clause(lucene_query, searchable)]  # bare terms: bounded fields

        if timeframe_minutes:
            must_clauses.append({"range": {"@timestamp": {"gte": f"now-{timeframe_minutes}m"}}})

        query = {"query": {"bool": {"must": must_clauses}}, "size": size, "sort": [{"@timestamp": "desc"}]}

        try:
            result = self.client.search(index=index, body=query)

            # Limit size to prevent context overflow
            limited_result = limit_response_size(
                {
                    "lucene_query": lucene_query,
                    "total_hits": result["hits"]["total"]["value"],
                    "events": result["hits"]["hits"],
                }
            )

            if unresolved_fields:
                limited_result["unresolved_fields"] = unresolved_fields
            # Add field substitution metadata
            if field_substitutions:
                limited_result["field_substitutions"] = {
                    "enabled": True,
                    "substitutions": field_substitutions,
                    "count": len(field_substitutions),
                }
            elif field_substitution:
                limited_result["field_substitutions"] = {
                    "enabled": True,
                    "substitutions": {},
                    "count": 0,
                    "note": "No field substitutions needed - fields already match",
                }

            return limited_result
        except Exception as e:
            self.logger.error(f"Lucene search failed: {e}")
            raise

    @staticmethod
    def _kw_match(field: str, value):
        """Exact-match a keyword-typed field ROBUSTLY across index mappings.

        winlogbeat/auditbeat are ECS: host.name / user.name / process.name are mapped as
        `keyword` with NO `.keyword` subfield. Blindly querying `<field>.keyword` therefore
        matched ZERO documents — the deterministic root cause of quick_triage's false "CLEAR",
        an empty get_host_activity_timeline, and 0-result IoC/host hunts. Match whether the
        field is keyword (ECS) OR text with a `.keyword` subfield (classic non-ECS).
        """
        op = "terms" if isinstance(value, list) else "term"
        return {
            "bool": {
                "should": [{op: {field: value}}, {op: {f"{field}.keyword": value}}],
                "minimum_should_match": 1,
            }
        }

    def execute_investigation_prompt(
        self,
        prompt_id: str,
        index: str,
        timeframe_minutes: int | None = 60,
        size: int = 100,
        additional_filters: dict | None = None,
    ) -> dict:
        """
        Execute an investigation prompt query.

        Args:
            prompt_id: Investigation prompt ID
            index: Index pattern to search
            timeframe_minutes: Time window in minutes. Pass None/0 to hunt ALL time (behaviour-
                based, not recent-only) — required to reach historical corpora (e.g. planted
                EVTX samples) whose timestamps fall outside any recent window.
            size: Maximum number of results
            additional_filters: Additional field filters (e.g., {"host.name": "server01"})

        Returns:
            Investigation results with metadata
        """
        from src.clients.common.investigation_prompts import InvestigationPromptsClient

        # Get the prompt
        prompt = InvestigationPromptsClient.get_prompt_by_id(prompt_id)
        if not prompt:
            return {
                "error": f"Prompt not found: {prompt_id}",
                "tip": "Use show_investigation_prompts() to see available prompts",
            }

        # Build the query with filters
        must_clauses = []

        # Add the base query template, with ECS->schema field substitution so a prompt written in
        # ECS (e.g. process.name) ALSO matches non-ECS corpora (e.g. evtx-attack-samples stores
        # process names in winlog.event_data.Image). Safe both ways: on an ECS index those fields
        # are present so substitute_fields_lucene is a no-op; the mapper only rewrites a field when
        # the ECS name is absent AND an alias exists in the index.
        query_text = prompt.query_template
        field_substitutions: dict = {}
        available_fields: set[str] = set()
        try:
            available_fields = self.field_mapper.get_index_fields(index)
            if available_fields:
                field_substitutions = self.field_mapper.get_substitution_report(query_text, available_fields).get(
                    "substitutions", {}
                )
                query_text = self.field_mapper.substitute_fields_lucene(query_text, available_fields)
        except Exception as e:  # field-caps lookup is best-effort; never block the hunt
            self.logger.debug(f"field substitution skipped for {index}: {e}")

        # Safety net: rewrite any ip-field wildcard term (e.g. destination.ip:10.*) to a CIDR
        # mask. ES rejects wildcards on ip-typed fields with a 400, which would otherwise sink
        # the entire prompt (and silently drop a triage stage, e.g. outbound-network/C2 hunting).
        query_text = sanitize_ip_field_wildcards(query_text)

        searchable = self.field_mapper.get_searchable_fields(index) if available_fields else None
        must_clauses.append(query_string_clause(query_text, searchable))

        # Add time range filter — skip entirely when timeframe_minutes is falsy (None/0) so the
        # hunt is behaviour-based across ALL time (reaches historical/out-of-window corpora).
        if timeframe_minutes:
            must_clauses.append({"range": {"@timestamp": {"gte": f"now-{timeframe_minutes}m"}}})

        # Add additional filters (robust to ECS keyword vs text+.keyword — see _kw_match).
        if additional_filters:
            for field, value in additional_filters.items():
                must_clauses.append(self._kw_match(field, value))

        query = {"query": {"bool": {"must": must_clauses}}, "size": size, "sort": [{"@timestamp": "desc"}]}

        try:
            result = self.client.search(index=index, body=query)

            return {
                "prompt_id": prompt.id,
                "platform": prompt.platform.upper(),
                "priority": prompt.priority,
                "question": prompt.question,
                "description": prompt.description,
                "total_hits": result["hits"]["total"]["value"],
                "events": result["hits"]["hits"],
                "focus_areas": prompt.focus_areas,
                "mitre_tactics": prompt.mitre_tactics,
                "timeframe_minutes": timeframe_minutes,
                "field_substitutions": field_substitutions,
            }
        except Exception as e:
            self.logger.error(f"Investigation prompt execution failed: {e}")
            return {"error": f"Execution failed: {str(e)}", "prompt_id": prompt_id}

"""Cross-correlation tools bridging SIEM and endpoint data.

These tools orchestrate between CrowdSentinel's Elasticsearch hunting tools
and Velociraptor's endpoint forensic tools to correlate IoCs across sources.
"""

import logging
import re
from typing import Any

from fastmcp import FastMCP

from src.storage.auto_capture import auto_capture_velociraptor_results, get_client
from src.storage.models import IoCType, SourceType

logger = logging.getLogger(__name__)

# Only allow safe characters for IoC values injected into VQL regex params
_SAFE_IOC_RE = re.compile(r"^[\w.\-:/\\@]+$")


def _sanitize_ioc_for_vql(value: str) -> str:
    """Sanitize an IoC value for safe use in a VQL regex parameter.

    Returns the value if safe, raises ValueError otherwise.
    """
    if not _SAFE_IOC_RE.match(value):
        raise ValueError(f"IoC value contains unsafe characters for VQL: {value!r}")
    return re.escape(value)


class CrossCorrelationTools:
    """MCP tools for cross-correlating SIEM and endpoint forensic data."""

    def __init__(self, search_client=None):
        """
        Args:
            search_client: Optional SearchClient. When provided,
                endpoint_to_siem_pivot(auto_search=True) searches Elastic for the
                endpoint-origin IoCs and persists the matches (the endpoint->Elastic
                leg). Defaults to None to keep the existing no-arg instantiation working.
        """
        self.logger = logger
        self._vr_client = None
        self.search_client = search_client
        # Registration gating (set by the server). The timeline/correlation tools
        # are VR-free — they read investigation.timeline, which ES/osquery/Chainsaw/
        # Wireshark populate — so they register without Velociraptor. The pivot trio
        # needs the VR client. Defaults register everything for backward compat.
        self.include_vr_tools = True
        self.include_timeline_tools = True

    def _get_vr_client(self):
        """Lazily get the Velociraptor client."""
        if self._vr_client is not None:
            return self._vr_client

        import os

        config_path = os.environ.get("VELOCIRAPTOR_API_CONFIG")
        if not config_path:
            raise RuntimeError("VELOCIRAPTOR_API_CONFIG not set — cross-correlation unavailable")

        from src.clients.velociraptor_client import VelociraptorClient

        self._vr_client = VelociraptorClient(config_path)
        return self._vr_client

    def register_tools(self, mcp: FastMCP):
        if getattr(self, "include_vr_tools", True):
            self._register_vr_tools(mcp)
        if getattr(self, "include_timeline_tools", True):
            self._register_timeline_tools(mcp)

    def _register_vr_tools(self, mcp: FastMCP):
        """Pivot tools requiring a live Velociraptor client (VR-gated)."""
        tools_instance = self

        @mcp.tool()
        async def correlate_siem_with_endpoint(
            client_id: str,
            investigation_id: str | None = None,
            os_type: str = "windows",
        ) -> dict:
            """
            Cross-correlate SIEM IoCs with live endpoint data via Velociraptor.

            Takes IoCs from the active investigation (processes, IPs, services,
            hashes, scheduled tasks, users) and runs matching Velociraptor queries
            to validate whether those indicators are present on the target endpoint.

            Args:
                client_id: Velociraptor client ID of the endpoint to check.
                investigation_id: Investigation to pull IoCs from (uses active if None).
                os_type: Endpoint OS — 'windows' or 'linux'. On 'linux' only the
                    process and user checks run (OS-appropriate artefacts/params);
                    hash, scheduled-task, service and IP checks are Windows-only.

            Returns:
                Correlation results showing which SIEM IoCs were confirmed on the endpoint.
            """
            state_client = get_client()
            investigation = state_client._get_investigation(investigation_id)
            if not investigation:
                return {"error": "No active investigation. Use create_investigation() first."}

            vr_client = tools_instance._get_vr_client()
            iocs = investigation.iocs.iocs
            if not iocs:
                return {"error": "No IoCs in investigation to correlate."}

            is_linux = os_type.lower() == "linux"
            proc_artefact = "Linux.Sys.Pslist" if is_linux else "Windows.System.Pslist"
            users_artefact = "Linux.Sys.Users" if is_linux else "Windows.Sys.Users"

            correlations: list[dict[str, Any]] = []
            errors: list[str] = []
            checked = {
                "processes": 0,
                "ips": 0,
                "services": 0,
                "hashes": 0,
                "scheduled_tasks": 0,
                "users": 0,
            }

            process_iocs = [ioc for ioc in iocs if ioc.type == IoCType.PROCESS]
            ip_iocs = [ioc for ioc in iocs if ioc.type == IoCType.IP]
            service_iocs = [ioc for ioc in iocs if ioc.type == IoCType.SERVICE]
            hash_iocs = [ioc for ioc in iocs if ioc.type == IoCType.HASH]
            task_iocs = [ioc for ioc in iocs if ioc.type == IoCType.SCHEDULED_TASK]
            user_iocs = [ioc for ioc in iocs if ioc.type == IoCType.USER]

            # Check suspicious processes. ONE pslist collection, then filter all process IoCs
            # client-side (mirrors the services/tasks/users checks below). Previously this ran a
            # FULL pslist collection PER IoC (up to 20); combined with the per-hash Amcache loop
            # that drove correlate to ~10 minutes on an IoC-heavy case.
            if process_iocs:
                try:
                    proc_results = await vr_client.collect_realtime(
                        client_id, proc_artefact, "", "Pid,Name,Exe,CommandLine,Username"
                    )
                    for ioc in process_iocs[:20]:
                        checked["processes"] += 1
                        matching = [r for r in proc_results if ioc.value.lower() in str(r).lower()]
                        if matching:
                            correlations.append(
                                {
                                    "ioc_type": "process",
                                    "ioc_value": ioc.value,
                                    "confirmed": True,
                                    "endpoint_matches": len(matching),
                                    "details": matching[:5],
                                    "pyramid_priority": ioc.pyramid_priority,
                                }
                            )
                except RuntimeError as e:
                    errors.append(f"gRPC error checking processes: {e}")
                    logger.error("gRPC error checking processes: %s", e)

            # Check suspicious IPs (Windows artefact; Windows-only). ONE netstat collection,
            # then filter all IP IoCs client-side (was one full netstat collection per IoC).
            if not is_linux and ip_iocs:
                try:
                    net_results = await vr_client.collect_realtime(
                        client_id,
                        "Windows.Network.NetstatEnriched/Netstat",
                        "",
                        "Pid,Name,Status,Raddr,Rport,Laddr,Lport",
                    )
                    for ioc in ip_iocs[:20]:
                        checked["ips"] += 1
                        matching = [r for r in net_results if ioc.value.lower() in str(r).lower()]
                        if matching:
                            correlations.append(
                                {
                                    "ioc_type": "ip",
                                    "ioc_value": ioc.value,
                                    "confirmed": True,
                                    "endpoint_matches": len(matching),
                                    "details": matching[:5],
                                    "pyramid_priority": ioc.pyramid_priority,
                                }
                            )
                except RuntimeError as e:
                    errors.append(f"gRPC error checking IPs: {e}")
                    logger.error("gRPC error checking IPs: %s", e)

            # Check suspicious services (Windows artefact; Windows-only). One collection,
            # then filter all service IoCs client-side against it (no per-IoC re-collect).
            if not is_linux and service_iocs:
                try:
                    svc_results = await vr_client.collect_realtime(
                        client_id,
                        "Windows.System.Services",
                        "",
                        "DisplayName,AbsoluteExePath,UserAccount,HashServiceExe",
                    )
                    for ioc in service_iocs[:10]:
                        checked["services"] += 1
                        matching = [r for r in svc_results if ioc.value.lower() in str(r).lower()]
                        if matching:
                            correlations.append(
                                {
                                    "ioc_type": "service",
                                    "ioc_value": ioc.value,
                                    "confirmed": True,
                                    "endpoint_matches": len(matching),
                                    "details": matching[:5],
                                    "pyramid_priority": ioc.pyramid_priority,
                                }
                            )
                except RuntimeError as e:
                    errors.append(f"gRPC error checking services: {e}")
                    logger.error("gRPC error checking services: %s", e)

            # Check file hashes against Amcache (execution evidence). ONE Amcache collection,
            # then filter all hash IoCs client-side. Previously this ran a full Amcache parse
            # PER hash (up to 20); Amcache parsing is expensive, so it was the dominant cost of
            # the ~10-minute correlate on an IoC-heavy case. Windows-only; skipped on Linux.
            if not is_linux and hash_iocs:
                try:
                    amcache_results = await vr_client.collect_realtime(
                        client_id,
                        "Windows.Detection.Amcache",
                        "",
                        # Amcache emits EntryName/EntryPath/SHA1 (v0.76.6 artefact definition).
                        "EntryName,EntryPath,SHA1",
                    )
                    for ioc in hash_iocs[:20]:
                        checked["hashes"] += 1
                        matching = [r for r in amcache_results if ioc.value.lower() in str(r).lower()]
                        if matching:
                            correlations.append(
                                {
                                    "ioc_type": "hash",
                                    "ioc_value": ioc.value,
                                    "confirmed": True,
                                    "endpoint_matches": len(matching),
                                    "details": matching[:5],
                                    "pyramid_priority": ioc.pyramid_priority,
                                }
                            )
                except RuntimeError as e:
                    errors.append(f"gRPC error checking hashes: {e}")
                    logger.error("gRPC error checking hashes: %s", e)

            # Check scheduled tasks (Windows-only). One collection, filter all task IoCs
            # client-side by name against it (Analysis source: OSPath holds the task path).
            if not is_linux and task_iocs:
                try:
                    # collect_client collects by BASE artifact name; the named source is
                    # selected via result_scope ("/Analysis") — NOT by suffixing the artifact
                    # (that would collect a non-existent artifact and confirm nothing).
                    task_results = await vr_client.collect_realtime(
                        client_id,
                        "Windows.System.TaskScheduler",
                        "",
                        "OSPath,Command,Arguments,Mtime",
                        "/Analysis",
                    )
                    for ioc in task_iocs[:10]:
                        checked["scheduled_tasks"] += 1
                        matching = [r for r in task_results if ioc.value.lower() in str(r).lower()]
                        if matching:
                            correlations.append(
                                {
                                    "ioc_type": "scheduled_task",
                                    "ioc_value": ioc.value,
                                    "confirmed": True,
                                    "endpoint_matches": len(matching),
                                    "details": matching[:5],
                                    "pyramid_priority": ioc.pyramid_priority,
                                }
                            )
                except RuntimeError as e:
                    errors.append(f"gRPC error checking scheduled tasks: {e}")
                    logger.error("gRPC error checking scheduled tasks: %s", e)

            # Check user accounts. One collection, filter all user IoCs client-side. Fields
            # '*' so the login column (Windows 'Name' vs Linux 'User') is always present for
            # the substring match regardless of OS.
            if user_iocs:
                try:
                    user_results = await vr_client.collect_realtime(client_id, users_artefact, "", "*")
                    for ioc in user_iocs[:10]:
                        checked["users"] += 1
                        matching = [r for r in user_results if ioc.value.lower() in str(r).lower()]
                        if matching:
                            correlations.append(
                                {
                                    "ioc_type": "user",
                                    "ioc_value": ioc.value,
                                    "confirmed": True,
                                    "endpoint_matches": len(matching),
                                    "details": matching[:5],
                                    "pyramid_priority": ioc.pyramid_priority,
                                }
                            )
                except RuntimeError as e:
                    errors.append(f"gRPC error checking users: {e}")
                    logger.error("gRPC error checking users: %s", e)

            confirmed = [c for c in correlations if c["confirmed"]]
            result = {
                "investigation_id": investigation.manifest.id,
                "client_id": client_id,
                "total_iocs_checked": sum(checked.values()),
                "checks_by_type": checked,
                "confirmed_on_endpoint": len(confirmed),
                "correlations": correlations,
                "severity": "critical" if len(confirmed) > 5 else "high" if confirmed else "low",
                "recommendation": (
                    "Multiple SIEM IoCs confirmed on endpoint — immediate containment recommended"
                    if len(confirmed) > 5
                    else "IoCs confirmed on endpoint — continue investigation"
                    if confirmed
                    else "No SIEM IoCs confirmed on this endpoint"
                ),
            }
            if errors:
                result["errors"] = errors
            return result

        @mcp.tool()
        async def endpoint_to_siem_pivot(
            client_id: str,
            artifact_type: str = "prefetch",
            search_index: str = "winlogbeat-*",
            timeframe_minutes: int = 1440,
            auto_search: bool = False,
        ) -> dict:
            """
            Collect an endpoint artifact, extract IoCs, then search SIEM for those IoCs across all hosts.

            This is the reverse of correlate_siem_with_endpoint — it starts from
            endpoint forensics and pivots to SIEM to find the same indicators on
            other machines (lateral movement detection). The endpoint-origin IoCs
            are persisted to the ACTIVE investigation (call create_investigation
            first). With auto_search=True (and the server-provided SearchClient),
            it also searches Elastic for each IoC and persists the matches, so a
            hash seen on the endpoint and in the SIEM merges into a single IoC
            carrying both VELOCIRAPTOR and ELASTICSEARCH sources.

            Args:
                client_id: Velociraptor client ID to collect from.
                artifact_type: Type of artifact — 'prefetch', 'netstat', 'services', 'amcache'.
                search_index: Elasticsearch index to search in SIEM.
                timeframe_minutes: How far back to search in SIEM (default: 24 hours).
                auto_search: When True, search Elastic for each extracted IoC and
                    persist matches. Degrades to the next_step hint if no SearchClient
                    is wired (server instantiates with one when Velociraptor is enabled).

            Returns:
                Pivot results showing which endpoint IoCs appear across SIEM data.
            """
            vr_client = tools_instance._get_vr_client()

            artifact_map = {
                "prefetch": ("Windows.Forensics.Prefetch", "Binary,Hash,LastRunTimes,RunCount"),
                "netstat": ("Windows.Network.NetstatEnriched/Netstat", "Raddr,Rport,Name,Path"),
                "services": ("Windows.System.Services", "AbsoluteExePath,HashServiceExe,DisplayName"),
                "amcache": ("Windows.Detection.Amcache", "FullPath,SHA1,Publisher,LastRunTime"),
            }

            if artifact_type not in artifact_map:
                return {"error": f"Unknown artifact_type: {artifact_type}. Use: {list(artifact_map.keys())}"}

            artifact_name, fields = artifact_map[artifact_type]
            endpoint_results = await vr_client.collect_realtime(client_id, artifact_name, "", fields)

            if not endpoint_results:
                return {"error": f"No results from {artifact_type} collection on {client_id}"}

            # Extract pivot-worthy IoCs from endpoint results
            pivot_iocs: list[dict[str, str]] = []
            for result in endpoint_results[:50]:
                if artifact_type == "prefetch":
                    binary = result.get("Binary", "")
                    if binary and not binary.lower().startswith("c:\\windows\\system32"):
                        pivot_iocs.append({"type": "process", "value": binary.split("\\")[-1]})
                elif artifact_type == "netstat":
                    raddr = result.get("Raddr", "")
                    if raddr and raddr not in ("0.0.0.0", "127.0.0.1", "::1", "::", ""):
                        pivot_iocs.append({"type": "ip", "value": raddr})
                elif artifact_type == "amcache":
                    sha1 = result.get("SHA1", "")
                    if sha1:
                        pivot_iocs.append({"type": "hash", "value": sha1})
                elif artifact_type == "services":
                    exe_hash = result.get("HashServiceExe", "")
                    if exe_hash:
                        pivot_iocs.append({"type": "hash", "value": exe_hash})

            # Deduplicate
            seen: set[str] = set()
            unique_iocs: list[dict[str, str]] = []
            for ioc in pivot_iocs:
                key = f"{ioc['type']}:{ioc['value']}"
                if key not in seen:
                    seen.add(key)
                    unique_iocs.append(ioc)

            # Persist the endpoint-origin IoCs (the VELOCIRAPTOR leg) to the active
            # investigation so they exist in the shared store before any auto-search.
            captured = auto_capture_velociraptor_results(
                {"events": endpoint_results, "tool": "endpoint_to_siem_pivot"},
                "endpoint_to_siem_pivot",
                f"endpoint->SIEM pivot ({artifact_type})",
            )

            result = {
                "source_client_id": client_id,
                "artifact_type": artifact_type,
                "endpoint_results_count": len(endpoint_results),
                "pivot_iocs_extracted": len(unique_iocs),
                "pivot_iocs": unique_iocs[:30],
                "search_index": search_index,
                "timeframe_minutes": timeframe_minutes,
                "capture_info": captured.get("capture_info"),
                "next_step": (
                    "Use hunt_for_ioc() with each pivot IoC to search SIEM for lateral movement. "
                    "Focus on IoCs appearing on multiple hosts."
                ),
            }

            # endpoint->Elastic leg: search Elastic for each IoC and persist matches so the
            # two legs merge into one IoC (merge_with dedups by type:value, unions sources).
            if auto_search and tools_instance.search_client is not None:
                state_client = get_client()
                siem_matches: list[dict[str, Any]] = []
                for ioc in unique_iocs[:30]:
                    # hunt_for_ioc raises ValueError for an unknown type AND re-raises
                    # any Elasticsearch/transport error. A single failed search must not
                    # abort the whole pivot (which would discard the endpoint leg already
                    # in `result`) — record it per-IoC and continue (mirrors the sibling
                    # correlate_siem_with_endpoint resilience pattern).
                    try:
                        hunt = tools_instance.search_client.hunt_for_ioc(
                            search_index, ioc["value"], ioc["type"], timeframe_minutes
                        )
                        added = state_client.add_findings(
                            SourceType.ELASTICSEARCH,
                            "endpoint_to_siem_pivot",
                            hunt,
                            f"SIEM pivot {ioc['type']}={ioc['value']}",
                        )
                        siem_matches.append(
                            {
                                "ioc": ioc,
                                "siem_hits": hunt.get("total_hits", 0),
                                "iocs_added": (added or {}).get("iocs_added", 0),
                            }
                        )
                    except Exception as e:  # noqa: BLE001 — surface, don't abort the pivot
                        logger.warning("SIEM search failed for %s=%s: %s", ioc["type"], ioc["value"], e)
                        siem_matches.append({"ioc": ioc, "error": str(e)})
                result["siem_matches"] = siem_matches

            return result

        @mcp.tool()
        async def endpoint_hunt_from_ioc(ioc_value: str, ioc_type: str, client_id: str = "") -> dict:
            """
            Pivot an Elastic IoC into a targeted Velociraptor hunt (Elastic -> endpoint).

            Takes one SIEM IoC and runs the matching Velociraptor artefact on the
            endpoint, capturing any matches to the ACTIVE investigation (call
            create_investigation first).

            Args:
                ioc_value: The IoC value (hash, process name, IP, or file path).
                ioc_type: One of 'hash', 'process', 'ip', 'file_path'.
                client_id: Velociraptor client ID (C.xxxx). Required — a specific
                    endpoint must be named (fleet-wide hunt is not supported here).

            Returns:
                Endpoint matches for the IoC, captured to the active investigation.
            """
            try:
                safe = _sanitize_ioc_for_vql(ioc_value)
            except ValueError as e:
                return {"error": f"Unsafe IoC value: {e}"}
            artefact_map = {
                "hash": ("Windows.Detection.Amcache", f"SHA1Regex='{safe}'", "EntryName,EntryPath,SHA1"),
                "process": ("Windows.System.Pslist", f"ProcessRegex='{safe}'", "Pid,Name,Exe,CommandLine"),
                "ip": ("Windows.Network.NetstatEnriched/Netstat", f"IPRegex='{safe}'", "Laddr,Raddr,Name"),
                "file_path": ("Windows.NTFS.MFT", f"PathRegex='{safe}'", "OSPath,Created,Modified"),
            }
            if ioc_type not in artefact_map:
                return {"error": f"Unsupported ioc_type for endpoint hunt: {ioc_type}. Use: {list(artefact_map)}"}
            artefact, param, fields = artefact_map[ioc_type]
            client = tools_instance._get_vr_client()
            try:
                rows = await client.collect_realtime(client_id, artefact, param, fields)
            except ValueError as e:
                return {
                    "error": (
                        f"Invalid client_id for endpoint hunt: {e}. Provide a specific "
                        f"C.xxxx client_id (fleet-wide hunt is not supported here)."
                    )
                }
            except RuntimeError as e:
                return {"error": f"gRPC error during endpoint hunt: {e}"}
            captured = auto_capture_velociraptor_results(
                {"events": rows, "tool": "endpoint_hunt_from_ioc"},
                "endpoint_hunt_from_ioc",
                f"endpoint hunt {ioc_type}={ioc_value}",
            )
            return {
                "direction": "elastic->endpoint",
                "ioc": {"type": ioc_type, "value": ioc_value},
                "artefact": artefact,
                "endpoint_matches": len(rows),
                "details": rows[:10],
                "capture_info": captured.get("capture_info"),
            }

    def _register_timeline_tools(self, mcp: FastMCP):
        """Timeline/correlation tools that read investigation.timeline only — no VR."""

        @mcp.tool()
        def correlate_by_time(start: str, end: str, investigation_id: str | None = None) -> dict:
            """
            Find co-occurring SIEM + endpoint activity in a time window.

            Reads the investigation's unified timeline (ES + Velociraptor events),
            filters to [start, end], and groups by host/user — flagging groups where
            activity spans more than one source (correlated SIEM<->endpoint behaviour).

            Args:
                start: ISO 8601 window start (e.g. '2026-06-10T09:00:00Z').
                end: ISO 8601 window end.
                investigation_id: Investigation to read (uses active if None).

            Returns:
                Co-occurring activity grouped by host/user, cross-source groups first.
            """
            from datetime import datetime, timezone

            state_client = get_client()
            investigation = state_client._get_investigation(investigation_id)
            if not investigation:
                return {"error": "No active investigation. Use create_investigation() first."}

            def _parse(ts: str):
                try:
                    d = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
                except (ValueError, AttributeError):
                    return None

            start_dt, end_dt = _parse(start), _parse(end)
            if not start_dt or not end_dt:
                return {"error": "Invalid start/end timestamp (use ISO 8601)."}

            groups: dict[tuple[str, str], dict[str, Any]] = {}
            for event in investigation.timeline:
                ts = event.timestamp
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                if not (start_dt <= ts <= end_dt):
                    continue
                key = (event.host or "unknown", event.user or "unknown")
                grp = groups.setdefault(key, {"host": key[0], "user": key[1], "sources": set(), "events": 0})
                src = event.source.value if hasattr(event.source, "value") else str(event.source)
                grp["sources"].add(src)
                grp["events"] += 1

            co_occurring = [
                {
                    "host": g["host"],
                    "user": g["user"],
                    "sources": sorted(g["sources"]),
                    "events": g["events"],
                    "cross_source": len(g["sources"]) > 1,
                }
                for g in groups.values()
            ]
            co_occurring.sort(key=lambda x: (not x["cross_source"], -x["events"]))
            return {
                "investigation_id": investigation.manifest.id,
                "window": {"start": start, "end": end},
                "co_occurring": co_occurring,
            }

        @mcp.tool()
        def build_unified_timeline(investigation_id: str | None = None) -> dict:
            """
            Build a unified chronological timeline merging events from all sources.

            Combines timeline events from Elasticsearch, Velociraptor, Chainsaw,
            and Wireshark into a single chronological view for the investigation.

            Args:
                investigation_id: Investigation to build timeline for (uses active if None).

            Returns:
                Unified timeline with events sorted chronologically and grouped by source.
            """
            state_client = get_client()
            investigation = state_client._get_investigation(investigation_id)
            if not investigation:
                return {"error": "No active investigation. Use create_investigation() first."}

            timeline = investigation.timeline
            if not timeline:
                return {
                    "investigation_id": investigation.manifest.id,
                    "total_events": 0,
                    "message": "No timeline events yet. Run hunting/collection tools first.",
                }

            by_source: dict[str, int] = {}
            by_severity: dict[str, int] = {}
            hosts_seen: set[str] = set()
            users_seen: set[str] = set()
            mitre_seen: set[str] = set()

            events_serialized: list[dict[str, Any]] = []
            for event in timeline:
                source_key = event.source.value if hasattr(event.source, "value") else str(event.source)
                by_source[source_key] = by_source.get(source_key, 0) + 1

                severity_key = event.severity.value if hasattr(event.severity, "value") else str(event.severity)
                by_severity[severity_key] = by_severity.get(severity_key, 0) + 1

                if event.host:
                    hosts_seen.add(event.host)
                if event.user:
                    users_seen.add(event.user)
                if event.mitre_technique:
                    mitre_seen.add(event.mitre_technique)

                events_serialized.append(
                    {
                        "timestamp": event.timestamp.isoformat(),
                        "source": source_key,
                        "tool": event.tool,
                        "event_type": event.event_type,
                        "summary": event.summary,
                        "severity": severity_key,
                        "host": event.host,
                        "user": event.user,
                        "mitre_technique": event.mitre_technique,
                    }
                )

            first_event = timeline[0].timestamp
            last_event = timeline[-1].timestamp
            span_seconds = (last_event - first_event).total_seconds()

            # De-noise (OBS17): benign VR forensic events (velociraptor + info severity)
            # flood the timeline — bulk artefacts like AppCompatCache/TaskScheduler emit
            # hundreds of rows — burying the ES/high-signal chronology (seen live: 212 VR
            # vs 14 ES). Keep EVERY non-benign event and cap the benign VR rows.
            _VR_BENIGN_CAP = 30
            benign_vr = [e for e in events_serialized if e["source"] == "velociraptor" and e["severity"] == "info"]
            signal = [e for e in events_serialized if not (e["source"] == "velociraptor" and e["severity"] == "info")]
            suppressed = max(0, len(benign_vr) - _VR_BENIGN_CAP)
            shown = sorted(signal + benign_vr[:_VR_BENIGN_CAP], key=lambda e: e["timestamp"])

            return {
                "investigation_id": investigation.manifest.id,
                "investigation_name": investigation.manifest.name,
                "total_events": len(timeline),
                "events_shown": len(shown),
                "benign_vr_suppressed": suppressed,
                "time_span": {
                    "first_event": first_event.isoformat(),
                    "last_event": last_event.isoformat(),
                    "duration_seconds": span_seconds,
                    "duration_human": (
                        f"{int(span_seconds // 3600)}h {int((span_seconds % 3600) // 60)}m"
                        if span_seconds > 3600
                        else f"{int(span_seconds // 60)}m {int(span_seconds % 60)}s"
                    ),
                },
                "by_source": by_source,
                "by_severity": by_severity,
                "unique_hosts": list(hosts_seen),
                "unique_users": list(users_seen),
                "mitre_techniques": list(mitre_seen),
                "events": shown,
            }

"""Threat intelligence enrichment and sharing MCP tools.

Provides IoC enrichment via Shodan InternetDB, AbuseIPDB, VirusTotal,
and ThreatFox. MISP integration for IoC sharing (offline JSON export
or live push). Works with or without an active investigation.
"""

import logging
import os
from typing import Any

from fastmcp import FastMCP

from src.clients.common import ti_providers
from src.clients.common.threat_intel import (
    IOC_TYPE_PROVIDERS,
    aggregate_verdicts,
    enrich_single_ioc,
    get_configured_providers,
)
from src.storage.auto_capture import get_client as get_investigation_client
from src.storage.models import IoCSource, IoCType, SourceType

logger = logging.getLogger("crowdsentinel.tools.threat_intel")


class ThreatIntelTools:
    """MCP tools for threat intelligence enrichment."""

    def register_tools(self, mcp: FastMCP):
        """Register threat intelligence MCP tools."""

        @mcp.tool()
        def enrich_iocs(
            investigation_id: str | None = None,
            ioc_types: list[str] | None = None,
            min_priority: int = 2,
            providers: list[str] | None = None,
            max_iocs: int = 20,
            tags: list[str] | None = None,
            source_filter: str | None = None,
        ) -> dict[str, Any]:
            """
            Enrich IoCs from the active investigation with external threat intelligence.

            Queries Shodan InternetDB, VirusTotal, AbuseIPDB and ThreatFox and updates each
            IoC with a verdict (malicious/clean/unknown), confidence score and enrichment
            context. Run it once an investigation has public IPs, domains, URLs or hashes:
            reputation and malware-family context belong in every investigation.

            Shodan InternetDB needs no API key. VirusTotal, AbuseIPDB and ThreatFox need one:
            when a key is missing the result carries `needs_api_keys` and `action_required`.
            Then ask the user for that key, pass it to set_threat_intel_key, and run this again.

            Note: VirusTotal free tier allows 4 requests/minute. Enriching many IoCs
            with VT enabled may take several minutes (15s delay per lookup).

            Args:
                investigation_id: Target investigation (defaults to active)
                ioc_types: Filter by IoC types (e.g. ["ip", "hash"])
                min_priority: Minimum Pyramid of Pain priority (default: 2)
                providers: Specific providers (default: all). Names people use work:
                    "shodan", "virustotal"/"vt", "abuseipdb", "threatfox".
                max_iocs: Maximum IoCs to enrich (default: 50)
                tags: Scope to IoCs carrying ANY of these tags (e.g. ["attacker", "c2"]).
                    Use to target the current hunt's IoCs, not benign live-host noise.
                source_filter: Scope to IoCs captured by this tool (e.g. "threat_hunt_search").

            Returns:
                Enrichment summary with verdicts and provider statistics

            Example:
                enrich_iocs(ioc_types=["ip", "hash"], min_priority=3)
                enrich_iocs(source_filter="threat_hunt_search")  # current hunt only
                enrich_iocs(tags=["attacker"])                    # attacker IoCs only
            """
            return self._enrich_iocs(
                investigation_id, ioc_types, min_priority, providers, max_iocs, tags, source_filter
            )

        @mcp.tool()
        def lookup_ioc(
            ioc_type: str,
            ioc_value: str,
            providers: list[str] | None = None,
        ) -> dict[str, Any]:
            """
            Look up a single IoC across the threat intelligence providers (Shodan InternetDB,
            VirusTotal, AbuseIPDB, ThreatFox).

            Works independently of any investigation — use for ad-hoc lookups. A provider whose
            API key is missing comes back in `needs_api_keys` with `action_required`: ask the user
            for the key, pass it to set_threat_intel_key, and look the IoC up again.

            Args:
                ioc_type: Type of indicator (ip, domain, hash, url)
                ioc_value: The indicator value
                providers: Specific providers (default: all applicable). Names people use work:
                    "shodan", "virustotal"/"vt", "abuseipdb", "threatfox".

            Returns:
                Aggregated verdict with per-provider details

            Example:
                lookup_ioc(ioc_type="ip", ioc_value="1.2.3.4")
                lookup_ioc(ioc_type="hash", ioc_value="abc123...")
            """
            return self._lookup_ioc(ioc_type, ioc_value, providers)

        @mcp.tool()
        def get_enrichment_status() -> dict[str, Any]:
            """
            Check which threat intelligence providers are configured.

            Reports API key status for each provider and recommends
            which keys to set for better coverage.

            Returns:
                Provider configuration status and recommendations
            """
            return self._get_enrichment_status()

        @mcp.tool()
        def set_threat_intel_key(provider: str, api_key: str) -> dict[str, Any]:
            """
            Store a threat-intelligence API key the user has given, and use it at once.

            Call this when the user gives you a key, typically after a lookup returned
            `needs_api_keys`. The key is checked with one real lookup first: a key the provider
            rejects is not stored. It is kept in a private file (mode 600) that CrowdSentinel loads
            at start, and is never echoed back or logged.

            Args:
                provider: "virustotal" (or "vt"), "abuseipdb" or "threatfox". Shodan InternetDB
                    needs no key.
                api_key: The key exactly as the user gave it

            Returns:
                stored (bool), verified (True/False/None when the provider could not be reached),
                check (what the provider said), key_ends_with (last 4 characters)

            Example:
                set_threat_intel_key(provider="virustotal", api_key="<the user's key>")
            """
            return ti_providers.save_key(provider, api_key)

        @mcp.tool()
        def export_to_misp(
            investigation_id: str | None = None,
            min_priority: int = 2,
            push: bool = False,
            tags: list[str] | None = None,
            source_filter: str | None = None,
        ) -> dict[str, Any]:
            """
            Export investigation IoCs as a MISP event.

            Always produces a MISP JSON event (offline, no server needed).
            If push=True and MISP_URL + MISP_API_KEY are configured, also
            pushes the event to the live MISP instance.

            IoCs with an explicit clean verdict (is_malicious=False) are always
            excluded. Use source_filter to scope to the current hunt's IoCs and
            avoid exporting benign live-host enumeration noise (e.g. VR autoruns).

            Args:
                investigation_id: Target investigation (defaults to active)
                min_priority: Minimum Pyramid of Pain priority (default: 2)
                push: Whether to push to a live MISP instance (default: False)
                tags: Additional tags for the MISP event
                source_filter: Only export IoCs captured by this tool (e.g. "threat_hunt_search")

            Returns:
                MISP event dict, optionally with push result

            Example:
                export_to_misp(push=True, tags=["tlp:amber"])
                export_to_misp(source_filter="threat_hunt_search")  # current hunt only
            """
            return self._export_to_misp(investigation_id, min_priority, push, tags, source_filter)

        @mcp.tool()
        def search_misp(
            ioc_value: str,
            ioc_type: str | None = None,
        ) -> dict[str, Any]:
            """
            Search a live MISP instance for a specific IoC.

            Requires MISP_URL and MISP_API_KEY environment variables.
            Returns matching attributes with event context.

            Args:
                ioc_value: The indicator value to search for
                ioc_type: Optional IoC type hint (ip, domain, hash, url)

            Returns:
                List of matching MISP attributes with event metadata

            Example:
                search_misp(ioc_value="203.0.113.42", ioc_type="ip")
            """
            return self._search_misp(ioc_value, ioc_type)

    # ------------------------------------------------------------------
    # Internal implementations
    # ------------------------------------------------------------------

    def _enrich_iocs(
        self,
        investigation_id: str | None,
        ioc_types: list[str] | None,
        min_priority: int,
        providers: list[str] | None,
        max_iocs: int,
        tags: list[str] | None = None,
        source_filter: str | None = None,
    ) -> dict[str, Any]:
        """Enrich IoCs from an investigation."""
        provider_ids, refused = self._resolve(providers)
        if refused:
            return refused
        providers = provider_ids
        client = get_investigation_client()
        investigation = client._get_investigation(investigation_id)
        if not investigation:
            return {"error": "No investigation found. Create one first with create_investigation()."}

        # Filter IoCs
        iocs = investigation.iocs.get_by_priority(max(1, min_priority))
        if ioc_types:
            valid_types = {e.value for e in IoCType}
            type_filter = {t for t in ioc_types if t in valid_types}
            iocs = [i for i in iocs if i.type.value in type_filter]

        # Scope to the current hunt so we don't burn lookups on benign live-host
        # IoCs: by the tool that captured them and/or by tag.
        if source_filter:
            iocs = [i for i in iocs if any(s.tool == source_filter for s in i.sources)]
        if tags:
            tagset = set(tags)
            iocs = [i for i in iocs if tagset & set(i.tags)]

        # Hard cap to prevent runaway enrichment (VT rate limit: 4/min)
        hard_limit = min(max_iocs, 200)
        iocs = iocs[:hard_limit]

        if not iocs:
            return {
                "enriched_count": 0,
                "message": "No IoCs matched the filters",
                "filters": {
                    "ioc_types": ioc_types,
                    "min_priority": min_priority,
                    "tags": tags,
                    "source_filter": source_filter,
                },
            }

        # Enrich each IoC
        enriched_iocs = []
        provider_stats: dict[str, dict[str, int]] = {}
        verdicts_summary = {"malicious": 0, "clean": 0, "suspicious": 0, "unknown": 0}

        for ioc in iocs:
            ioc_type_str = ioc.type.value if isinstance(ioc.type, IoCType) else str(ioc.type)

            results = enrich_single_ioc(ioc_type_str, ioc.value, providers)

            # Track provider stats
            for r in results:
                stats = provider_stats.setdefault(r.provider, {"queried": 0, "found": 0, "errors": 0})
                stats["queried"] += 1
                if r.error:
                    stats["errors"] += 1
                elif r.is_malicious is not None or r.context:
                    stats["found"] += 1

            # Aggregate verdict
            is_malicious, confidence = aggregate_verdicts(results)

            # Update the IoC in the investigation
            ioc.is_malicious = is_malicious
            ioc.confidence = confidence
            for r in results:
                if r.context:
                    ioc.context[r.provider] = r.context
                ioc.tags = list(set(ioc.tags + r.tags))
                ioc.mitre_techniques = list(set(ioc.mitre_techniques + r.mitre_techniques))

            # Add threat_intel source
            has_ti_source = any(s.source_type == SourceType.THREAT_INTEL for s in ioc.sources)
            if not has_ti_source and results:
                ioc.sources.append(
                    IoCSource(
                        tool="threat_intel_enrichment",
                        source_type=SourceType.THREAT_INTEL,
                        investigation_id=investigation.manifest.id,
                        query_context=",".join(r.provider for r in results if not r.error),
                    )
                )

            # Classify verdict
            if is_malicious is True and confidence >= 0.7:
                verdicts_summary["malicious"] += 1
                verdict_label = "malicious"
            elif is_malicious is True:
                verdicts_summary["suspicious"] += 1
                verdict_label = "suspicious"
            elif is_malicious is False:
                verdicts_summary["clean"] += 1
                verdict_label = "clean"
            else:
                verdicts_summary["unknown"] += 1
                verdict_label = "unknown"

            enriched_iocs.append(
                {
                    "type": ioc_type_str,
                    "value": ioc.value,
                    "verdict": verdict_label,
                    "confidence": confidence,
                    "providers": {r.provider: r.context for r in results if not r.error and r.context},
                }
            )

        # Update statistics and save
        investigation.manifest.statistics.total_iocs = investigation.iocs.total_count
        investigation.manifest.update_timestamp()
        client.save_state()

        types_seen = {i["type"] for i in enriched_iocs}
        return self._with_key_requests(
            {
                "investigation_id": investigation.manifest.id,
                "enriched_count": len(enriched_iocs),
                "verdicts": verdicts_summary,
                "provider_stats": provider_stats,
                "enriched_iocs": enriched_iocs,
                "workflow_hint": {
                    "next_step": "export_iocs",
                    "description": "Export enriched IoCs in STIX 2.1 or CSV format for sharing",
                },
            },
            providers,
            types_seen,
        )

    def _lookup_ioc(
        self,
        ioc_type: str,
        ioc_value: str,
        providers: list[str] | None,
    ) -> dict[str, Any]:
        """Look up a single IoC across all providers."""
        provider_ids, refused = self._resolve(providers)
        if refused:
            return refused
        providers = provider_ids
        if ioc_type not in IOC_TYPE_PROVIDERS:
            return {
                "error": f"Unsupported IoC type: {ioc_type}",
                "supported_types": list(IOC_TYPE_PROVIDERS.keys()),
            }

        applicable = IOC_TYPE_PROVIDERS.get(ioc_type, [])
        if not applicable:
            return {
                "ioc": {"type": ioc_type, "value": ioc_value},
                "verdict": "unknown",
                "confidence": 0.0,
                "message": f"No providers support IoC type '{ioc_type}'",
            }

        results = enrich_single_ioc(ioc_type, ioc_value, providers)
        is_malicious, confidence = aggregate_verdicts(results)

        if is_malicious is True and confidence >= 0.7:
            verdict_label = "malicious"
        elif is_malicious is True:
            verdict_label = "suspicious"
        elif is_malicious is False:
            verdict_label = "clean"
        else:
            verdict_label = "unknown"

        return self._with_key_requests(
            {
                "ioc": {"type": ioc_type, "value": ioc_value},
                "verdict": verdict_label,
                "confidence": confidence,
                "details": {
                    r.provider: {
                        "is_malicious": r.is_malicious,
                        "confidence": r.confidence,
                        "context": r.context,
                        "tags": r.tags,
                        "error": r.error,
                    }
                    for r in results
                },
            },
            providers,
            {ioc_type},
        )

    @staticmethod
    def _resolve(providers: list[str] | None) -> tuple[list[str] | None, dict[str, Any] | None]:
        """Provider ids for the names given ("shodan", "VT"...); an error listing the valid names when
        a name matches no provider (it used to filter the lookup down to nothing, in silence)."""
        if not providers:
            return None, None
        ids, unknown = ti_providers.resolve_providers(providers)
        if unknown:
            return None, {
                "error": f"unknown provider name(s): {', '.join(map(str, unknown))}",
                "valid_providers": ti_providers.valid_names(),
            }
        return ids, None

    @staticmethod
    def _with_key_requests(result: dict[str, Any], providers: list[str] | None, ioc_types: set[str]) -> dict[str, Any]:
        """Add `needs_api_keys` + `action_required` for the providers these IoC types use that lack a key."""
        applicable = {p for t in ioc_types for p in IOC_TYPE_PROVIDERS.get(t, [])}
        wanted = [p for p in (providers or ti_providers.PROVIDERS) if p in applicable]
        requests = ti_providers.missing_key_requests(wanted)
        if not requests:
            return result
        names = ", ".join(r["name"] for r in requests)
        return {
            **result,
            "needs_api_keys": requests,
            "action_required": (
                f"Not queried for lack of an API key: {names}. Ask the user for these keys "
                "(each entry in needs_api_keys says where to get a free one), call "
                "set_threat_intel_key(provider, api_key) for each, then run this lookup again."
            ),
        }

    def _get_enrichment_status(self) -> dict[str, Any]:
        """Report provider configuration status."""
        providers = get_configured_providers()
        total_configured = sum(1 for p in providers.values() if p["configured"])

        recommendations = []
        if not providers["virustotal"]["key_set"]:
            recommendations.append(
                "Set VIRUSTOTAL_API_KEY for hash, URL, domain, and IP enrichment "
                "(free: 500 lookups/day — https://www.virustotal.com/gui/join-us)"
            )
        if not providers["abuseipdb"]["key_set"]:
            recommendations.append(
                "Set ABUSEIPDB_API_KEY for IP reputation scoring "
                "(free: 1,000 lookups/day — https://www.abuseipdb.com/account/api)"
            )
        if not providers["threatfox"]["key_set"]:
            recommendations.append(
                "Set THREATFOX_API_KEY for IoC-to-malware-family mapping (free, unlimited — https://auth.abuse.ch/)"
            )

        requests = ti_providers.missing_key_requests(list(ti_providers.PROVIDERS))
        return {
            "providers": providers,
            "needs_api_keys": requests,
            "accepted_names": ti_providers.valid_names(),
            "total_configured": total_configured,
            "total_available": len(providers),
            "misp_configured": bool(os.environ.get("MISP_URL") and os.environ.get("MISP_API_KEY")),
            "recommendations": recommendations if recommendations else ["All providers configured."],
        }

    def _export_to_misp(
        self,
        investigation_id: str | None,
        min_priority: int,
        push: bool,
        tags: list[str] | None,
        source_filter: str | None = None,
    ) -> dict[str, Any]:
        """Export investigation IoCs as a MISP event."""
        from src.clients.common.misp_client import build_misp_event, push_to_misp

        client = get_investigation_client()
        investigation = client._get_investigation(investigation_id)
        if not investigation:
            return {"error": "No investigation found. Create one first with create_investigation()."}

        iocs = investigation.iocs.get_by_priority(max(1, min_priority))
        # Never export IoCs that enrichment explicitly cleared as benign, and (OBS19b)
        # scope to the capturing tool when asked so a MISP event isn't flooded with benign
        # live-host enumeration noise (VR autoruns/shimcache are ~95% benign by volume).
        total_before = len(iocs)
        iocs = [i for i in iocs if getattr(i, "is_malicious", None) is not False]
        if source_filter:
            iocs = [i for i in iocs if any(getattr(s, "tool", None) == source_filter for s in i.sources)]
        excluded = total_before - len(iocs)
        if not iocs:
            return {
                "error": "No IoCs to export after filtering",
                "investigation_id": investigation.manifest.id,
                "excluded_benign_or_out_of_scope": excluded,
            }

        severity = (
            investigation.manifest.severity.value if hasattr(investigation.manifest.severity, "value") else "medium"
        )

        event_dict = build_misp_event(
            investigation_name=investigation.manifest.name,
            investigation_id=investigation.manifest.id,
            iocs=iocs,
            severity=severity,
            tags=tags,
        )

        if isinstance(event_dict, dict) and "error" in event_dict:
            return event_dict

        result: dict[str, Any] = {
            "investigation_id": investigation.manifest.id,
            "total_iocs": len(iocs),
            "excluded_benign_or_out_of_scope": excluded,
            "event": event_dict,
        }

        if push:
            push_result = push_to_misp(event_dict)
            result["push_result"] = push_result
        else:
            result["push_result"] = {
                "pushed": False,
                "reason": "push=False (set push=True to push to live MISP instance)",
            }

        result["workflow_hint"] = {
            "next_step": "generate_investigation_report" if not push else "close_investigation",
            "description": "Generate a final investigation report" if not push else "Close the investigation",
        }

        return result

    def _search_misp(self, ioc_value: str, ioc_type: str | None) -> dict[str, Any]:
        """Search a live MISP instance for an IoC."""
        from src.clients.common.misp_client import search_misp_iocs

        misp_url = os.environ.get("MISP_URL", "")
        if not misp_url:
            return {
                "error": "MISP not configured. Set MISP_URL and MISP_API_KEY environment variables.",
                "searched": False,
            }

        matches = search_misp_iocs(ioc_value, ioc_type)

        return {
            "searched": True,
            "ioc": {"type": ioc_type, "value": ioc_value},
            "matches": matches,
            "total_matches": len(matches),
            "misp_instance": misp_url,
        }

"""Auto-capture helper for integrating investigation state with threat hunting tools.

This module provides automatic IoC extraction and storage for threat hunting
results from Elasticsearch, Chainsaw, and other tools.
"""

import logging
import os
from typing import Any

from src.storage.investigation_state import InvestigationStateClient
from src.storage.models import IoC, IoCSource, IoCType, SourceType

logger = logging.getLogger(__name__)

# Global client instance
_client: InvestigationStateClient | None = None


def get_client() -> InvestigationStateClient:
    """Get or create the investigation state client."""
    global _client
    if _client is None:
        _client = InvestigationStateClient()
    return _client


def auto_capture_elasticsearch_results(
    results: dict[str, Any],
    tool_name: str,
    query_description: str = "",
    extract_timeline: bool = False,
) -> dict[str, Any]:
    """
    Automatically capture IoCs from Elasticsearch results.

    This function should be called after any Elasticsearch threat hunting
    query to automatically extract and store IoCs to the active investigation.

    Args:
        results: Elasticsearch query results
        tool_name: Name of the tool that generated results
        query_description: Description of the query
        extract_timeline: Whether to extract timeline events

    Returns:
        Updated results dict with capture_summary added
    """
    from src.storage import posture_activity

    results = posture_activity.annotate(results)  # behind CROWDSENTINEL_POSTURE_BRIDGE=1: posture's own runs
    client = get_client()

    # Check if there's an active investigation
    if client.active_investigation is None:
        # No active investigation - return results unchanged
        results["capture_info"] = {
            "captured": False,
            "reason": "No active investigation. Use create_investigation() first.",
        }
        return results

    try:
        # Add findings to the active investigation
        summary = client.add_findings(
            source_type=SourceType.ELASTICSEARCH,
            source_tool=tool_name,
            results=results,
            query_description=query_description,
            extract_timeline=extract_timeline,
        )

        # Add capture info to results
        results["capture_info"] = {
            "captured": True,
            "investigation_id": client.active_investigation_id,
            "investigation_name": client.active_investigation.manifest.name,
            "iocs_added": summary.get("iocs_added", 0),
            "timeline_events_added": summary.get("timeline_events_added", 0),
            "total_iocs": client.active_investigation.iocs.total_count,
        }

        logger.info(
            f"Auto-captured {summary.get('iocs_added', 0)} IoCs from {tool_name} "
            f"to investigation {client.active_investigation_id}"
        )

    except Exception as e:
        logger.warning(f"Failed to auto-capture IoCs: {e}")
        results["capture_info"] = {"captured": False, "reason": f"Error: {str(e)}"}

    return results


def auto_capture_chainsaw_results(
    results: dict[str, Any],
    tool_name: str,
    query_description: str = "",
    extract_timeline: bool = True,
) -> dict[str, Any]:
    """
    Automatically capture IoCs from Chainsaw results.

    This function should be called after any Chainsaw threat hunting
    query to automatically extract and store IoCs to the active investigation.

    Args:
        results: Chainsaw query results
        tool_name: Name of the tool that generated results
        query_description: Description of the query
        extract_timeline: Whether to extract timeline events

    Returns:
        Updated results dict with capture_summary added
    """
    client = get_client()

    # Check if there's an active investigation
    if client.active_investigation is None:
        results["capture_info"] = {
            "captured": False,
            "reason": "No active investigation. Use create_investigation() first.",
        }
        return results

    try:
        # Add findings to the active investigation
        summary = client.add_findings(
            source_type=SourceType.CHAINSAW,
            source_tool=tool_name,
            results=results,
            query_description=query_description,
            extract_timeline=extract_timeline,
        )

        # Add capture info to results
        results["capture_info"] = {
            "captured": True,
            "investigation_id": client.active_investigation_id,
            "investigation_name": client.active_investigation.manifest.name,
            "iocs_added": summary.get("iocs_added", 0),
            "timeline_events_added": summary.get("timeline_events_added", 0),
            "total_iocs": client.active_investigation.iocs.total_count,
        }

        logger.info(
            f"Auto-captured {summary.get('iocs_added', 0)} IoCs from {tool_name} "
            f"to investigation {client.active_investigation_id}"
        )

    except Exception as e:
        logger.warning(f"Failed to auto-capture IoCs: {e}")
        results["capture_info"] = {"captured": False, "reason": f"Error: {str(e)}"}

    return results


def auto_capture_wireshark_results(
    results: dict[str, Any],
    tool_name: str,
    query_description: str = "",
) -> dict[str, Any]:
    """
    Automatically capture IoCs from Wireshark/tshark results.

    Args:
        results: Wireshark query results
        tool_name: Name of the tool that generated results
        query_description: Description of the query

    Returns:
        Updated results dict with capture_summary added
    """
    client = get_client()

    # Check if there's an active investigation
    if client.active_investigation is None:
        results["capture_info"] = {
            "captured": False,
            "reason": "No active investigation. Use create_investigation() first.",
        }
        return results

    try:
        # Add findings to the active investigation
        summary = client.add_findings(
            source_type=SourceType.WIRESHARK,
            source_tool=tool_name,
            results=results,
            query_description=query_description,
            extract_timeline=False,
        )

        # Add capture info to results
        results["capture_info"] = {
            "captured": True,
            "investigation_id": client.active_investigation_id,
            "investigation_name": client.active_investigation.manifest.name,
            "iocs_added": summary.get("iocs_added", 0),
            "total_iocs": client.active_investigation.iocs.total_count,
        }

        logger.info(
            f"Auto-captured {summary.get('iocs_added', 0)} IoCs from {tool_name} "
            f"to investigation {client.active_investigation_id}"
        )

    except Exception as e:
        logger.warning(f"Failed to auto-capture IoCs: {e}")
        results["capture_info"] = {"captured": False, "reason": f"Error: {str(e)}"}

    return results


def auto_capture_velociraptor_results(
    results: dict[str, Any],
    tool_name: str,
    query_description: str = "",
    extract_timeline: bool = False,
) -> dict[str, Any]:
    """
    Automatically capture IoCs from Velociraptor artifact collection results.

    This function should be called after any Velociraptor forensic collection
    to automatically extract and store IoCs to the active investigation.

    Args:
        results: Velociraptor collection results
        tool_name: Name of the tool that generated results
        query_description: Description of the query
        extract_timeline: Whether to extract timeline events

    Returns:
        Updated results dict with capture_summary added
    """
    client = get_client()

    # Check if there's an active investigation
    if client.active_investigation is None:
        results["capture_info"] = {
            "captured": False,
            "reason": "No active investigation. Use create_investigation() first.",
        }
        return results

    try:
        # Add findings to the active investigation
        summary = client.add_findings(
            source_type=SourceType.VELOCIRAPTOR,
            source_tool=tool_name,
            results=results,
            query_description=query_description,
            extract_timeline=extract_timeline,
        )

        # Add capture info to results
        results["capture_info"] = {
            "captured": True,
            "investigation_id": client.active_investigation_id,
            "investigation_name": client.active_investigation.manifest.name,
            "iocs_added": summary.get("iocs_added", 0),
            "timeline_events_added": summary.get("timeline_events_added", 0),
            "total_iocs": client.active_investigation.iocs.total_count,
        }

        logger.info(
            f"Auto-captured {summary.get('iocs_added', 0)} IoCs from {tool_name} "
            f"to investigation {client.active_investigation_id}"
        )

    except Exception as e:
        logger.warning(f"Failed to auto-capture Velociraptor IoCs: {e}")
        results["capture_info"] = {"captured": False, "reason": f"Error: {str(e)}"}

    return results


def auto_capture_osquery_results(
    results: dict[str, Any],
    tool_name: str,
    query_description: str = "",
    execution_host: str | None = None,
) -> dict[str, Any]:
    """Capture IoCs from osquery results to the active investigation (SourceType.OSQUERY).

    Mirrors auto_capture_velociraptor_results; writes only to the active investigation
    and returns the results dict with capture_info attached (captured:False when none).

    osquery (osqueryi) runs LOCALLY on the analyst workstation, not on the investigated
    (remote) victim. Auto-capturing its rows into a remote-host investigation floods the
    case with the analyst box's own accounts/processes (a live IR captured ~88 such
    accounts). So auto-capture is GATED: it only proceeds when the local box is confirmed
    to be the investigation target — either the investigation's host matches
    ``execution_host``, or the operator opts in with CROWDSENTINEL_OSQUERY_AUTOCAPTURE=1.
    The full results are still returned to the caller regardless; only the silent
    auto-capture into the IoC store is gated.
    """
    client = get_client()
    if client.active_investigation is None:
        results["capture_info"] = {
            "captured": False,
            "reason": "No active investigation. Use create_investigation() first.",
        }
        return results

    inv_host = getattr(client.active_investigation.manifest, "host", None)
    opt_in = os.getenv("CROWDSENTINEL_OSQUERY_AUTOCAPTURE", "").strip().lower() in ("1", "true", "yes")
    host_match = bool(inv_host) and bool(execution_host) and inv_host.strip().lower() == execution_host.strip().lower()
    if not (opt_in or host_match):
        results["capture_info"] = {
            "captured": False,
            "reason": (
                f"osquery ran on the analyst workstation ({execution_host or 'local-mcp-host'}); "
                f"not auto-capturing into investigation (host={inv_host or 'unset'}) to avoid "
                "polluting the case with local-box accounts/processes. Set "
                "CROWDSENTINEL_OSQUERY_AUTOCAPTURE=1 if this host IS the investigation target, "
                "or add IoCs manually."
            ),
        }
        return results
    try:
        summary = client.add_findings(
            source_type=SourceType.OSQUERY,
            source_tool=tool_name,
            results=results,
            query_description=query_description,
        )
        results["capture_info"] = {
            "captured": True,
            "investigation_id": client.active_investigation_id,
            "investigation_name": client.active_investigation.manifest.name,
            "iocs_added": summary.get("iocs_added", 0),
            "total_iocs": client.active_investigation.iocs.total_count,
        }
        logger.info(f"Auto-captured {summary.get('iocs_added', 0)} IoCs from {tool_name} (osquery)")
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Failed to auto-capture osquery IoCs: {e}")
        results["capture_info"] = {"captured": False, "reason": f"Error: {str(e)}"}
    return results


# threat_hunt_search's aggregation keys don't all equal IoCType values: it emits
# "command_line" but the enum value is "commandline". Without this alias those
# high-signal command-line TTPs silently fall into IoCType.OTHER and lose classification.
_GROUPED_IOC_KEY_ALIASES = {"command_line": "commandline"}


def capture_grouped_iocs(grouped: Any, source_tool: str = "threat_hunt_search") -> int:
    """Persist aggregation-derived IoCs (grouped by type) to the active investigation.

    threat_hunt_search computes ``result["iocs"]`` from ES term aggregations covering
    EVERY matched event — e.g. ``{"user": [{"value": "root"}], "process": [{"value":
    "base64", "count": 48}], ...}``. The simplified ``sample_events`` it returns for the
    32 KB response cap don't carry the structured fields the extractor needs, so
    re-extracting from them yields 0 IoCs (the store stayed empty after every hunt).
    Persisting the pre-computed grouped set fixes that under-capture. Returns the count
    of new IoCs added.
    """
    if not isinstance(grouped, dict):
        return 0
    client = get_client()
    if client.active_investigation is None:
        return 0

    ioc_objs: list[IoC] = []
    for type_str, entries in grouped.items():
        key = str(type_str).lower()
        key = _GROUPED_IOC_KEY_ALIASES.get(key, key)
        try:
            ioc_type = IoCType(key)
        except ValueError:
            ioc_type = IoCType.OTHER
        for entry in entries or []:
            value = entry.get("value") if isinstance(entry, dict) else entry
            if value is None or str(value).strip() == "":
                continue
            priority = entry.get("priority", 3) if isinstance(entry, dict) else 3
            ioc_objs.append(
                IoC(
                    type=ioc_type,
                    value=str(value),
                    pyramid_priority=max(1, min(6, int(priority) if str(priority).isdigit() else 3)),
                    sources=[IoCSource(tool=source_tool, source_type=SourceType.ELASTICSEARCH)],
                )
            )
    if not ioc_objs:
        return 0
    return client.add_iocs(ioc_objs, source=source_tool, source_type=SourceType.ELASTICSEARCH)


def has_active_investigation() -> bool:
    """Check if there's an active investigation."""
    client = get_client()
    return client.active_investigation is not None


def get_active_investigation_summary() -> dict[str, Any] | None:
    """Get summary of the active investigation, if any."""
    client = get_client()
    if client.active_investigation is None:
        return None

    return {
        "id": client.active_investigation_id,
        "name": client.active_investigation.manifest.name,
        "iocs_count": client.active_investigation.iocs.total_count,
        "sources_used": client.active_investigation.manifest.sources_used,
    }

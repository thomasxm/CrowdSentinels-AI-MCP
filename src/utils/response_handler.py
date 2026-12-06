"""
Response handling utilities for MCP tool outputs.
Handles large responses with automatic truncation and summarization.
"""

import json
import logging
from typing import Any

# Root into the crowdsentinel logger tree so "Response size …" warnings pick up
# the standard formatter (ts + level + message) and reach the server's
# configured file + stderr handlers, same as the rest of the codebase.
logger = logging.getLogger("crowdsentinel.response_handler")

# Maximum tokens for MCP responses (conservative estimate: 1 token ≈ 4 characters)
MAX_RESPONSE_TOKENS = 8000  # ~32KB of text
MAX_RESPONSE_CHARS = MAX_RESPONSE_TOKENS * 4

# Maximum number of hits to return in search results
MAX_HITS_DEFAULT = 100
MAX_HITS_ABSOLUTE = 1000


def estimate_tokens(text: str) -> int:
    """Estimate token count for text (rough approximation)."""
    return len(text) // 4


def truncate_text(text: str, max_chars: int) -> str:
    """Truncate text to maximum characters with ellipsis."""
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "\n\n... [TRUNCATED - Response too large]"


def summarize_hits(hits: list[dict], max_hits: int = MAX_HITS_DEFAULT) -> dict:
    """
    Summarize search hits to reduce response size.

    Args:
        hits: List of Elasticsearch hits
        max_hits: Maximum number of hits to include

    Returns:
        Summarized hits with metadata
    """
    total_hits = len(hits)

    if total_hits <= max_hits:
        return {"total_returned": total_hits, "hits": hits, "truncated": False}

    return {
        "total_returned": max_hits,
        "total_available": total_hits,
        "hits": hits[:max_hits],
        "truncated": True,
        "message": f"Response truncated: showing {max_hits} of {total_hits} hits. Use pagination or more specific queries to see more results.",
    }


def summarize_search_response(response: dict, max_hits: int = MAX_HITS_DEFAULT) -> dict:
    """
    Summarize Elasticsearch search response.

    Args:
        response: Raw Elasticsearch search response
        max_hits: Maximum number of hits to return

    Returns:
        Summarized response
    """
    if not isinstance(response, dict):
        return response

    result = {
        "took": response.get("took"),
        "timed_out": response.get("timed_out"),
        "_shards": response.get("_shards"),
        "hits": {},
    }

    # Handle hits
    if "hits" in response:
        hits_data = response["hits"]
        total = hits_data.get("total", {})

        result["hits"]["total"] = total
        result["hits"]["max_score"] = hits_data.get("max_score")

        # Summarize actual hits
        hits_list = hits_data.get("hits", [])
        summarized = summarize_hits(hits_list, max_hits)
        result["hits"].update(summarized)

    # Keep aggregations (usually much smaller)
    if "aggregations" in response:
        result["aggregations"] = response["aggregations"]

    return result


def slim_event(event: dict) -> dict:
    """
    Extract only essential fields from an event for IoC extraction.
    This dramatically reduces event size while preserving huntable data.
    """
    if not isinstance(event, dict):
        return event

    # Only Elasticsearch hits carry a "_source" envelope. Velociraptor / osquery and
    # other tool rows are already flat dicts (e.g. {"EntryPath": ..., "SHA1": ...}) with
    # their OWN field names. The ECS projection below maps by fixed ES field names, so on
    # a non-ES row every field resolves to None and the row collapses to an empty
    # _source — silently destroying forensic data. Preserve such rows verbatim (they are
    # already compact); only ES hits get slimmed.
    if "_source" not in event:
        return event

    # Get source data (handle both wrapped and unwrapped formats)
    source = event.get("_source", event)

    # Essential fields for threat hunting and IoC extraction
    slim = {
        "_index": event.get("_index"),
        "_id": event.get("_id"),
    }

    # Flatten important fields from _source
    essential_fields = {
        # Timestamps
        "@timestamp": source.get("@timestamp"),
        # Event info
        "event.code": source.get("event", {}).get("code"),
        "event.action": source.get("event", {}).get("action"),
        # User info
        "user.name": source.get("user", {}).get("name"),
        "user.domain": source.get("user", {}).get("domain"),
        # Host info
        "host.name": source.get("host", {}).get("name") or source.get("host", {}).get("hostname"),
        "host.ip": source.get("host", {}).get("ip"),
        # Network
        "source.ip": source.get("source", {}).get("ip"),
        "destination.ip": source.get("destination", {}).get("ip"),
        # Process
        "process.name": source.get("process", {}).get("name"),
        "process.command_line": source.get("process", {}).get("command_line"),
        # Winlog specifics
        "winlog.event_id": source.get("winlog", {}).get("event_id"),
        "winlog.computer_name": source.get("winlog", {}).get("computer_name"),
    }

    # Add winlog.event_data fields (these contain valuable IoCs)
    event_data = source.get("winlog", {}).get("event_data", {})
    if event_data:
        for key in [
            "TargetUserName",
            "SubjectUserName",
            "IpAddress",
            "CommandLine",
            "Image",
            "ParentImage",
            "TargetFilename",
            "User",
        ]:
            if key in event_data:
                essential_fields[f"winlog.event_data.{key}"] = event_data[key]

    # Add related fields (ECS format)
    related = source.get("related", {})
    if related:
        essential_fields["related.user"] = related.get("user")
        essential_fields["related.ip"] = related.get("ip")

    # Filter out None values
    slim["_source"] = {k: v for k, v in essential_fields.items() if v is not None}

    return slim


# Velociraptor row keys that are pure bloat/duplication and carry no huntable signal.
# Dropping them keeps every forensic field (Name/CommandLine/Exe/User/IPs/timestamps)
# while cutting row size enough that a normal host's process/connection list fits under
# the response cap instead of being silently truncated away.
_VR_ROW_DROP_KEYS = ("ChildrenTree",)  # exact duplicate of ProcInfo/CallChain
_VR_PROCINFO_DROP_KEYS = ("Times", "MemoryInfo")  # zero-filled cpu/mem sub-dicts


def slim_velociraptor_event(event: dict) -> dict:
    """Drop known-bloat keys from a Velociraptor result row (immutably).

    Removes the ``ChildrenTree`` duplicate, the zero-filled ``Times``/``MemoryInfo``
    sub-dicts inside ``ProcInfo``, and collapses a full ``Hash{MD5,SHA1,SHA256}``
    dict to SHA256 only. Every huntable field (process name, command line, exe,
    user, Laddr/Raddr, timestamps) is preserved, so IoC/timeline extraction is
    unaffected — this ONLY shrinks the payload so fewer rows get truncated away.
    Non-dict input, and rows without any of these keys, are returned unchanged.
    """
    if not isinstance(event, dict):
        return event
    slim: dict = {}
    for key, value in event.items():
        if key in _VR_ROW_DROP_KEYS:
            continue
        if key == "ProcInfo" and isinstance(value, dict):
            slim[key] = {k: v for k, v in value.items() if k not in _VR_PROCINFO_DROP_KEYS}
        elif key == "Hash" and isinstance(value, dict):
            sha = value.get("SHA256") or value.get("SHA-256")
            slim[key] = {"SHA256": sha} if sha else value
        else:
            slim[key] = value
    return slim


def summarize_events_response(response: dict, max_events: int = MAX_HITS_DEFAULT) -> dict:
    """
    Summarize MCP tool response that uses 'events' format.

    Args:
        response: MCP tool response with events
        max_events: Maximum number of events to return

    Returns:
        Summarized response preserving dict structure
    """
    if not isinstance(response, dict):
        return response

    result = {}

    # Copy metadata fields
    for key in ["lucene_query", "total_hits", "query", "index", "timeframe"]:
        if key in response:
            result[key] = response[key]

    # Summarize events
    if "events" in response:
        events = response["events"]
        total = len(events)

        # Slim down each event to essential fields
        slimmed_events = [slim_event(e) for e in events[:max_events]]

        result["events"] = slimmed_events
        result["events_truncated"] = total > max_events
        if total > max_events:
            result["total_events"] = total
            result["message"] = f"Response truncated: showing {max_events} of {total} events"

    # Copy other fields (skip large ones)
    skip_keys = {"events", "hits", "aggregations"}
    for key, value in response.items():
        if key not in result and key not in skip_keys:
            result[key] = value

    return result


# Investigation-report payloads (generate_investigation_report) carry their bulk in the
# `timeline` and `all_iocs` arrays, NOT `hits`/`events`. They therefore missed both
# structured summarizers and fell through to hard string truncation, which cut the JSON
# mid-array (unparseable) and silently dropped the fields that come AFTER `timeline` in
# insertion order — `severity` and `recommendations`. These are preserved verbatim; only
# the bulky arrays are trimmed.
_REPORT_PRESERVE_KEYS = (
    "report_id",
    "generated_at",
    "investigation_context",
    "executive_summary",
    "total_queries_executed",
    "severity",
    "severity_assessment",
    "affected_hosts",
    "affected_users",
    "all_techniques",
    "recommendations",
    "ioc_caps",
    "investigation_id",
)


def is_report_response(response: Any) -> bool:
    """True for a generate_investigation_report payload (has report_id + a timeline array)."""
    return isinstance(response, dict) and "report_id" in response and isinstance(response.get("timeline"), list)


def summarize_report_response(response: dict, max_timeline: int = 25, max_iocs: int = 50) -> dict:
    """Trim an investigation-report dict to fit the size budget WITHOUT breaking JSON.

    Preserves every headline scalar field (executive_summary, severity, recommendations,
    techniques) and caps only the bulky ``timeline`` / ``all_iocs`` arrays, recording what
    was dropped. Keeps the MOST RECENT timeline rows (the tail of a time-sorted timeline is
    the latest activity) and the FIRST all_iocs rows (already prioritized upstream).
    """
    if not isinstance(response, dict):
        return response

    result: dict[str, Any] = {}
    for key in _REPORT_PRESERVE_KEYS:
        if key in response:
            result[key] = response[key]

    timeline = response.get("timeline")
    if isinstance(timeline, list):
        total = len(timeline)
        result["timeline"] = timeline[-max_timeline:] if total > max_timeline else timeline
        result["timeline_truncated"] = total > max_timeline
        if total > max_timeline:
            result["timeline_total"] = total

    iocs = response.get("all_iocs")
    if isinstance(iocs, list):
        total = len(iocs)
        result["all_iocs"] = iocs[:max_iocs] if total > max_iocs else iocs
        result["all_iocs_truncated"] = total > max_iocs
        if total > max_iocs:
            result["all_iocs_total"] = total

    # Carry over any remaining small keys we didn't explicitly preserve or trim.
    handled = set(_REPORT_PRESERVE_KEYS) | {"timeline", "all_iocs"}
    for key, value in response.items():
        if key not in handled and key not in result:
            result[key] = value

    return result


def limit_response_size(response: Any, max_chars: int = MAX_RESPONSE_CHARS) -> dict:
    """
    Limit response size with automatic truncation and summarization.

    Args:
        response: Response object (dict, string, etc.)
        max_chars: Maximum characters allowed

    Returns:
        Size-limited response with metadata
    """
    # Convert to JSON string to check size
    try:
        response_str = json.dumps(response, default=str, indent=2)
        estimated_tokens = estimate_tokens(response_str)

        # If within limits, return as-is
        if len(response_str) <= max_chars:
            return {
                "response": response,
                "metadata": {"size_bytes": len(response_str), "estimated_tokens": estimated_tokens, "truncated": False},
            }

        # Response too large - try to summarize
        logger.warning(f"Response size {len(response_str)} chars exceeds limit {max_chars}")

        # If it's a search response, try intelligent summarization
        if isinstance(response, dict) and "hits" in response:
            summarized = summarize_search_response(response, max_hits=50)
            summarized_str = json.dumps(summarized, default=str, indent=2)

            # Check if summarization was enough
            if len(summarized_str) <= max_chars:
                return {
                    "response": summarized,
                    "metadata": {
                        "size_bytes": len(summarized_str),
                        "estimated_tokens": estimate_tokens(summarized_str),
                        "truncated": True,
                        "original_size_bytes": len(response_str),
                        "message": "Response automatically summarized due to size",
                    },
                }

            # Still too large - truncate further
            response_str = summarized_str

        # Handle MCP tool format with "events" array. Step the event cap down until the
        # payload fits, but ALWAYS keep events STRUCTURED — never fall through to string
        # truncation, which renders the rows unparseable (and was silently destroying
        # large Velociraptor/osquery forensic results).
        elif isinstance(response, dict) and "events" in response:
            total_events = len(response["events"])
            # Try large caps first: a normal host's full process/socket list (100+ rows)
            # should come back WHOLE once rows are slimmed, instead of being clamped to 50
            # and hiding attacker rows in the dropped tail. Steps stay fine-grained so a
            # genuinely huge host still lands just under the size limit.
            for cap in (500, 300, 200, 150, 100, 75, 50, 25, 10, 5, 2, 1):
                summarized = summarize_events_response(response, max_events=cap)
                summarized_str = json.dumps(summarized, default=str, indent=2)
                if len(summarized_str) <= max_chars or cap == 1:
                    return {
                        "response": summarized,
                        "metadata": {
                            "size_bytes": len(summarized_str),
                            "estimated_tokens": estimate_tokens(summarized_str),
                            "truncated": cap < total_events,
                            "original_size_bytes": len(response_str),
                            "events_returned": min(cap, total_events),
                            "total_events": total_events,
                            "message": (
                                f"Response summarized to {min(cap, total_events)} of {total_events} events "
                                f"due to size — narrow Fields or paginate for the rest"
                            ),
                        },
                    }

        # Handle ES|QL tabular results (columns + results/values rows). These match neither
        # the "hits" nor "events" branch, so without this they fell through to string
        # truncation — a JSON blob cut mid-array, unparseable. Drop rows while keeping the
        # columns and structure intact, same idea as the events branch.
        elif (
            isinstance(response, dict)
            and "columns" in response
            and (isinstance(response.get("results"), list) or isinstance(response.get("values"), list))
        ):
            rows_key = "results" if isinstance(response.get("results"), list) else "values"
            total_rows = len(response[rows_key])
            for cap in (100, 50, 25, 10, 5, 2, 1):
                trimmed = {**response, rows_key: response[rows_key][:cap]}
                trimmed_str = json.dumps(trimmed, default=str, indent=2)
                if len(trimmed_str) <= max_chars or cap == 1:
                    return {
                        "response": trimmed,
                        "metadata": {
                            "size_bytes": len(trimmed_str),
                            "estimated_tokens": estimate_tokens(trimmed_str),
                            "truncated": cap < total_rows,
                            "original_size_bytes": len(response_str),
                            "rows_returned": min(cap, total_rows),
                            "total_rows": total_rows,
                            "message": (
                                f"ES|QL result trimmed to {min(cap, total_rows)} of {total_rows} rows "
                                f"due to size — add LIMIT / narrow columns, or use lean=True"
                            ),
                        },
                    }

        # Lean ES|QL results ({hits_count, summary, sample_results}) — the row dicts echo
        # EVERY ECS field, mostly null, so a few rows blow past the cap and hit string
        # truncation. Drop the null fields (pure bloat) and trim rows, keeping it a
        # parseable dict.
        elif isinstance(response, dict) and isinstance(response.get("sample_results"), list):
            slim_rows = [
                {k: v for k, v in row.items() if v is not None}
                for row in response["sample_results"]
                if isinstance(row, dict)
            ]
            total_rows = len(response["sample_results"])
            for cap in (50, 25, 10, 5, 2, 1):
                trimmed = {**response, "sample_results": slim_rows[:cap]}
                trimmed_str = json.dumps(trimmed, default=str, indent=2)
                if len(trimmed_str) <= max_chars or cap == 1:
                    return {
                        "response": trimmed,
                        "metadata": {
                            "size_bytes": len(trimmed_str),
                            "estimated_tokens": estimate_tokens(trimmed_str),
                            "truncated": cap < total_rows,
                            "original_size_bytes": len(response_str),
                            "rows_returned": min(cap, total_rows),
                            "total_rows": total_rows,
                            "message": (
                                f"Lean ES|QL result: null fields dropped and rows trimmed to "
                                f"{min(cap, total_rows)} of {total_rows} — narrow with KEEP or add LIMIT"
                            ),
                        },
                    }

        # Investigation-report payloads: trim `timeline`/`all_iocs` while keeping the
        # payload STRUCTURED and the headline fields (executive_summary, severity,
        # recommendations) intact — never fall through to string truncation, which cut
        # the JSON mid-array and silently dropped severity/recommendations.
        elif is_report_response(response):
            for tl_cap, ioc_cap in ((25, 50), (15, 40), (10, 25), (5, 15), (2, 10)):
                summarized = summarize_report_response(response, max_timeline=tl_cap, max_iocs=ioc_cap)
                summarized_str = json.dumps(summarized, default=str, indent=2)
                if len(summarized_str) <= max_chars or (tl_cap, ioc_cap) == (2, 10):
                    return {
                        "response": summarized,
                        "metadata": {
                            "size_bytes": len(summarized_str),
                            "estimated_tokens": estimate_tokens(summarized_str),
                            "truncated": True,
                            "original_size_bytes": len(response_str),
                            "message": (
                                "Report timeline/IoCs trimmed to fit the size limit; "
                                "executive summary, severity and recommendations preserved"
                            ),
                        },
                    }

        # Last resort: hard truncate
        truncated = truncate_text(response_str, max_chars)

        return {
            "response": truncated,
            "metadata": {
                "size_bytes": len(truncated),
                "estimated_tokens": estimate_tokens(truncated),
                "truncated": True,
                "original_size_bytes": len(response_str),
                "message": "Response truncated due to size limit. Use more specific queries or pagination.",
            },
        }

    except Exception as e:
        logger.error(f"Error limiting response size: {e}")
        # Return truncated string representation as fallback
        response_str = str(response)
        return {
            "response": truncate_text(response_str, max_chars),
            "metadata": {
                "truncated": True,
                "error": str(e),
                "message": "Error processing response, returned truncated string representation",
            },
        }


def limit_response_size_if_needed(response: Any, max_chars: int = MAX_RESPONSE_CHARS) -> Any:
    """
    Return the original response when it's within limits, otherwise apply size limiting.
    """
    try:
        response_str = json.dumps(response, default=str, indent=2)
    except Exception:
        response_str = str(response)

    if len(response_str) <= max_chars:
        return response

    return limit_response_size(response, max_chars=max_chars)


def chunk_large_list(items: list, chunk_size: int = 100) -> list[list]:
    """Split large list into chunks."""
    return [items[i : i + chunk_size] for i in range(0, len(items), chunk_size)]


def summarize_aggregation(agg_result: dict) -> dict:
    """
    Summarize aggregation results to reduce size.
    Keep only top buckets and add truncation info.
    """
    if not isinstance(agg_result, dict):
        return agg_result

    summarized = {}

    for key, value in agg_result.items():
        if isinstance(value, dict):
            if "buckets" in value and isinstance(value["buckets"], list):
                # Limit buckets to top 50
                buckets = value["buckets"]
                if len(buckets) > 50:
                    summarized[key] = {
                        **value,
                        "buckets": buckets[:50],
                        "truncated": True,
                        "total_buckets": len(buckets),
                        "showing": 50,
                    }
                else:
                    summarized[key] = value
            else:
                # Recursively summarize nested aggregations
                summarized[key] = summarize_aggregation(value)
        else:
            summarized[key] = value

    return summarized

"""The IR side of posture's activity index (plan §15.3, §15.4), behind CROWDSENTINEL_POSTURE_BRIDGE=1.

- `windows(host, start, end)`: posture's runs and network scans on a host in a time range, from
  `<prefix>-activity-*`, which posture writes. So a hunt does not chase posture's own scanners.
- `annotate(results)`: marks each hunt hit that falls inside a posture window on its host
  (`_posture_activity`), and adds a summary. Every hunt tool's results pass through it
  (src/storage/auto_capture.py).
- `context(host)`: what posture's findings say about a host (`<prefix>-findings-*`): active
  findings by severity, those in CISA's KEV catalogue, and the most severe issues. Labelled as
  posture context, not evidence.

IR reads posture's indices only (the reader role covers them) and never imports posture's code.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta
from typing import Any

ENV_FLAG = "CROWDSENTINEL_POSTURE_BRIDGE"
ENV_PREFIX = "CROWDSENTINEL_POSTURE_INDEX_PREFIX"
DEFAULT_PREFIX = "crowdsentinel-posture"
MARGIN = timedelta(minutes=2)  # clock skew between the controller and the hosts' logs
MAX_WINDOWS = 200
CONTEXT_LABEL = "posture context, not evidence: what posture's scans recorded; a compromised host can hide anything"

_client: Any = None


def enabled() -> bool:
    return os.environ.get(ENV_FLAG, "").strip() == "1" and _client is not None


def configure(search_client: Any) -> None:
    """Set at server start when the flag is on: the IR server's own Elasticsearch client."""
    global _client
    _client = search_client if os.environ.get(ENV_FLAG, "").strip() == "1" else None


def _prefix() -> str:
    return os.environ.get(ENV_PREFIX, "").strip() or DEFAULT_PREFIX


def _names(host: str) -> list[str]:
    host = host.strip().lower()
    return sorted({host, host.split(".", 1)[0]}) if host else []


def _time(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def windows(host: str, start: str, end: str | None = None, client: Any = None) -> list[dict[str, Any]]:
    """Posture's activity windows on `host` overlapping [start, end] (end defaults to start)."""
    client = client or _client
    begin, finish = _time(start), _time(end or start)
    if client is None or begin is None or finish is None or not _names(host):
        return []
    body = {"size": MAX_WINDOWS, "sort": [{"event.start": "asc"}],
            "query": {"bool": {"filter": [
                {"terms": {"related.hosts": _names(host)}},
                {"range": {"event.start": {"lte": (finish + MARGIN).isoformat()}}},
                {"range": {"event.end": {"gte": (begin - MARGIN).isoformat()}}}]}}}  # fmt: skip
    reply = client.search_documents(f"{_prefix()}-activity-*", body, raw=True)
    hits = ((reply or {}).get("hits") or {}).get("hits") or []
    return [_summary(h.get("_source") or {}) for h in hits]


def _summary(source: dict[str, Any]) -> dict[str, Any]:
    activity = (source.get("posture") or {}).get("activity") or {}
    event = source.get("event") or {}
    return {"run": activity.get("id"), "kind": activity.get("kind"), "playbook": activity.get("playbook"),
            "identity": activity.get("identity"), "start": event.get("start"), "end": event.get("end"),
            "outcome": event.get("outcome"), "controller": (source.get("observer") or {}).get("hostname"),
            "controller_ip": (source.get("observer") or {}).get("ip"), "tenant": (source.get("labels") or {}).get("tenant")}  # fmt: skip


def _hits(results: dict[str, Any]) -> list[dict[str, Any]]:
    """The hits of a hunt's results, in the shapes IR's tools return."""
    raw = (results.get("hits") or {}).get("hits") if isinstance(results.get("hits"), dict) else None
    if isinstance(raw, list):
        return [h for h in raw if isinstance(h, dict)]
    for key in ("events", "results", "documents", "hits"):
        value = results.get(key)
        if isinstance(value, list):
            return [h for h in value if isinstance(h, dict)]
    return []


def _host_and_time(hit: dict[str, Any]) -> tuple[str | None, str | None]:
    source = hit.get("_source") if isinstance(hit.get("_source"), dict) else hit
    host = source.get("host") if isinstance(source.get("host"), dict) else {}
    name = host.get("name") or host.get("hostname") or source.get("host.name") or source.get("hostname")
    return (str(name) if name else None), (source.get("@timestamp") or source.get("timestamp"))


def annotate(results: dict[str, Any]) -> dict[str, Any]:
    """Mark the hits that fall inside a posture window on their host. Never fails a hunt."""
    if not enabled() or not isinstance(results, dict):
        return results
    try:
        by_host: dict[str, list[tuple[dict[str, Any], datetime]]] = {}
        for hit in _hits(results):
            host, stamp = _host_and_time(hit)
            when = _time(stamp) if stamp else None
            if host and when:
                by_host.setdefault(host, []).append((hit, when))
        marked, runs = 0, {}
        for host, items in by_host.items():
            found = windows(host, min(t for _, t in items).isoformat(), max(t for _, t in items).isoformat())
            for hit, when in items:
                for window in found:
                    begin, finish = _time(window["start"]), _time(window["end"])
                    if begin and finish and begin - MARGIN <= when <= finish + MARGIN:
                        hit["_posture_activity"] = window
                        runs[window["run"]] = window
                        marked += 1
                        break
        results["posture_activity"] = {"annotated_hits": marked, "runs": list(runs.values()),
                                       "note": "hits inside a posture run on that host: posture's own scanning"}  # fmt: skip
    except Exception as exc:  # noqa: BLE001 - an annotation must never break a hunt
        results["posture_activity"] = {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}
    return results


def context(host: str, client: Any = None) -> dict[str, Any]:
    """What posture's findings say about `host`, labelled as context."""
    client = client or _client
    if client is None:
        return {"error": f"posture context is off (set {ENV_FLAG}=1 on the IR server)"}
    names = _names(host)
    body = {"size": 0,
            "query": {"bool": {"filter": [{"terms": {"posture.state": ["new", "open", "reopened"]}}],
                               "should": [{"terms": {"host.name": names}}, {"terms": {"host.id": names}}],
                               "minimum_should_match": 1}},
            "aggs": {"severity": {"terms": {"field": "vulnerability.severity", "size": 10}},
                     "rules": {"terms": {"field": "rule.severity", "size": 10}},
                     "kev": {"filter": {"term": {"posture.risk.kev.listed": True}}},
                     "top": {"top_hits": {"size": 10, "sort": [{"posture.last_seen": "desc"}],
                                          "_source": ["vulnerability.id", "vulnerability.severity", "rule.id",
                                                      "package.name", "package.version", "posture.layer",
                                                      "posture.risk.kev.listed", "posture.last_seen"]}},
                     "last_seen": {"max": {"field": "posture.last_seen"}}}}  # fmt: skip
    reply = client.search_documents(f"{_prefix()}-findings-*", body, raw=True) or {}
    aggs = reply.get("aggregations") or {}
    counts: dict[str, int] = {}
    for name in ("severity", "rules"):
        for bucket in (aggs.get(name) or {}).get("buckets", []):
            counts[bucket["key"]] = counts.get(bucket["key"], 0) + bucket["doc_count"]
    top = [h.get("_source") for h in ((aggs.get("top") or {}).get("hits") or {}).get("hits", [])]
    return {"label": CONTEXT_LABEL, "host": host, "active_findings": ((reply.get("hits") or {}).get("total") or {}).get("value", 0),
            "by_severity": counts, "kev_listed": (aggs.get("kev") or {}).get("doc_count", 0),
            "last_seen": (aggs.get("last_seen") or {}).get("value_as_string"), "recent": top}  # fmt: skip

"""Kibana saved objects for posture's indices (plan §13.7): `posture kibana objects`, to import in
Kibana (Stack Management > Saved Objects > Import, or POST /api/saved_objects/_import). Optional:
nothing in posture needs Kibana.

The file holds:
- data views over `<prefix>-findings-*` and `<prefix>-activity-*`;
- saved searches: active critical and high findings, findings in CISA's KEV catalogue, findings
  past their BOD 26-04 due date, and posture's own runs and scans;
- a dashboard with them.

Saved searches only (no Lens or visualisation state), so the objects import into any 8.x Kibana
and migrate forward.
"""

from __future__ import annotations

import json
from typing import Any

ACTIVE = "posture.state:(new or open or reopened)"


def _search(object_id: str, title: str, view: str, query: str, columns: list[str], sort: str) -> dict[str, Any]:
    source = {"query": {"query": query, "language": "kuery"}, "filter": [],
              "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}  # fmt: skip
    return {"type": "search", "id": object_id,
            "attributes": {"title": title, "columns": columns, "sort": [[sort, "desc"]],
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(source)}},
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern",
                            "id": view}]}  # fmt: skip


def objects(prefix: str) -> list[dict[str, Any]]:
    findings, activity = f"{prefix}-findings", f"{prefix}-activity"
    views = [
        {"type": "index-pattern", "id": findings,
         "attributes": {"title": f"{prefix}-findings-*", "name": "CrowdSentinel posture findings", "timeFieldName": "@timestamp"},
         "references": []},
        {"type": "index-pattern", "id": activity,
         "attributes": {"title": f"{prefix}-activity-*", "name": "CrowdSentinel posture activity", "timeFieldName": "@timestamp"},
         "references": []},
    ]  # fmt: skip
    columns = ["host.name", "vulnerability.id", "rule.id", "package.name", "package.version", "posture.state",
               "posture.risk.kev.listed", "posture.risk.sla.due"]  # fmt: skip
    searches = [
        _search(f"{prefix}-active-high", "Posture: active critical and high findings", findings,
                f"{ACTIVE} and (vulnerability.severity:(critical or high) or rule.severity:(critical or high))",
                columns, "@timestamp"),
        _search(f"{prefix}-kev", "Posture: findings in CISA KEV", findings,
                f"{ACTIVE} and posture.risk.kev.listed:true", columns, "@timestamp"),
        _search(f"{prefix}-overdue", "Posture: past their BOD 26-04 due date", findings,
                f"{ACTIVE} and posture.risk.sla.due < now/d", columns, "posture.risk.sla.due"),
        _search(f"{prefix}-runs", "Posture: its own runs and scans", activity, "*",
                ["event.action", "related.hosts", "posture.activity.playbook", "event.outcome", "observer.hostname",
                 "event.end"], "@timestamp"),
    ]  # fmt: skip
    panels = [{"type": "search", "panelIndex": str(i), "panelRefName": f"panel_{i}", "embeddableConfig": {},
               "gridData": {"x": 0 if i % 2 else 24, "y": (i - 1) // 2 * 15, "w": 24, "h": 15, "i": str(i)}}
              for i in range(1, len(searches) + 1)]  # fmt: skip
    dashboard = {"type": "dashboard", "id": f"{prefix}-overview",
                 "attributes": {"title": "CrowdSentinel posture", "panelsJSON": json.dumps(panels),
                                "optionsJSON": json.dumps({"useMargins": True}), "timeRestore": False,
                                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                                    {"query": {"query": "", "language": "kuery"}, "filter": []})}},
                 "references": [{"name": f"panel_{i}", "type": "search", "id": s["id"]}
                                for i, s in enumerate(searches, 1)]}  # fmt: skip
    return [*views, *searches, dashboard]


def ndjson(prefix: str) -> str:
    return "".join(json.dumps(item, sort_keys=True) + "\n" for item in objects(prefix))


def write(ctx: Any, target: Any = None) -> dict[str, Any]:
    """Write the saved objects for this home's index prefix (0600) and say how to import them."""
    import secrets

    from src.posture.config.loader import load_posture_config
    from src.posture.home import ensure_private_dir
    from src.posture.setup.files import atomic_write

    prefix = load_posture_config(ctx.home).config.stores.elasticsearch.index_prefix
    content = ndjson(prefix).encode()
    path = target or ensure_private_dir(ctx.home.root / "exports") / f"kibana-{secrets.token_hex(3)}.ndjson"
    atomic_write(path, content)
    return {"file": str(path), "objects": len(content.splitlines()), "index_prefix": prefix,
            "import": "Kibana: Stack Management > Saved Objects > Import, or POST /api/saved_objects/_import"}  # fmt: skip

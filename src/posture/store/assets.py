"""What setup installs in Elasticsearch, derived from posture.yaml.

One index family for now, findings: data streams `<prefix>-findings-<tenant>`, an ILM policy
(rollover, then delete after the configured retention), one component template with the
mappings, and the index template that ties them together. Later phases add their families here.

Every asset carries `_meta.version` = `<ASSETS_VERSION>.<digest of its body>`, so any change,
including a retention edit in posture.yaml, is a new version and the probe sees the difference.

Roles: `<prefix>-writer` is what the runtime key needs (create documents, auto-create its data
streams, read templates and ILM policies so setup can probe with it), `<prefix>-reader` is for
analysts. The runtime key's own privileges are checked with `_has_privileges`, which needs no
extra rights; the roles themselves can only be read with the admin key.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from typing import Any

from src.posture.config.models import ElasticsearchStoreConfig

ASSETS_VERSION = 1
MANAGED_BY = "crowdsentinel-posture"
WRITER_CLUSTER = ("monitor", "read_ilm")
WRITER_INDEX = ("create_doc", "auto_configure", "view_index_metadata")
READER_INDEX = ("read", "view_index_metadata")

_KEYWORD = {"type": "keyword", "ignore_above": 1024}
_DATE = {"type": "date"}
_TEXT = {"type": "match_only_text"}  # text a scanned host chose: searchable, never aggregated


DEFAULT_TENANT = "default"


def _keywords(*names: str) -> dict[str, Any]:
    return dict.fromkeys(names, _KEYWORD)


_BOOL, _DAY = {"type": "boolean"}, {"type": "date", "format": "strict_date"}
_RISK: dict[str, Any] = {
    "properties": {
        "kev": {
            "properties": {"listed": _BOOL, "date_added": _DAY, "due_date": _DAY, "ransomware": _BOOL, "as_of": _DAY}
        },
        "epss": {"properties": {"percentile_floor": {"type": "double"}}},
        "ssvc": {
            "properties": _keywords(
                "model",
                "exploitation",
                "automatable",
                "technical_impact",
                "mission_impact",
                "mission_impact_from",
                "decision",
                "missing",
            )
        },
        "sla": {
            "properties": {
                **_keywords("policy", "timeline", "assumed"),
                "publicly_exposed": _BOOL,
                "exposure_assumed": _BOOL,
                "forensic_triage": _BOOL,
                "critical": _BOOL,  # pci-dss-4: ranked critical (Req. 6.3.1)
                "start": _DAY,
                "due": _DAY,
            }
        },
    }
}

# Every field to_ecs (src/posture/findings/store.py) writes is mapped here. `dynamic: false`:
# anything else is kept in _source but never indexed, so no document can add fields to the mapping.
_FINDINGS_MAPPINGS: dict[str, Any] = {
    "dynamic": "false",
    "properties": {
        "@timestamp": _DATE,
        "event": {"properties": _keywords("kind", "category", "type")},
        "host": {"properties": _keywords("id", "name")},
        "labels": {"properties": _keywords("tenant")},
        "package": {"properties": _keywords("name", "version", "path", "type")},
        "vulnerability": {
            "properties": {
                **_keywords("id", "severity", "classification", "reference"),
                "score": {"properties": {"base": {"type": "float"}, "version": _KEYWORD}},
            }
        },
        "rule": {"properties": _keywords("id", "name", "ruleset", "reference", "severity")},
        "posture": {
            "properties": {
                **_keywords("fingerprint", "layer", "state", "check_id", "control_refs"),
                "first_seen": _DATE,
                "last_seen": _DATE,
                "fixed_at": _DATE,
                "reopen_count": {"type": "integer"},
                "conflict": {"type": "boolean"},
                "fix": {"properties": {"available": {"type": "boolean"}, "version": _KEYWORD, "state": _KEYWORD}},
                "sources": {
                    "properties": {
                        **_keywords("scanner", "version", "run_id", "confidence"),
                        "present": {"type": "boolean"},
                        "first_seen": _DATE,
                        "last_seen": _DATE,
                    }
                },
                "untrusted": {"properties": {"title": _TEXT, "description": _TEXT}},
                **_keywords("exception_id", "vex_status"),  # an approved exception in force (src/posture/exceptions.py)
                "exception_until": _DATE,
                "risk": _RISK,  # src/posture/enrich/risk.py (EPSS as a percentile floor only)
            }
        },
    },
}


# the activity index (src/posture/store/activity.py): ECS fields IR matches events against
_ACTIVITY_MAPPINGS: dict[str, Any] = {
    "dynamic": False,
    "properties": {
        "@timestamp": _DATE,
        "event": {"properties": {**_keywords("kind", "category", "type", "dataset", "action", "outcome"),
                                 "start": _DATE, "end": _DATE}},
        "observer": {"properties": {**_keywords("hostname", "product"), "ip": {"type": "ip"}}},
        "user": {"properties": _keywords("name")},
        "labels": {"properties": _keywords("tenant")},
        "related": {"properties": {**_keywords("hosts"), "ip": {"type": "ip"}}},
        "posture": {"properties": {"activity": {"properties": _keywords(
            "id", "kind", "status", "playbook", "identity", "executor", "ledger_sha256")}}},
    },
}  # fmt: skip


@dataclass(frozen=True)
class Asset:
    kind: str  # ilm_policy | component_template | index_template | role
    name: str
    body: dict[str, Any]

    @property
    def version(self) -> str:
        return str(_meta(self.kind, self.body).get("version"))

    @property
    def api_path(self) -> tuple[str, ...]:
        return {
            "ilm_policy": ("_ilm", "policy"),
            "component_template": ("_component_template",),
            "index_template": ("_index_template",),
            "role": ("_security", "role"),
        }[self.kind] + (self.name,)


def _meta(kind: str, body: dict[str, Any]) -> dict[str, Any]:
    if kind == "ilm_policy":
        return body.get("policy", {}).get("_meta", {})
    if kind == "role":
        return body.get("metadata", {})
    return body.get("_meta", {})


def _versioned(kind: str, name: str, body: dict[str, Any]) -> Asset:
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:12]
    meta = {"managed_by": MANAGED_BY, "version": f"{ASSETS_VERSION}.{digest}"}
    stamped = copy.deepcopy(body)
    if kind == "ilm_policy":
        stamped["policy"]["_meta"] = meta
    elif kind == "role":
        stamped["metadata"] = meta
    else:
        stamped["_meta"] = meta
    return Asset(kind, name, stamped)


def findings_stream(config: ElasticsearchStoreConfig, tenant: str) -> str:
    return f"{config.index_prefix}-findings-{tenant}"


def findings_pattern(config: ElasticsearchStoreConfig) -> str:
    """The one index pattern posture's roles, template and privilege check all use."""
    return f"{config.index_prefix}-findings-*"


def activity_stream(config: ElasticsearchStoreConfig, tenant: str) -> str:
    return f"{config.index_prefix}-activity-{tenant}"


def activity_pattern(config: ElasticsearchStoreConfig) -> str:
    return f"{config.index_prefix}-activity-*"


def writer_role(config: ElasticsearchStoreConfig, tenant: str) -> dict[str, Any]:
    """The role descriptor for the runtime API key (also printed for operators who create it):
    this tenant's findings and activity streams only, so one team's key cannot write another's."""
    streams = [findings_stream(config, tenant), activity_stream(config, tenant)]
    return {"cluster": list(WRITER_CLUSTER), "indices": [{"names": streams, "privileges": list(WRITER_INDEX)}]}


def writer_role_name(config: ElasticsearchStoreConfig, tenant: str) -> str:
    return f"{config.index_prefix}-writer" if tenant == DEFAULT_TENANT else f"{config.index_prefix}-writer-{tenant}"


def field_paths(properties: dict[str, Any], prefix: str = "") -> set[str]:
    """Every mapped field as a dotted path (objects included)."""
    found = set()
    for name, spec in properties.items():
        dotted = f"{prefix}{name}"
        found.add(dotted)
        if isinstance(spec, dict) and isinstance(spec.get("properties"), dict):
            found |= field_paths(spec["properties"], f"{dotted}.")
    return found


def desired_fields() -> set[str]:
    return field_paths(_FINDINGS_MAPPINGS["properties"])


REINDEX_RATE = 1000  # documents per second for the re-index after a mapping change
ADMIN_PRIVILEGES = (
    "cluster: manage_ilm, manage_index_templates, manage_security (roles); "
    "indices <prefix>-findings-*: manage (mappings), read and write (re-index)"
)


def mapping_propagation(
    config: ElasticsearchStoreConfig, write_indices: list[str]
) -> list[tuple[str, str, dict[str, Any] | None]]:
    """(method, path, body) that bring the findings streams' write indices up to the current
    mapping after the component template changed. A backing index keeps the mapping it was
    created with; only write indices are changed (older ones may be read-only under ILM, and hold
    history), then their documents are re-indexed in place (update by query, no script) so fields
    already in `_source` become searchable. Documents that lack a field get it when they are next
    sent. Additive only: a changed field type is refused by Elasticsearch, never forced."""
    if not write_indices:
        # nothing to bring up to date: new indices take the template. Elasticsearch 8.17 also fails
        # a write_index_only mapping update that matches no index (a null pointer), seen live.
        return []
    pattern = findings_pattern(config)
    body = {"dynamic": _FINDINGS_MAPPINGS["dynamic"], "properties": _FINDINGS_MAPPINGS["properties"]}
    requests: list[tuple[str, str, dict[str, Any] | None]] = [
        ("PUT", f"/{pattern}/_mapping?write_index_only=true&allow_no_indices=true", body)
    ]
    if write_indices:
        query = f"conflicts=proceed&wait_for_completion=false&slices=auto&requests_per_second={REINDEX_RATE}"
        requests.append(("POST", f"/{','.join(write_indices)}/_update_by_query?{query}", None))
    return requests


def desired_assets(config: ElasticsearchStoreConfig, tenant: str) -> tuple[Asset, ...]:
    prefix = f"{config.index_prefix}-findings"
    mappings = _FINDINGS_MAPPINGS
    policy = {
        "policy": {
            "phases": {
                "hot": {"actions": {"rollover": {"max_age": "30d", "max_primary_shard_size": "50gb"}}},
                "delete": {"min_age": f"{config.retention.findings_days}d", "actions": {"delete": {}}},
            }
        }
    }
    component = {"template": {"mappings": mappings, "settings": {"index.lifecycle.name": prefix}}}
    template = {
        "index_patterns": [findings_pattern(config)],
        "data_stream": {},
        "composed_of": [f"{prefix}@mappings"],
        "priority": 500,
    }
    reader = {
        "cluster": ["monitor"],
        "indices": [{"names": [findings_pattern(config), activity_pattern(config)], "privileges": list(READER_INDEX)}],
    }
    activity = f"{config.index_prefix}-activity"
    activity_policy = {"policy": {"phases": {
        "hot": {"actions": {"rollover": {"max_age": "30d", "max_primary_shard_size": "50gb"}}},
        "delete": {"min_age": f"{config.retention.activity_days}d", "actions": {"delete": {}}}}}}  # fmt: skip
    activity_component = {"template": {"mappings": _ACTIVITY_MAPPINGS, "settings": {"index.lifecycle.name": activity}}}
    activity_template = {"index_patterns": [activity_pattern(config)], "data_stream": {},
                         "composed_of": [f"{activity}@mappings"], "priority": 500}  # fmt: skip
    return (
        _versioned("ilm_policy", prefix, policy),
        _versioned("component_template", f"{prefix}@mappings", component),
        _versioned("index_template", prefix, template),
        _versioned("role", writer_role_name(config, tenant), writer_role(config, tenant)),
        _versioned("role", f"{config.index_prefix}-reader", reader),
        _versioned("ilm_policy", activity, activity_policy),
        _versioned("component_template", f"{activity}@mappings", activity_component),
        _versioned("index_template", activity, activity_template),
    )


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def installed_version(kind: str, name: str, body: Any) -> str | None:
    """The `_meta.version` of an asset as a GET returned it, or None (whatever shape came back)."""
    body = _as_dict(body)
    if kind == "ilm_policy":
        meta = _as_dict(_as_dict(_as_dict(body.get(name)).get("policy")).get("_meta"))
    elif kind == "role":
        meta = _as_dict(_as_dict(body.get(name)).get("metadata"))
    else:
        key = "component_templates" if kind == "component_template" else "index_templates"
        listed = body.get(key)
        entries = [
            e for e in (listed if isinstance(listed, list) else []) if isinstance(e, dict) and e.get("name") == name
        ]
        meta = _as_dict(_as_dict(entries[0].get(kind) if entries else None).get("_meta"))
    version = meta.get("version")
    return str(version) if version is not None else None

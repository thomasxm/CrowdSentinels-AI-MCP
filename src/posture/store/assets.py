"""What setup installs in Elasticsearch (plan §8.5, §17.6 step 12), derived from posture.yaml.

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
_TEXT = {"type": "match_only_text"}  # text a scanned host chose: searchable, never aggregated (plan §12.6)


def _keywords(*names: str) -> dict[str, Any]:
    return dict.fromkeys(names, _KEYWORD)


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
            }
        },
    },
}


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


def writer_role(config: ElasticsearchStoreConfig) -> dict[str, Any]:
    """The role descriptor for the runtime API key (also printed for operators who create it)."""
    return {
        "cluster": list(WRITER_CLUSTER),
        "indices": [{"names": [findings_pattern(config)], "privileges": list(WRITER_INDEX)}],
    }


def desired_assets(config: ElasticsearchStoreConfig) -> tuple[Asset, ...]:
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
        "indices": [{"names": [findings_pattern(config)], "privileges": list(READER_INDEX)}],
    }
    return (
        _versioned("ilm_policy", prefix, policy),
        _versioned("component_template", f"{prefix}@mappings", component),
        _versioned("index_template", prefix, template),
        _versioned("role", f"{config.index_prefix}-writer", writer_role(config)),
        _versioned("role", f"{config.index_prefix}-reader", reader),
    )


def installed_version(kind: str, name: str, body: Any) -> str | None:
    """The `_meta.version` of an asset as a GET returned it, or None."""
    if not isinstance(body, dict):
        return None
    if kind == "ilm_policy":
        found = body.get(name, {}).get("policy", {})
        meta = found.get("_meta", {}) if isinstance(found, dict) else {}
    elif kind == "role":
        meta = body.get(name, {}).get("metadata", {})
    else:
        key = "component_templates" if kind == "component_template" else "index_templates"
        entries = [e for e in body.get(key, []) if isinstance(e, dict) and e.get("name") == name]
        inner = entries[0].get(kind, {}) if entries else {}
        meta = inner.get("_meta", {}) if isinstance(inner, dict) else {}
    version = meta.get("version") if isinstance(meta, dict) else None
    return str(version) if version is not None else None

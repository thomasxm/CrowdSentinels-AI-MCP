"""Data-driven schema loading: a new feed is a new file, not new code.

Defect 4 (user ask, restated: "the schema needs to be scalable, a variety of
different schemas available"). The registry now loads JSON/YAML schema defs from
``defs/*.json`` (and ``CROWDSENTINEL_SCHEMA_DIR``) on top of the Python built-ins.

These tests prove: the seed variety library registers and detects; the built-in
detection is unchanged (no regression); the loader is robust to malformed files;
packaged defs never shadow a built-in but a user dir may override.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.clients.common.schemas.base import LogSourceSchema  # noqa: E402
from src.clients.common.schemas.loader import load_schema_files, register_file_schemas  # noqa: E402
from src.clients.common.schemas.registry import SCHEMA_REGISTRY, detect_schema_from_index  # noqa: E402

SEED_IDS = {"packetbeat", "filebeat_system", "zeek", "aws_cloudtrail"}


# --- the shipped variety library -----------------------------------------


def test_seed_schemas_are_registered():
    assert set(SCHEMA_REGISTRY.keys()) >= SEED_IDS


def test_seed_schemas_detect_by_their_patterns():
    assert detect_schema_from_index("packetbeat-*").schema_id == "packetbeat"
    assert detect_schema_from_index("filebeat-2026.07").schema_id == "filebeat_system"
    assert detect_schema_from_index("zeek-2026.01").schema_id == "zeek"
    assert detect_schema_from_index("corelight-x").schema_id == "zeek"
    assert detect_schema_from_index("cloudtrail-2026").schema_id == "aws_cloudtrail"
    assert detect_schema_from_index("aws-cloudtrail-1").schema_id == "aws_cloudtrail"


def test_builtin_detection_is_unchanged():
    # Regression guard: adding file schemas must not change built-in routing.
    assert detect_schema_from_index("winlogbeat-*").schema_id == "sysmon"
    assert detect_schema_from_index("auditbeat-*").schema_id == "auditd"
    assert detect_schema_from_index("logs-endpoint.events.process-*").schema_id == "ecs"


def test_loaded_schema_maps_fields():
    pkt = SCHEMA_REGISTRY["packetbeat"]
    assert pkt.get_field("destination_ip", "network_flow") == "destination.ip"
    assert pkt.get_field("dns_question", "dns") == "dns.question.name"
    fb = SCHEMA_REGISTRY["filebeat_system"]
    assert fb.get_field("source_ip", "authentication") == "source.ip"


# --- loader robustness ----------------------------------------------------

_MINI_SCHEMA = {
    "name": "Test Feed",
    "schema_id": "test_feed",
    "source_type": "custom",
    "description": "unit-test schema",
    "index_patterns": ["test-feed-*"],
    "field_prefix": "",
    "event_types": {"thing": {"event_code": "1", "description": "a thing", "fields": {"user": "user.name"}}},
}


def _write(path: Path, obj) -> None:
    path.write_text(json.dumps(obj), encoding="utf-8")


def test_load_roundtrip(tmp_path):
    _write(tmp_path / "test_feed.json", _MINI_SCHEMA)
    schemas = load_schema_files(tmp_path)
    assert len(schemas) == 1
    s = schemas[0]
    assert isinstance(s, LogSourceSchema)
    assert s.schema_id == "test_feed"
    assert s.get_field("user", "thing") == "user.name"


def test_malformed_file_is_skipped_not_raised(tmp_path):
    (tmp_path / "broken.json").write_text("{ this is not json", encoding="utf-8")
    _write(tmp_path / "good.json", _MINI_SCHEMA)
    schemas = load_schema_files(tmp_path)  # must not raise
    assert [s.schema_id for s in schemas] == ["test_feed"]


def test_non_mapping_json_is_skipped(tmp_path):
    _write(tmp_path / "list.json", ["not", "a", "schema"])
    _write(tmp_path / "good.json", _MINI_SCHEMA)
    assert [s.schema_id for s in load_schema_files(tmp_path)] == ["test_feed"]


def test_missing_directory_returns_empty(tmp_path):
    assert load_schema_files(tmp_path / "does-not-exist") == []


def test_yaml_is_loaded_when_pyyaml_available(tmp_path):
    import importlib.util

    if importlib.util.find_spec("yaml") is None:
        return  # PyYAML optional; nothing to assert
    import yaml

    (tmp_path / "y.yaml").write_text(yaml.safe_dump(_MINI_SCHEMA), encoding="utf-8")
    assert [s.schema_id for s in load_schema_files(tmp_path)] == ["test_feed"]


# --- registration precedence ----------------------------------------------


def test_packaged_defs_never_shadow_a_builtin(tmp_path):
    # A packaged def whose id collides with a built-in must be skipped.
    collide = {**_MINI_SCHEMA, "schema_id": "sysmon"}
    _write(tmp_path / "sysmon.json", collide)
    registered_into = {}
    out = register_file_schemas(
        lambda s: registered_into.__setitem__(s.schema_id, s),
        existing_ids={"sysmon"},
        defs_dir=tmp_path,
    )
    assert "sysmon" not in out
    assert "sysmon" not in registered_into


def test_new_packaged_def_is_registered(tmp_path):
    _write(tmp_path / "test_feed.json", _MINI_SCHEMA)
    registered_into = {}
    out = register_file_schemas(
        lambda s: registered_into.__setitem__(s.schema_id, s),
        existing_ids={"sysmon", "ecs"},
        defs_dir=tmp_path,
    )
    assert out == ["test_feed"]
    assert "test_feed" in registered_into


def test_user_dir_override(tmp_path, monkeypatch):
    user_dir = tmp_path / "user"
    user_dir.mkdir()
    override = {**_MINI_SCHEMA, "schema_id": "sysmon", "name": "User Override"}
    _write(user_dir / "sysmon.json", override)
    monkeypatch.setenv("CROWDSENTINEL_SCHEMA_DIR", str(user_dir))
    registered = {}
    out = register_file_schemas(
        lambda s: registered.__setitem__(s.schema_id, s),
        existing_ids={"sysmon"},
        defs_dir=tmp_path / "empty",  # no packaged defs
    )
    # user dir MAY override an existing id
    assert "sysmon" in out
    assert registered["sysmon"].name == "User Override"

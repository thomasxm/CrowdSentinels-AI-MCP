"""build_misp_event must return JSON-serialisable MISP data, not object reprs.

Regression: build_misp_event returned `MISPEvent.to_dict()`, which leaves nested
`MISPAttribute` OBJECTS in the "Attribute" list. Those are not JSON-serialisable,
so the export leaked as `"<MISPAttribute(type=..., value=...)>"` reprs instead of
valid, importable MISP attribute objects.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

pytest.importorskip("pymisp")


def _fake_ioc():
    return SimpleNamespace(
        type="ip",
        value="10.50.1.99",
        is_malicious=True,
        pyramid_priority=2,
        total_occurrences=5,
        tags=["attacker", "c2"],
        mitre_techniques=["T1071.001"],
        sources=[SimpleNamespace(source_type="elasticsearch")],
    )


def _build():
    from src.clients.common.misp_client import build_misp_event

    return build_misp_event(
        investigation_name="stress-case",
        investigation_id="INV-1",
        iocs=[_fake_ioc()],
        severity="high",
        tags=["tlp:amber"],
    )


def test_event_is_json_serialisable_without_repr_leak():
    event = _build()
    assert "error" not in event, event
    dumped = json.dumps(event)  # previously raised TypeError / emitted object reprs
    assert "<MISPAttribute" not in dumped
    assert "object at 0x" not in dumped


def test_attributes_are_plain_dicts():
    event = _build()
    attributes = event.get("Attribute", [])
    assert attributes, "expected at least one MISP attribute"
    assert all(isinstance(a, dict) for a in attributes)
    attr = attributes[0]
    assert attr["value"] == "10.50.1.99"
    assert attr["type"]  # a real MISP type string, not an object


def test_ioc_tags_survive_serialisation():
    event = _build()
    tag_names = {t.get("name") for a in event.get("Attribute", []) for t in a.get("Tag", [])}
    assert "attacker" in tag_names
    assert "mitre-attack:T1071.001" in tag_names

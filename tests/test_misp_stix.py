"""Phase 6 — export provenance: STIX Indicators carry mitre_techniques + kill-chain
phases; MISP attributes carry per-IoC source tags (existing mitre tags preserved)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.storage.models import IoC, IoCSource, IoCType, SourceType


def _hash_ioc():
    return IoC(
        type=IoCType.HASH,
        value="a" * 40,
        mitre_techniques=["T1003.001"],
        tactics=["Credential Access"],
        kill_chain_phases=["ACTIONS_ON_OBJECTIVES"],
        sources=[
            IoCSource(tool="velociraptor_amcache", source_type=SourceType.VELOCIRAPTOR),
            IoCSource(tool="endpoint_to_siem_pivot", source_type=SourceType.ELASTICSEARCH),
        ],
        tags=["rule:lsass-dump"],
    )


# ---------------------------------------------------------------------------
# STIX — ATT&CK technique + kill-chain on each Indicator (the real gap)
# ---------------------------------------------------------------------------


def _build_stix(iocs, tmp_path):
    from src.storage.config import StorageConfig
    from src.storage.investigation_state import InvestigationStateClient
    from src.storage.models import Severity

    cfg = StorageConfig(base_path=tmp_path / "store")
    cfg.ensure_directories()
    client = InvestigationStateClient(config=cfg)
    inv = client.create_investigation(name="export", description="stix", severity=Severity.HIGH)
    return client._export_stix(iocs, client.active_investigation)


def test_stix_indicator_embeds_mitre_techniques(tmp_path):
    bundle = _build_stix([_hash_ioc()], tmp_path)
    assert "objects" in bundle, bundle
    indicators = [o for o in bundle["objects"] if o.get("type") == "indicator"]
    assert indicators, "no indicator produced"
    ind = indicators[0]
    refs = ind.get("external_references", [])
    attack_ids = [r.get("external_id") for r in refs if r.get("source_name") == "mitre-attack"]
    assert "T1003.001" in attack_ids, f"technique not embedded: {refs}"
    # external_reference must carry the attack.mitre.org URL
    assert any("attack.mitre.org" in (r.get("url") or "") for r in refs)


def test_stix_indicator_embeds_kill_chain_phase(tmp_path):
    bundle = _build_stix([_hash_ioc()], tmp_path)
    ind = next(o for o in bundle["objects"] if o.get("type") == "indicator")
    phases = ind.get("kill_chain_phases", [])
    names = [p.get("phase_name") for p in phases]
    assert any("actions" in str(n).lower() for n in names), f"kill chain phase missing: {phases}"


def test_stix_indicator_without_techniques_still_valid(tmp_path):
    plain = IoC(type=IoCType.IP, value="10.0.0.5")  # no techniques/phases
    bundle = _build_stix([plain], tmp_path)
    indicators = [o for o in bundle["objects"] if o.get("type") == "indicator"]
    assert indicators and indicators[0].get("type") == "indicator"


def test_stix_techniques_only_no_kill_chain_key(tmp_path):
    ioc = IoC(type=IoCType.PROCESS, value="evil.exe", mitre_techniques=["T1059.001"])
    ind = next(o for o in _build_stix([ioc], tmp_path)["objects"] if o.get("type") == "indicator")
    assert ind.get("external_references")
    assert "kill_chain_phases" not in ind  # omitted, not empty


def test_stix_phases_only_no_external_refs_key(tmp_path):
    ioc = IoC(type=IoCType.IP, value="10.1.1.1", kill_chain_phases=["DELIVERY"])
    ind = next(o for o in _build_stix([ioc], tmp_path)["objects"] if o.get("type") == "indicator")
    assert ind.get("kill_chain_phases")
    assert "external_references" not in ind


# ---------------------------------------------------------------------------
# MISP — per-IoC source attribution (mitre tags already worked)
# ---------------------------------------------------------------------------


def test_misp_attribute_carries_source_tags():
    from src.clients.common.misp_client import build_misp_event

    event = build_misp_event(
        investigation_name="x", investigation_id="INV-1", iocs=[_hash_ioc()]
    )
    attrs = event.get("Attribute", [])
    assert attrs, "no MISP attribute produced"
    tags = {t["name"] for a in attrs for t in a.get("Tag", [])}
    assert "crowdsentinel:source=velociraptor" in tags, tags
    assert "crowdsentinel:source=elasticsearch" in tags, tags
    # existing MITRE tag must still be present (not removed/regressed)
    assert "mitre-attack:T1003.001" in tags

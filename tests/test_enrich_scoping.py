"""A4 — enrich_iocs scoping by source/tag.

Without scoping, enrich_iocs enriched by global Pyramid-of-Pain priority across ALL
IoCs, so the live host's benign outbound IPs got looked up alongside (or instead of)
the current hunt's attacker IoCs. source_filter / tags scope it to the hunt.
"""

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.clients.common.threat_intel import EnrichmentResult
from src.storage.config import StorageConfig, set_config
from src.storage.investigation_state import InvestigationStateClient
from src.storage.models import IoC, IoCSource, IoCType
from src.tools.threat_intel import ThreatIntelTools


@pytest.fixture
def client(tmp_path):
    set_config(StorageConfig(base_path=tmp_path / ".crowdsentinel"))
    c = InvestigationStateClient()
    c.create_investigation("scoping", description="A4")
    # Attacker IoC from the current hunt
    c.active_investigation.iocs.add_ioc(
        IoC(
            type=IoCType("ip"),
            value="203.0.113.5",
            pyramid_priority=2,
            sources=[IoCSource(tool="threat_hunt_search")],
            tags=["attacker"],
        )
    )
    # Benign live-host outbound IP discovered by asset discovery
    c.active_investigation.iocs.add_ioc(
        IoC(
            type=IoCType("ip"),
            value="10.50.1.1",
            pyramid_priority=2,
            sources=[IoCSource(tool="asset_discovery")],
            tags=["benign"],
        )
    )
    return c


def _record_enrich(seen):
    def _fn(ioc_type, ioc_value, providers=None):
        seen.append(ioc_value)
        return [
            EnrichmentResult(
                provider="shodan_internetdb",
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                is_malicious=False,
                confidence=0.5,
            )
        ]

    return _fn


def test_source_filter_scopes_enrichment(client):
    seen: list[str] = []
    with (
        patch("src.tools.threat_intel.get_investigation_client", return_value=client),
        patch("src.tools.threat_intel.enrich_single_ioc", side_effect=_record_enrich(seen)),
    ):
        tools = ThreatIntelTools()
        result = tools._enrich_iocs(None, None, 1, None, 20, source_filter="threat_hunt_search")
    assert seen == ["203.0.113.5"], f"only hunt-sourced IoC should enrich, got {seen}"
    assert result["enriched_count"] == 1


def test_tags_scope_enrichment(client):
    seen: list[str] = []
    with (
        patch("src.tools.threat_intel.get_investigation_client", return_value=client),
        patch("src.tools.threat_intel.enrich_single_ioc", side_effect=_record_enrich(seen)),
    ):
        tools = ThreatIntelTools()
        tools._enrich_iocs(None, None, 1, None, 20, tags=["attacker"])
    assert seen == ["203.0.113.5"], f"only attacker-tagged IoC should enrich, got {seen}"


def test_no_scope_enriches_all(client):
    seen: list[str] = []
    with (
        patch("src.tools.threat_intel.get_investigation_client", return_value=client),
        patch("src.tools.threat_intel.enrich_single_ioc", side_effect=_record_enrich(seen)),
    ):
        tools = ThreatIntelTools()
        tools._enrich_iocs(None, None, 1, None, 20)
    assert set(seen) == {"203.0.113.5", "10.50.1.1"}, "backward-compat: no scope = all IoCs"

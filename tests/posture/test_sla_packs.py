"""SLA policy packs (plan §9.3): PCI DSS v4.0.1 Req. 6.3.3 and the organisation's own mapping."""

from __future__ import annotations

import sys
from datetime import date

import pytest
from tests.posture.test_risk import KEV_CVE, PLAIN_CVE, _enricher, installed  # noqa: F401 - the fixture

from src.posture.config.models import CustomSla, PciSla, RiskConfig
from src.posture.enrich.sla_packs import add_month

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")


def _finding(cve: str, severity: str, state: str = "open", first_seen: str = "2026-11-10T00:00:00.000000Z") -> dict:
    return {"host": {"id": "web01", "name": "web01"}, "vulnerability": {"id": cve, "severity": severity},
            "posture": {"state": state, "first_seen": first_seen}}  # fmt: skip


def test_one_month_is_a_calendar_month():
    assert add_month(date(2026, 1, 31)) == date(2026, 2, 28)
    assert add_month(date(2026, 12, 15)) == date(2027, 1, 15)
    assert add_month(date(2028, 1, 30)) == date(2028, 2, 29)


def test_pci_critical_is_due_in_a_month_and_the_rest_as_the_entity_decides(installed):  # noqa: F811 - the imported fixture
    home = installed[0]
    with _enricher(home, sla_policy="pci-dss-4") as enricher:
        critical = enricher.risk(_finding(PLAIN_CVE, "critical"))["sla"]
        kev_high = enricher.risk(_finding(KEV_CVE, "high"))["sla"]  # listed 2026-11-09, seen 2026-11-10
        medium = enricher.risk(_finding(PLAIN_CVE, "medium"))["sla"]
    assert (critical["policy"], critical["due"], critical["critical"]) == ("pci-dss-4", "2026-12-10", True)
    assert kev_high["critical"] and kev_high["due"] == "2026-12-09", (
        "a KEV listing ranks critical; its date starts the clock"
    )
    assert medium["due"] is None and "not set" in medium["timeline"], "no invented time frame"
    with _enricher(home, sla_policy="pci-dss-4", sla_pci=PciSla(other_days=90, critical_kev=False)) as enricher:
        medium = enricher.risk(_finding(PLAIN_CVE, "medium"))["sla"]
        kev_high = enricher.risk(_finding(KEV_CVE, "high"))["sla"]
    assert medium["due"] == "2027-02-08" and not kev_high["critical"] and kev_high["due"] == "2027-02-07"


def test_custom_takes_the_soonest_of_decision_severity_and_kev(installed):  # noqa: F811 - the imported fixture
    home = installed[0]
    mapping = CustomSla(by_decision={"act": 2, "attend": 20, "track*": 60, "track": 120},
                        by_severity={"critical": 10, "high": 30, "medium": 90})  # fmt: skip
    with _enricher(home, sla_policy="custom", sla_custom=mapping) as enricher:
        high = enricher.risk(_finding(PLAIN_CVE, "high"))["sla"]
        kev = enricher.risk(_finding(KEV_CVE, "high"))["sla"]
    assert high["policy"] == "custom" and high["due"] is not None
    assert kev["due"] <= "2026-11-12", "the KEV catalogue's due date when it is sooner"
    with _enricher(home, sla_policy="custom", sla_custom=CustomSla(by_severity={"low": 180})) as enricher:
        unmapped = enricher.risk(_finding(PLAIN_CVE, "high"))["sla"]
    assert unmapped["due"] is None and "no mapping" in unmapped["timeline"]


def test_custom_needs_a_mapping():
    with pytest.raises(ValueError, match="sla_custom"):
        RiskConfig(sla_policy="custom")
    with pytest.raises(ValueError, match="sla_custom"):
        RiskConfig(sla_policy="custom", sla_custom=CustomSla())


@pytest.mark.parametrize("policy", ["bod-26-04", "pci-dss-4"])
@pytest.mark.parametrize("state", ["fixed", "accepted", "not_affected", "false_positive"])
def test_no_due_date_for_fixed_or_excepted_findings(installed, policy, state):  # noqa: F811 - the imported fixture
    with _enricher(installed[0], sla_policy=policy) as enricher:
        assert "sla" not in enricher.risk(_finding(KEV_CVE, "critical", state=state))


def test_the_risk_lines_name_the_policy(installed):  # noqa: F811 - the imported fixture
    from src.posture.output import _risk_lines

    with _enricher(installed[0], sla_policy="pci-dss-4") as enricher:
        risk = enricher.risk(_finding(PLAIN_CVE, "critical"))
    lines = dict(_risk_lines(risk))
    assert lines["due (pci-dss-4)"] == "2026-12-10 (1 month (critical, Req. 6.3.3))"


def test_a_non_cve_vulnerability_gets_a_due_date_under_the_packs(installed):  # noqa: F811 - the imported fixture
    with _enricher(installed[0], sla_policy="pci-dss-4") as enricher:
        ghsa = enricher.risk(_finding("GHSA-xxxx-yyyy-zzzz", "critical"))
    assert ghsa["sla"]["due"] == "2026-12-10" and ghsa["epss"] is None
    with _enricher(installed[0]) as enricher:
        assert enricher.risk(_finding("GHSA-xxxx-yyyy-zzzz", "critical")) is None, "BOD 26-04 is CVE-only"


def test_a_bad_kev_due_date_never_breaks_a_listing():
    from src.posture.enrich.sla_packs import custom

    settings = CustomSla(by_severity={"high": 30})
    for bad in ("TBD", "2026-13-01", None, 7):
        assert custom(settings, "high", None, {"due_date": bad}, date(2026, 11, 10))["due"] == "2026-12-10"

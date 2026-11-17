"""Read-only fleet views and Kibana saved objects (plan §11, §13.7)."""

from __future__ import annotations

import json
import sys

import pytest
from tests.posture.test_findings import SSH_CVE, XZ_CVE, _write_batch, batch, vuln

from src.posture import fleet, kibana

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")


def _ctx():
    from src.posture.service import ServiceContext

    return ServiceContext.from_env()


def _two_hosts(ctx, tmp_path):
    from src.posture.service import findings_import

    findings_import(ctx, _write_batch(tmp_path, batch("r1", [vuln(SSH_CVE, host="web01"), vuln(XZ_CVE, package="xz-utils", host="web01"),
                                                              vuln(XZ_CVE, package="xz-utils", host="db01")],
                                                      hosts=("web01", "db01"))), "t")  # fmt: skip


def test_exposure_is_the_fleet_wide_blast_radius(configured_home, tmp_path):
    ctx = _ctx()
    _two_hosts(ctx, tmp_path)
    found = fleet.exposure(ctx, issue="CVE-2024-3094")
    assert found["hosts"] == 2 and [h["host"] for h in found["affected"]] == ["db01.corp.example", "web01.corp.example"]
    assert fleet.exposure(ctx, package="openssh-server")["hosts"] == 1


def test_a_host_summary_puts_the_most_severe_first_with_coverage(configured_home, tmp_path):
    ctx = _ctx()
    _two_hosts(ctx, tmp_path)
    summary = fleet.host_summary(ctx, "web01")
    assert summary["active_findings"] == 2 and summary["by_layer"] == {"os_packages": {"critical": 1, "high": 1}}
    assert summary["top_actions"][0]["issue"] == "CVE-2024-3094"
    assert {c["layer"] for c in summary["last_scanned"]} == {"os_packages"}


def test_vuln_lookup_and_scanners(configured_home, tmp_path):
    ctx = _ctx()
    _two_hosts(ctx, tmp_path)
    found = fleet.vuln_lookup(ctx, "cve-2024-3094")
    assert found["cve"] == "CVE-2024-3094" and found["fleet"]["active_findings"] == 2
    with pytest.raises(Exception, match="a CVE id"):
        fleet.vuln_lookup(ctx, "XZ")
    layers = {row["layer"] for row in fleet.scanners(ctx)["scanners"]}
    assert {"os_packages", "config", "hardening", "integrity", "active_directory", "network"} <= layers


def test_kibana_objects_reference_what_they_define():
    objects = kibana.objects("crowdsentinel-posture")
    ids = {(o["type"], o["id"]) for o in objects}
    for o in objects:
        for ref in o["references"]:
            assert (ref["type"], ref["id"]) in ids, ref  # an import never dangles
    views = [o for o in objects if o["type"] == "index-pattern"]
    assert [v["attributes"]["title"] for v in views] == [
        "crowdsentinel-posture-findings-*",
        "crowdsentinel-posture-activity-*",
    ]
    dashboard = next(o for o in objects if o["type"] == "dashboard")
    assert len(json.loads(dashboard["attributes"]["panelsJSON"])) == 4
    assert all(json.loads(line) for line in kibana.ndjson("acme").splitlines())

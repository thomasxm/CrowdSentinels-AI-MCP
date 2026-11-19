"""Snapshots before patching (plan §7.7, §10.3): remediation.snapshots, the snapshot step of
remediate_apply.yml, and what the apply records (src/posture/remediation/apply.py)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

from src.posture.config.models import SnapshotPolicy
from src.posture.remediation import apply

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")

PLAYBOOK = Path(apply.__file__).parents[1] / "ansible" / "playbooks" / "remediate_apply.yml"


def _host(name: str, criticality: str | None = "high"):
    from src.posture.inventory.models import Host

    return Host(name=name, host_id=name, fqdn=None, addresses=("192.0.2.10",), groups=(), asset_class="unknown",
                connection=None, connect_target="192.0.2.10", patch_user="patch", patch_key=True,
                criticality=criticality, health_checks=(("tcp", "22"),))  # fmt: skip


ENTRY = {"name": "h1", "host_id": "h1", "connect_target": "192.0.2.10", "apply": ["openssl"], "pkg_mgr": "apt",
         "transaction": {"upgrades": [{"name": "openssl", "to": "3.0.15-1"}]}}  # fmt: skip


def test_the_policy_is_opt_in_and_checked():
    assert SnapshotPolicy().lvm is False and SnapshotPolicy().for_criticality == ()
    for bad in ({"size": "999%ORIGIN"}, {"size": "1T"}, {"mount": "relative"}, {"mount": "/a b"}):
        with pytest.raises(ValueError):
            SnapshotPolicy(**bad)


def test_a_listed_host_without_a_snapshot_method_is_refused():
    wanting = SnapshotPolicy(for_criticality=("high", "critical"))
    assert "needs a snapshot" in apply._host_problem(ENTRY, _host("h1"), "packages", wanting)
    assert apply._host_problem(ENTRY, _host("h1", "medium"), "packages", wanting) is None
    assert (
        apply._host_problem(ENTRY, _host("h1"), "packages", SnapshotPolicy(lvm=True, for_criticality=("high",))) is None
    )


def test_only_listed_hosts_get_a_snapshot_named_after_the_plan():
    policy = SnapshotPolicy(lvm=True, for_criticality=("high",), mount="/srv/data", size="2G")
    hosts = {"h1": _host("h1"), "h2": _host("h2", "low")}
    found = apply._snapshots([ENTRY, {**ENTRY, "name": "h2"}], hosts, "plan-20261117T234529Z-b7204ebf", policy)
    assert found == {"h1": {"name": "posture-20261117t234529zb7204ebf", "size": "2G", "mount": "/srv/data"}}
    assert apply._snapshots([ENTRY], hosts, "plan-x", SnapshotPolicy()) == {}


def test_the_result_names_the_snapshot_and_a_failed_one_leaves_the_host_untouched():
    taken = {"snapshot": {"rc": 0, "stdout": "posture-snapshot posturelab/posture-x of posturelab/data"}}
    assert apply._snapshot_taken(taken) == {"snapshot": "posturelab/posture-x", "snapshot_of": "posturelab/data"}
    assert apply._snapshot_taken({"snapshot": {"stdout": "posture-snapshot ../../etc of x\n"}}) == {}
    failed = {"snapshot": {"failed": True, "rc": 3, "stderr": "posture: / is not on an LVM logical volume"}}
    result = apply._not_installed({"host": "h1"}, failed, "failed")
    assert result["status"] == "untouched" and "not on an LVM logical volume" in result["reasons"][0]


def test_the_playbook_snapshots_after_every_check_and_before_any_install():
    tasks = [t["name"] for t in yaml.safe_load(PLAYBOOK.read_text())[0]["tasks"]]
    assert tasks.index("collect: snapshot") > tasks.index("collect: preflight_matches")
    assert tasks.index("collect: snapshot") < tasks.index("collect: install_apt") < tasks.index("collect: install_dnf")


def test_a_rollback_needs_no_snapshot_method():
    wanting = SnapshotPolicy(for_criticality=("high",))
    assert apply._host_problem(ENTRY, _host("h1"), "rollback", wanting) is None

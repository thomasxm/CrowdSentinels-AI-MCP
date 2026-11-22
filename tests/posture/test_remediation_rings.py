"""P8 slice 4: ring-by-ring rollout with soak (src/posture/remediation/rings.py)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
import yaml

from src.posture.config.models import RingPolicy
from src.posture.remediation import apply, plans, rings

NOW = datetime(2026, 11, 14, 16, tzinfo=timezone.utc)
RINGS = (RingPolicy(name="canary", soak_hours=24), RingPolicy(name="broad"))


def _entry(name: str, ring: str | None) -> dict:
    return {
        "name": name, "host_id": name, "connect_target": "192.0.2.1", "pkg_mgr": "apt", "status": "ready", "ring": ring,
        "transaction": {"upgrades": [{"name": "libc6", "arch": "amd64", "from": "2.39-0ubuntu8.9", "to": "2.39-0ubuntu8.12"}],
                        "installs": [], "removals": []},
        "apply": ["libc6:amd64=2.39-0ubuntu8.12"], "findings": [], "reasons": [], "notes": [],
    }  # fmt: skip


def _out(stdout: str = "", rc: int | None = 0, msg: str = "", failed: bool = False) -> dict:
    return {"stdout": stdout, "rc": rc, "msg": msg, "failed": failed, "stderr": ""}


GOOD = {"install_apt": _out(), "installed": _out("ii  libc6:amd64 2.39-0ubuntu8.12\n"), "health_pre_tcp": _out(),
        "health_post_tcp": _out(), "reboot_file": _out(msg="False")}  # fmt: skip


def test_groups_follow_the_policy_and_unlisted_hosts_go_last():
    plan = {"hosts": [_entry("b1", "broad"), _entry("c1", "canary"), _entry("x1", None), _entry("y1", "pilot"),
                      {**_entry("r1", "canary"), "status": "refused"}]}  # fmt: skip
    assert rings.groups(plan, RINGS) == [("canary", 24, ["c1"]), ("broad", 0, ["b1", "x1", "y1"])]


def test_inventory_ring():
    from src.posture.inventory.ansible_source import _ring

    assert _ring("Canary") == "canary" and _ring("../x") is None and _ring(None) is None


@pytest.fixture
def rollout(configured_home, monkeypatch):
    from src.posture import scanning
    from src.posture.config.loader import load_posture_config
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.inventory.models import Host
    from src.posture.service import ServiceContext

    clock = {"now": NOW}
    ctx = ServiceContext.from_env(now=lambda: clock["now"])
    config_file = ctx.home.config_dir / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0, "approval_ttl_hours": 72,
                               "rings": [{"name": "canary", "soak_hours": 24}, {"name": "broad"}]}  # fmt: skip
    config_file.write_text(yaml.safe_dump(document))
    plan = {"plan_version": 1, "plan_id": "plan-20261114T160000Z-0000abcd", "kind": "packages",
            "created_at": NOW.isoformat(), "expires_at": (NOW + timedelta(hours=72)).isoformat(),
            "selector": "all", "created_by": "alice", "scope_sha256": "cd" * 32,
            "hosts": [_entry("c1", "canary"), _entry("b1", "broad"), _entry("b2", "broad")]}  # fmt: skip
    digest = plans.store(ctx.home, plan, "alice")
    plans.approve(ctx.home, plan["plan_id"], digest, "bob", NOW, load_posture_config(ctx.home).config.remediation)
    hosts = {n: Host(name=n, host_id=n, fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
                     connection=None, connect_target="192.0.2.1", patch_user="patch", patch_key=True,
                     health_checks=(("tcp", "22"),)) for n in ("c1", "b1", "b2")}  # fmt: skip
    monkeypatch.setattr(scanning, "_select", lambda c, s, a: "selection")
    monkeypatch.setattr(scanning, "scan_plan", lambda c, sel, a, windows=False: (tuple(hosts.values()), []))
    monkeypatch.setattr(apply, "_sha256", lambda content: "cd" * 32)
    monkeypatch.setattr(apply, "read_limited", lambda path: b"scope")
    outputs = {n: dict(GOOD) for n in hosts}
    unhealthy: set[str] = set()
    runs = []

    def fake_run(context, selection, playbook, batch, actor, extravars, identity="scan", inputs=None, timeouts=None):
        runs.append({"playbook": playbook, "hosts": [h.name for h in batch], "identity": identity})
        if playbook == "collect_health.yml":
            results = tuple(HostResult(h.name, "failed" if h.name in unhealthy else "ok") for h in batch)
            return RunOutcome(f"20261114T16{len(runs):04d}Z-0000abcd", playbook, "successful", 0, results, (), {}), None
        status = {h.name: "failed" if outputs[h.name].get("_fail") else "ok" for h in batch}
        results = tuple(HostResult(h.name, status[h.name]) for h in batch)
        run_id = f"20261114T16{len(runs):04d}Z-0000abcd"
        return RunOutcome(
            run_id, playbook, "successful", 0, results, (), {h.name: outputs[h.name] for h in batch}
        ), None

    monkeypatch.setattr(apply, "_recorded_run", fake_run)
    monkeypatch.setattr(rings, "_recorded_run", fake_run)
    return ctx, plan["plan_id"], runs, outputs, unhealthy, clock


class TestRollout:
    def test_ring_by_ring_with_soak_and_health_recheck(self, rollout):
        ctx, plan_id, runs, _, _, clock = rollout
        first = apply.apply_plan(ctx, plan_id, "carol")
        assert first["status"] == "soaking" and first["ring"] == "canary" and first["next_ring"] == "broad"
        assert [r["hosts"] for r in runs] == [["c1"]] and first["not_before"] == (NOW + timedelta(hours=24)).isoformat()
        between = apply.applied(ctx, plan_id)
        assert between["rolling_out"] and {h["host"]: h["status"] for h in between["hosts"]} == {
            "c1": "applied", "b1": "pending", "b2": "pending"}  # fmt: skip
        with pytest.raises(apply.PostureError, match="soaking until"):
            apply.apply_plan(ctx, plan_id, "carol")
        clock["now"] = NOW + timedelta(hours=25)
        second = apply.apply_plan(ctx, plan_id, "carol")
        assert second["status"] == "finished" and [h["status"] for h in second["hosts"]] == ["applied"] * 3
        assert runs[1] == {"playbook": "collect_health.yml", "hosts": ["c1"], "identity": "scan"}, "read-only re-check"
        assert [r["hosts"] for r in runs[2:]] == [["b1"], ["b2"]]
        with pytest.raises(apply.PostureError, match="finished or halted"):
            apply.apply_plan(ctx, plan_id, "carol")
        actions = [json.loads(line)["action"] for line in ctx.home.ledger_file.read_text().splitlines()]
        assert actions.count("apply_ring_finished") == 2 and actions.count("apply_started") == 1

    def test_a_failure_in_the_canary_ring_halts_the_rollout(self, rollout):
        ctx, plan_id, runs, outputs, _, _ = rollout
        outputs["c1"] = {"health_pre_tcp": _out(failed=True), "_fail": True}
        result = apply.apply_plan(ctx, plan_id, "carol")
        assert result["status"] == "halted" and [h["status"] for h in result["hosts"]] == [
            "untouched",
            "not_started",
            "not_started",
        ]
        assert len(runs) == 1

    def test_an_unhealthy_canary_after_the_soak_stops_the_next_ring(self, rollout):
        ctx, plan_id, runs, _, unhealthy, clock = rollout
        apply.apply_plan(ctx, plan_id, "carol")
        clock["now"] = NOW + timedelta(hours=25)
        unhealthy.add("c1")
        result = apply.apply_plan(ctx, plan_id, "carol")
        assert result["status"] == "halted" and "c1 unhealthy after the soak" in result["halted"]
        assert [r["playbook"] for r in runs] == ["remediate_apply.yml", "collect_health.yml"]

    def test_the_approval_must_cover_the_rollout(self, rollout):
        ctx, plan_id, _, _, _, clock = rollout
        apply.apply_plan(ctx, plan_id, "carol")
        clock["now"] = NOW + timedelta(hours=73)
        with pytest.raises(apply.PostureError, match="plan is approval_expired"):
            apply.apply_plan(ctx, plan_id, "carol")

    def test_a_ring_killed_half_way_stops_the_rollout(self, rollout):
        ctx, plan_id, _, _, _, clock = rollout
        apply.apply_plan(ctx, plan_id, "carol")
        folder = plans.plans_dir(ctx.home) / plan_id
        (folder / "apply-ring-1-started.json").write_text('{"ring":"broad"}')
        record = apply.applied(ctx, plan_id)
        assert (
            record["halted"] == "ring interrupted"
            and {h["host"]: h["status"] for h in record["hosts"]}["b1"] == "unknown"
        )
        clock["now"] = NOW + timedelta(hours=25)
        with pytest.raises(apply.PostureError, match="interrupted"):
            apply.apply_plan(ctx, plan_id, "carol")

    def test_an_aborted_ring_ends_the_rollout(self, rollout, monkeypatch):
        ctx, plan_id, runs, _, _, clock = rollout
        apply.apply_plan(ctx, plan_id, "carol")
        clock["now"] = NOW + timedelta(hours=25)
        real = apply._recorded_run

        def crash(context, selection, playbook, *rest, **kwargs):
            if playbook == "remediate_apply.yml":
                raise RuntimeError("controller lost")
            return real(context, selection, playbook, *rest, **kwargs)

        monkeypatch.setattr(apply, "_recorded_run", crash)
        monkeypatch.setattr(rings, "_recorded_run", crash)
        with pytest.raises(RuntimeError):
            apply.apply_plan(ctx, plan_id, "carol")
        record = apply.applied(ctx, plan_id)
        assert record["halted"].startswith("aborted") and {h["host"]: h["status"] for h in record["hosts"]} == {
            "c1": "applied", "b1": "unknown", "b2": "unknown"}  # fmt: skip
        with pytest.raises(apply.PostureError, match="finished or halted"):
            apply.apply_plan(ctx, plan_id, "carol")

    def test_a_second_caller_is_refused_before_any_check(self, rollout):
        ctx, plan_id, runs, _, _, _ = rollout
        with apply._running(ctx, plan_id), pytest.raises(apply.PostureError, match="being applied right now"):
            apply.apply_plan(ctx, plan_id, "carol")
        assert runs == []

    def test_a_policy_change_mid_rollout_does_not_change_it(self, rollout):
        ctx, plan_id, runs, _, _, clock = rollout
        apply.apply_plan(ctx, plan_id, "carol")
        config_file = ctx.home.config_dir / "posture.yaml"
        document = yaml.safe_load(config_file.read_text())
        document["remediation"]["rings"] = [{"name": "broad"}, {"name": "canary", "soak_hours": 0}]
        config_file.write_text(yaml.safe_dump(document))
        with pytest.raises(apply.PostureError, match="soaking until"):  # the started soak still holds
            apply.apply_plan(ctx, plan_id, "carol")
        clock["now"] = NOW + timedelta(hours=25)
        result = apply.apply_plan(ctx, plan_id, "carol")
        assert result["status"] == "finished" and [r["hosts"] for r in runs if r["playbook"] == "remediate_apply.yml"] == [
            ["c1"], ["b1"], ["b2"]]  # fmt: skip

    def test_a_killed_ring_marks_only_its_hosts_unknown(self, rollout, configured_home):
        ctx, plan_id, _, _, _, _ = rollout
        apply.apply_plan(ctx, plan_id, "carol")
        folder = plans.plans_dir(ctx.home) / plan_id
        started = json.loads((folder / "apply-started.json").read_text())
        assert [r["ring"] for r in started["rings"]] == ["canary", "broad"]
        (folder / "apply-ring-1-started.json").write_text('{"ring":"broad"}')
        statuses = {h["host"]: h["status"] for h in apply.applied(ctx, plan_id)["hosts"]}
        assert statuses == {"c1": "applied", "b1": "unknown", "b2": "unknown"}

    def test_recheck_problems_are_retriable_and_only_a_failed_check_halts(self, rollout, monkeypatch):
        from src.posture import scanning

        ctx, plan_id, runs, _, unhealthy, clock = rollout
        apply.apply_plan(ctx, plan_id, "carol")
        clock["now"] = NOW + timedelta(hours=25)
        real_plan = scanning.scan_plan
        hosts_now = real_plan(None, None, None)[0]
        monkeypatch.setattr(
            scanning, "scan_plan", lambda c, sel, a, windows=False: (tuple(h for h in hosts_now if h.name != "c1"), [])
        )
        with pytest.raises(apply.PostureError, match="retry later"):
            apply.apply_plan(ctx, plan_id, "carol")
        assert apply.applied(ctx, plan_id)["rolling_out"], "nothing was written: the rollout can go on"
        monkeypatch.setattr(scanning, "scan_plan", real_plan)
        result = apply.apply_plan(ctx, plan_id, "carol")
        assert result["status"] == "finished"

    def test_a_rollback_planned_during_the_soak_stops_the_rollout(self, rollout):
        ctx, plan_id, runs, _, _, clock = rollout
        apply.apply_plan(ctx, plan_id, "carol")
        rings.stop_for_rollback(ctx, plan_id, "carol", "plan-20261114T170000Z-0000feed")
        clock["now"] = NOW + timedelta(hours=25)
        with pytest.raises(apply.PostureError, match="a rollback was planned"):
            apply.apply_plan(ctx, plan_id, "carol")
        actions = [json.loads(line)["action"] for line in ctx.home.ledger_file.read_text().splitlines()]
        assert "rollout_stopped" in actions

    def test_a_rejection_mid_rollout_stops_it(self, rollout):
        from src.posture.config.loader import load_posture_config

        ctx, plan_id, _, _, _, clock = rollout
        apply.apply_plan(ctx, plan_id, "carol")
        plans.reject(ctx.home, plan_id, "enough", "dave", NOW, load_posture_config(ctx.home).config.remediation)
        clock["now"] = NOW + timedelta(hours=25)
        with pytest.raises(apply.PostureError, match="plan is rejected"):
            apply.apply_plan(ctx, plan_id, "carol")

    def test_later_rings_rechecked_hosts_must_be_unchanged(self, rollout, monkeypatch):
        from src.posture import scanning

        ctx, plan_id, runs, _, _, clock = rollout
        apply.apply_plan(ctx, plan_id, "carol")
        clock["now"] = NOW + timedelta(hours=25)
        monkeypatch.setattr(
            scanning, "scan_plan", lambda c, sel, a, windows=False: ((), [])
        )  # every host now held or out of scope
        with pytest.raises(apply.PostureError, match="no longer in scope"):
            apply.apply_plan(ctx, plan_id, "carol")
        assert len(runs) == 1


def test_health_playbook_is_read_only():
    from src.posture.executors.runner import BUILTIN_PLAYBOOKS, PLAYBOOK_DIR

    play = yaml.safe_load((PLAYBOOK_DIR / "collect_health.yml").read_text())[0]
    modules = {k for t in play["tasks"] for k in t if k.startswith("ansible.")}
    assert "collect_health.yml" in BUILTIN_PLAYBOOKS and modules == {
        "ansible.builtin.wait_for", "ansible.builtin.command", "ansible.builtin.uri"}  # fmt: skip
    assert "become" not in play


def test_ring_names_must_be_unique():
    from pydantic import ValidationError

    from src.posture.config.models import RemediationConfig

    with pytest.raises(ValidationError, match="unique"):
        RemediationConfig(rings=[{"name": "canary"}, {"name": "canary"}])

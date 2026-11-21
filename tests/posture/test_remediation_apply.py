"""P8 slice 2: apply an approved plan and verify it (src/posture/remediation/{apply,verify,policy}.py,
remediate_apply.yml). The live run on the lab (Ubuntu 24.04 libc6 2.39-0ubuntu8.9 -> 8.12, Rocky 9
openssl 3.5.5 -> 3.5.8 and 37 more; verify 13/13 and 298/351 fixed) is in the commit."""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone

import pytest
import yaml

from src.posture.config.models import FreezePeriod, MaintenanceWindow
from src.posture.remediation import apply as applying
from src.posture.remediation import plans, policy

NOW = datetime(2026, 11, 14, 14, 30, tzinfo=timezone.utc)  # a Saturday


class TestPolicy:
    def test_windows(self):
        assert policy.in_window(NOW, ())
        day = MaintenanceWindow(days=("sat",), start="14:00", end="15:00")
        assert policy.in_window(NOW, (day,)) and not policy.in_window(NOW + timedelta(hours=1), (day,))
        night = MaintenanceWindow(days=("sat",), start="22:00", end="04:00")
        saturday_late, sunday_early = NOW.replace(hour=23), NOW.replace(hour=3) + timedelta(days=1)
        assert policy.in_window(saturday_late, (night,)) and policy.in_window(sunday_early, (night,))
        assert not policy.in_window(sunday_early + timedelta(hours=2), (night,))
        assert not policy.in_window(NOW.replace(hour=23) - timedelta(days=1), (night,)), "Friday is not in the window"

    def test_freezes(self):
        freeze = FreezePeriod(start=date(2026, 11, 14), end=date(2026, 11, 15), reason="release")
        assert policy.frozen(NOW, (freeze,)) == "release" and policy.frozen(NOW + timedelta(days=2), (freeze,)) is None


def _entry(name: str, mgr: str = "apt") -> dict:
    if mgr == "apt":
        changes = [{"name": "libc6", "arch": "amd64", "from": "2.39-0ubuntu8.9", "to": "2.39-0ubuntu8.12"}]
        apply = ["libc6:amd64=2.39-0ubuntu8.12"]
    else:
        changes = [{"name": "openssl", "arch": "x86_64", "from": "1:3.5.5-2.el9_8", "to": "1:3.5.8-2.el9_8"},
                   {"name": "kernel-core", "arch": "x86_64", "from": None, "to": "5.14.0-570.el9"}]  # fmt: skip
        apply = ["kernel-core-5.14.0-570.el9.x86_64", "openssl-1:3.5.8-2.el9_8.x86_64"]
    return {
        "name": name, "host_id": name, "connect_target": "192.0.2.1", "pkg_mgr": mgr, "status": "ready",
        "transaction": {"upgrades": changes[:1], "installs": changes[1:], "removals": []}, "apply": apply,
        "findings": ["aa" * 32], "reasons": [], "notes": [], "reboot_likely": True,
    }  # fmt: skip


def _out(stdout: str = "", rc: int | None = 0, msg: str = "", failed: bool = False) -> dict:
    return {"stdout": stdout, "rc": rc, "msg": msg, "failed": failed, "stderr": ""}


GOOD_APT = {"install_apt": _out(), "installed": _out("ii  libc6:amd64 2.39-0ubuntu8.12\n"), "health_pre_tcp": _out(),
            "health_post_tcp": _out(), "reboot_file": _out(msg="False")}  # fmt: skip


class TestHostResult:
    def test_applied_and_reboot_states(self):
        result = applying._host_result(_entry("h1"), GOOD_APT, "ok")
        assert result["status"] == "applied" and result["installed"] == 1 and result["reboot"] == "likely"
        marker = {**GOOD_APT, "reboot_file": _out(msg="True")}
        assert applying._host_result(_entry("h1"), marker, "ok")["reboot"] == "required"

    def test_rpm_epochs_and_several_kernels(self):
        installed = (
            "openssl:x86_64 1:3.5.8-2.el9_8\nkernel-core:x86_64 0:5.14.0-503.el9\nkernel-core:x86_64 0:5.14.0-570.el9\n"
        )
        outputs = {"install_dnf": _out(), "installed": _out(installed), "needs_restarting": _out(rc=0)}
        result = applying._host_result(_entry("h2", "dnf"), outputs, "ok")
        assert result["status"] == "applied" and result["reboot"] == "no"

    def test_failures(self):
        pre = applying._host_result(_entry("h1"), {"health_pre_tcp": _out(failed=True)}, "failed")
        assert pre["status"] == "untouched" and "stopped before the install by: health_pre_tcp" in pre["reasons"][0]
        drift = applying._host_result(_entry("h1"), {"preflight_matches": _out(failed=True)}, "failed")
        assert drift["status"] == "untouched" and "preflight_matches" in drift["reasons"][0]
        unreachable = applying._host_result(_entry("h1"), {}, "unreachable")
        assert unreachable["status"] == "unknown" and "may have changed" in unreachable["reasons"][0]
        post = applying._host_result(_entry("h1"), {**GOOD_APT, "health_post_tcp": _out(failed=True)}, "failed")
        assert post["status"] == "failed" and "health check failed: health_post_tcp" in post["reasons"]
        older = {**GOOD_APT, "installed": _out("ii  libc6:amd64 2.39-0ubuntu8.10\n")}
        stale = applying._host_result(_entry("h1"), older, "ok")
        assert stale["status"] == "failed" and "not at the planned version: libc6:amd64" in stale["reasons"][0]
        half = applying._host_result(
            _entry("h1"), {**GOOD_APT, "installed": _out("iU  libc6:amd64 2.39-0ubuntu8.12\n")}, "ok"
        )
        assert half["status"] == "failed", "a half-configured package is not installed"
        broken = applying._host_result(_entry("h1"), {**GOOD_APT, "install_apt": _out(failed=True)}, "failed")
        assert broken["status"] == "failed" and "install failed" in broken["reasons"]


def _host(name: str, **changes):
    from src.posture.inventory.models import Host

    base = {"name": name, "host_id": name, "fqdn": None, "addresses": ("192.0.2.1",), "groups": (),
            "asset_class": "unknown", "connection": None, "connect_target": "192.0.2.1", "patch_user": "patch",
            "patch_key": True, "health_checks": (("tcp", "22"),)}  # fmt: skip
    return Host(**{**base, **changes})


@pytest.fixture
def approved(configured_home, monkeypatch):
    """A remediation-enabled home with an approved two-host plan, stand-in hosts and runs."""
    from src.posture import scanning
    from src.posture.config.loader import load_posture_config
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.service import ServiceContext

    clock = {"now": NOW}
    ctx = ServiceContext.from_env(now=lambda: clock["now"])
    config_file = ctx.home.config_dir / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0}
    config_file.write_text(yaml.safe_dump(document))
    plan = {"plan_version": 1, "plan_id": "plan-20261114T140000Z-0000abcd", "kind": "packages",
            "created_at": NOW.isoformat(), "expires_at": (NOW + timedelta(hours=72)).isoformat(),
            "selector": "all", "created_by": "alice", "scope_sha256": "cd" * 32,
            "hosts": [_entry("h1"), _entry("h2", "dnf")]}  # fmt: skip
    digest = plans.store(ctx.home, plan, "alice")
    plans.approve(ctx.home, plan["plan_id"], digest, "bob", NOW, load_posture_config(ctx.home).config.remediation)
    hosts = {"h1": _host("h1"), "h2": _host("h2")}
    monkeypatch.setattr(scanning, "_select", lambda c, s, a: "selection")
    monkeypatch.setattr(scanning, "scan_plan", lambda c, sel, a, windows=False: (tuple(hosts.values()), []))
    monkeypatch.setattr(applying, "_sha256", lambda content: "cd" * 32)
    monkeypatch.setattr(applying, "read_limited", lambda path: b"scope")
    good = {"h1": GOOD_APT, "h2": {"install_dnf": _out(), "health_pre_tcp": _out(), "health_post_tcp": _out(),
            "installed": _out("openssl:x86_64 1:3.5.8-2.el9_8\nkernel-core:x86_64 0:5.14.0-570.el9\n")}}  # fmt: skip
    outputs, runs = dict(good), []

    def fake_run(context, selection, playbook, batch, actor, extravars, identity, inputs=None, timeouts=None):
        runs.append(
            {"playbook": playbook, "hosts": [h.name for h in batch], "extravars": extravars, "identity": identity}
        )
        status = {h.name: ("failed" if outputs[h.name].get("_fail") else "ok") for h in batch}
        results = tuple(HostResult(h.name, status[h.name]) for h in batch)
        run_id = f"20261114T14300{len(runs)}Z-0000abcd"
        return RunOutcome(
            run_id, playbook, "successful", 0, results, (), {h.name: outputs[h.name] for h in batch}
        ), None

    monkeypatch.setattr(applying, "_recorded_run", fake_run)
    return ctx, plan["plan_id"], hosts, outputs, runs, config_file, clock


class TestApply:
    def test_applies_exactly_the_plan_in_batches_once(self, approved):
        ctx, plan_id, _, _, runs, _, _ = approved
        result = applying.apply_plan(ctx, plan_id, "carol")
        assert result["status"] == "finished" and [h["status"] for h in result["hosts"]] == ["applied", "applied"]
        assert [r["hosts"] for r in runs] == [["h1"], ["h2"]], "batch_size 1: one host at a time"
        first = runs[0]
        assert first["playbook"] == "remediate_apply.yml" and first["identity"] == "patch"
        assert first["extravars"]["posture_remediate_apply"] == {"h1": ["libc6:amd64=2.39-0ubuntu8.12"]}
        assert first["extravars"]["posture_remediate_health"] == {"h1": [["tcp", "22"]]}
        assert all(k.startswith("posture_remediate") for k in first["extravars"])
        actions = [json.loads(line)["action"] for line in ctx.home.ledger_file.read_text().splitlines()]
        assert actions[-2:] == ["apply_started", "apply_finished"]
        with pytest.raises(applying.PostureError, match="already applied or attempted"):
            applying.apply_plan(ctx, plan_id, "carol")

    def test_halts_when_failures_exceed_the_policy(self, approved):
        ctx, plan_id, _, outputs, runs, _, _ = approved
        outputs["h1"] = {"health_pre_tcp": _out(failed=True), "_fail": True}
        result = applying.apply_plan(ctx, plan_id, "carol")
        assert result["status"] == "halted" and "1 of 1 hosts failed" in result["halted"]
        assert [h["status"] for h in result["hosts"]] == ["untouched", "not_started"] and len(runs) == 1

    def test_one_batch_finishes_before_the_halt_check(self, approved):
        ctx, plan_id, _, outputs, runs, config_file, _ = approved
        document = yaml.safe_load(config_file.read_text())
        document["remediation"].update(max_fail_percentage=50, batch_size=2)
        config_file.write_text(yaml.safe_dump(document))
        outputs["h1"] = {**GOOD_APT, "health_post_tcp": _out(failed=True), "_fail": True}
        result = applying.apply_plan(ctx, plan_id, "carol")
        assert result["status"] == "finished" and [h["status"] for h in result["hosts"]] == ["failed", "applied"]
        assert len(runs) == 1, "1 of 2 failed is 50%, not over 50%"

    def test_a_hold_between_batches_halts(self, approved, monkeypatch):
        ctx, plan_id, hosts, _, runs, _, _ = approved
        real = applying._recorded_run

        def first_batch_then_hold(*args, **kwargs):
            done = real(*args, **kwargs)
            del hosts["h2"]  # an IR hold (or a scope change) after batch 1
            return done

        monkeypatch.setattr(applying, "_recorded_run", first_batch_then_hold)
        result = applying.apply_plan(ctx, plan_id, "carol")
        assert result["status"] == "halted" and "h2 no longer in scope or not runnable" in result["halted"]
        assert [h["status"] for h in result["hosts"]] == ["applied", "not_started"] and len(runs) == 1

    def test_a_rejection_during_the_apply_stops_the_next_batch(self, approved, monkeypatch):
        from src.posture.config.loader import load_posture_config

        ctx, plan_id, _, _, runs, _, _ = approved
        real = applying._recorded_run

        def run_then_reject(*args, **kwargs):
            done = real(*args, **kwargs)
            plans.reject(ctx.home, plan_id, "stop", "dave", NOW, load_posture_config(ctx.home).config.remediation)
            return done

        monkeypatch.setattr(applying, "_recorded_run", run_then_reject)
        result = applying.apply_plan(ctx, plan_id, "carol")
        assert result["status"] == "halted" and "plan is rejected" in result["halted"] and len(runs) == 1

    def test_the_window_closing_mid_apply_halts(self, approved, monkeypatch):
        ctx, plan_id, _, _, runs, config_file, clock = approved
        document = yaml.safe_load(config_file.read_text())
        document["remediation"]["windows"] = [{"days": ["sat"], "start": "14:00", "end": "15:00"}]
        config_file.write_text(yaml.safe_dump(document))
        real = applying._recorded_run

        def slow(*args, **kwargs):
            clock["now"] = NOW + timedelta(hours=1)
            return real(*args, **kwargs)

        monkeypatch.setattr(applying, "_recorded_run", slow)
        result = applying.apply_plan(ctx, plan_id, "carol")
        assert "maintenance window" in result["halted"] and len(runs) == 1

    def test_a_crash_is_recorded_and_verifiable(self, approved, monkeypatch):
        from src.posture.remediation import verify

        ctx, plan_id, _, _, runs, _, _ = approved
        real = applying._recorded_run

        def crash_on_second(*args, **kwargs):
            if runs:
                raise RuntimeError("controller lost")
            return real(*args, **kwargs)

        monkeypatch.setattr(applying, "_recorded_run", crash_on_second)
        with pytest.raises(RuntimeError, match="controller lost"):
            applying.apply_plan(ctx, plan_id, "carol")
        record = applying.applied(ctx, plan_id)
        assert record["halted"].startswith("aborted: RuntimeError")
        assert [h["status"] for h in record["hosts"]] == ["applied", "not_started"]
        (plans.plans_dir(ctx.home) / plan_id / "apply.json").unlink()  # as if killed before it could write
        assert [h["status"] for h in applying.applied(ctx, plan_id)["hosts"]] == ["unknown", "unknown"]
        assert "unknown" in verify.CHANGED

    def test_the_lock_is_taken_before_the_ledger_entry(self, approved):
        ctx, plan_id, _, _, _, _, _ = approved
        applying._start(ctx, plan_id, "ab" * 32, "carol", ["h1"])
        with pytest.raises(plans.PlanError, match="written once"):
            applying._start(ctx, plan_id, "ab" * 32, "erin", ["h1"])
        actions = [json.loads(line)["action"] for line in ctx.home.ledger_file.read_text().splitlines()]
        assert actions.count("apply_started") == 1, "the losing apply leaves no ledger entry"

    def test_one_batch_for_every_host_is_called_out(self, approved):
        ctx, plan_id, _, _, _, config_file, _ = approved
        document = yaml.safe_load(config_file.read_text())
        document["remediation"]["batch_size"] = 10
        config_file.write_text(yaml.safe_dump(document))
        result = applying.apply_plan(ctx, plan_id, "carol")
        assert "could not stop anything" in result["notes"][0]

    @pytest.mark.parametrize(
        ("change", "reason"),
        [
            ({"remediation": {"enabled": False, "max_fail_percentage": 0}}, "remediation is disabled"),
            ({"remediation": {"enabled": True, "max_fail_percentage": 0,
                              "windows": [{"days": ["sun"], "start": "01:00", "end": "02:00"}]}}, "maintenance window"),
            ({"remediation": {"enabled": True, "max_fail_percentage": 0,
                              "freeze_periods": [{"start": "2026-11-14", "end": "2026-11-14", "reason": "audit"}]}},
             "freeze period: audit"),
        ],
    )  # fmt: skip
    def test_policy_gates(self, approved, change, reason):
        ctx, plan_id, _, _, runs, config_file, _ = approved
        document = yaml.safe_load(config_file.read_text())
        document.update(change)
        config_file.write_text(yaml.safe_dump(document))
        with pytest.raises(applying.PostureError, match=reason):
            applying.apply_plan(ctx, plan_id, "carol")
        assert runs == [] and not (plans.plans_dir(ctx.home) / plan_id / "apply-started.json").exists()

    def test_state_gates(self, approved, monkeypatch):
        ctx, plan_id, _, _, runs, _, clock = approved
        clock["now"] = NOW + timedelta(hours=25)
        with pytest.raises(applying.PostureError, match="approval_expired"):
            applying.apply_plan(ctx, plan_id, "carol")
        clock["now"] = NOW
        monkeypatch.setattr(applying, "_sha256", lambda content: "ef" * 32)
        with pytest.raises(applying.PostureError, match="scope changed"):
            applying.apply_plan(ctx, plan_id, "carol")
        assert runs == []

    @pytest.mark.parametrize(
        ("host", "reason"),
        [
            (None, "no longer in scope or not runnable"),
            (_host("h2", connect_target="192.0.2.99"), "is not the host the plan was made for"),
            (_host("h2", patch_user=None), "no patch identity"),
            (_host("h2", health_checks=(), criticality="critical"), "criticality critical needs posture_health_checks"),
            (_host("h2", health_problem="unusable health check"), "unusable health check"),
        ],
    )
    def test_the_host_set_must_be_the_approved_one(self, approved, host, reason):
        ctx, plan_id, hosts, _, runs, _, _ = approved
        if host is None:
            del hosts["h2"]
        else:
            hosts["h2"] = host
        with pytest.raises(applying.PostureError, match=reason):
            applying.apply_plan(ctx, plan_id, "carol")
        assert runs == []


def test_verify_rescans_changed_hosts_and_reads_the_findings(approved, monkeypatch):
    from src.posture import scanning
    from src.posture.remediation import verify

    ctx, plan_id, _, outputs, _, _, _ = approved
    outputs["h2"] = {"health_pre_tcp": _out(failed=True), "_fail": True}
    with pytest.raises(applying.PostureError, match="not been applied"):
        verify.verify_plan(ctx, plan_id, "carol")
    document = yaml.safe_load((ctx.home.config_dir / "posture.yaml").read_text())
    assert document["remediation"]["max_fail_percentage"] == 0
    applying.apply_plan(ctx, plan_id, "carol")
    scanned = []
    monkeypatch.setattr(
        scanning,
        "scan",
        lambda c, sel, actor, layers: scanned.append(sel) or {"results": [{"host": sel, "status": "scanned"}]},
    )
    monkeypatch.setattr(verify, "_state", lambda store, tenant, fp: "fixed")
    result = verify.verify_plan(ctx, plan_id, "carol")
    assert scanned == ["host:h1"], "the untouched host is not rescanned"
    assert result["status"] == "verified" and result["fixed"] == result["addressed"] == 1

    def refuse(c, sel, actor, layers):
        raise applying.PostureError("vulnerability data is stale")

    monkeypatch.setattr(scanning, "scan", refuse)
    stale = verify.verify_plan(ctx, plan_id, "carol")
    assert stale["status"].startswith("not verified") and "stale" in stale["hosts"][0]["scan_detail"]


def test_apply_playbook_installs_exact_versions_only():
    from src.posture.executors.runner import BUILTIN_PLAYBOOKS, PLAYBOOK_DIR

    text = (PLAYBOOK_DIR / "remediate_apply.yml").read_text()
    play = yaml.safe_load(text)[0]
    tasks = {t["name"]: t for t in play["tasks"]}
    assert "remediate_apply.yml" in BUILTIN_PLAYBOOKS
    assert [t["ansible.builtin.import_tasks"] for t in play["pre_tasks"]] == ["scope_pin.yml", "patch_identity.yml"]
    for name, module in (
        ("collect: install_apt", "ansible.builtin.apt"),
        ("collect: install_dnf", "ansible.builtin.dnf"),
    ):
        args = tasks[name][module]
        assert args["state"] == "present" and args["name"] == "{{ posture_specs }}"
        assert args["allow_downgrade"] == "{{ posture_remediate_downgrade | default(false) | bool }}"
    names = list(tasks)
    assert (
        names.index("collect: health_pre_tcp")
        < names.index("collect: install_apt")
        < names.index("collect: health_post_tcp")
    )
    assert (
        names.index("collect: preflight")
        < names.index("collect: preflight_matches")
        < names.index("collect: install_apt")
    )
    assert tasks["collect: install_apt"]["ansible.builtin.apt"]["install_recommends"] is False
    assert tasks["collect: install_dnf"]["ansible.builtin.dnf"]["install_weak_deps"] is False
    assert "follow_redirects: none" in text and "is-active, --quiet, --," in text
    assert "become" not in play and "reboot" not in json.dumps(
        [t for t in play["tasks"] if "ansible.builtin.reboot" in t]
    )
    assert not any("ansible.builtin.reboot" in t for t in play["tasks"]), (
        "posture never reboots (remediation.reboot: never)"
    )


def test_inventory_health_checks():
    from src.posture.inventory.ansible_source import _health_checks

    assert _health_checks([{"tcp": 22}, {"systemd": "sshd.service"}, {"http": "http://127.0.0.1:8080/ok"}]) == {
        "health_checks": (("tcp", "22"), ("systemd", "sshd.service"), ("http", "http://127.0.0.1:8080/ok"))
    }
    for bad in (
        [{"tcp": 70000}],
        [{"http": "http://elsewhere.example/"}],
        [{"tcp": 22, "systemd": "x"}],
        "tcp:22",
        [{"shell": "x"}],
        [{"systemd": "--help"}],
    ):
        assert "health_problem" in _health_checks(bad), bad
    assert _health_checks(None) == {}

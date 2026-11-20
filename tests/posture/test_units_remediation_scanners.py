"""Direct unit tests for small public helpers of the posture package: remediation (approval signatures,
the remediate commands, policy checks, plan listing, ring rollout), stored SBOM locks, scanner helpers
(HardeningKitty reads, SUID ownership, Nuclei ignores, Trivy SBOM, MSRC product mapping), the clock,
IR holds listing, the Ansible PATH, and the tool store (archive extraction, collections paths, the
`current` link).

Signatures use real ssh-keygen keys made in tmp_path. Nothing contacts a host: ring rollouts run with
the playbook runner and host selection monkeypatched.
"""

from __future__ import annotations

import fcntl
import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import warnings
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from src.posture import approval_gate as gate
from src.posture import sboms, scanning, scope, tooling
from src.posture.config.loader import load_posture_config
from src.posture.config.models import ApproverKey, RemediationConfig, ToolStoreConfig
from src.posture.data.vulndb import scanner_env
from src.posture.errors import HoldsError, PostureError, ToolStoreError
from src.posture.home import PostureHome
from src.posture.remediation import apply, approvals, commands, plans, rings
from src.posture.remediation.planner import require_policy
from src.posture.scanners import hardeningkitty as hk
from src.posture.scanners import integrity, nuclei, os_packages, windows_os
from src.posture.service import ServiceContext, holds_list
from src.posture.toolstore import archive, galaxy
from src.posture.toolstore.lockfile import Lockfile
from src.posture.toolstore.store import ToolStore

NOW = datetime(2026, 11, 14, 14, tzinfo=timezone.utc)
AGENT = "mcp client via agent"
PLAN_A = "plan-20261114T130000Z-0000aaaa"
PLAN_B = "plan-20261114T140000Z-0000bbbb"
PLAN_C = "plan-20261114T150000Z-0000cccc"
DUMMY_KEY = "ssh-ed25519 " + "A" * 68
needs_ssh_keygen = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs OpenSSH ssh-keygen")


@pytest.fixture(autouse=True)
def _private_tempdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """signer_of verifies in a tempfile scratch directory: keep it under tmp_path."""
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    return scratch


def _keypair(folder: Path, name: str) -> tuple[Path, str]:
    key = folder / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return key, (folder / f"{name}.pub").read_text().strip()


def _plan(plan_id: str, hosts: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    ready = {"name": "h1", "status": "ready", "apply": ["libc6=2.39-0ubuntu8.12", "openssl=3.0.13-0ubuntu3.5"]}
    return {
        "plan_version": 1, "plan_id": plan_id, "kind": "packages", "created_at": NOW.isoformat(),
        "expires_at": (NOW + timedelta(hours=72)).isoformat(), "selector": "all", "created_by": "agent",
        "hosts": hosts if hosts is not None else [ready, {"name": "h2", "status": "refused", "apply": ["x=1"]}],
    }  # fmt: skip


def _set_remediation(home: Path, remediation: dict[str, Any]) -> None:
    config_file = home / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    config_file.write_text(yaml.safe_dump({**document, "remediation": remediation}))


@pytest.fixture
def remediation_ctx(configured_home: Path) -> ServiceContext:
    """Remediation enabled without approver keys; the clock fixed at NOW."""
    _set_remediation(configured_home, {"enabled": True, "max_fail_percentage": 0})
    return ServiceContext.from_env(now=lambda: NOW)


# --- src/posture/remediation/approvals.py: signer_of -----------------------------------------------


@needs_ssh_keygen
class TestSignerOf:
    def test_names_whichever_configured_key_signed_and_leaves_no_scratch_files(self, tmp_path, _private_tempdir):
        alice, alice_pub = _keypair(tmp_path, "alice")
        bob, bob_pub = _keypair(tmp_path, "bob")
        keys = (ApproverKey(identity="bob@corp", key=bob_pub), ApproverKey(identity="alice@corp", key=alice_pub))
        message = b'{"plan_id":"plan-x","sha256":"ab"}'
        assert approvals.signer_of(keys, approvals.sign(alice, message), message) == "alice@corp"
        assert approvals.signer_of(keys, approvals.sign(bob, message), message) == "bob@corp"
        assert list(_private_tempdir.iterdir()) == []

    def test_another_key_a_changed_message_or_garbage_is_none(self, tmp_path):
        alice, alice_pub = _keypair(tmp_path, "alice")
        mallory, _ = _keypair(tmp_path, "mallory")
        keys = (ApproverKey(identity="alice@corp", key=alice_pub),)
        message = b"approve exactly this"
        assert approvals.signer_of(keys, approvals.sign(mallory, message), message) is None
        assert approvals.signer_of(keys, approvals.sign(alice, message), message + b" and more") is None
        assert approvals.signer_of(keys, b"-----BEGIN SSH SIGNATURE-----\nnot base64\n", message) is None
        assert approvals.signer_of(keys, b"", message) is None


class TestSignerOfWithoutRunningSshKeygen:
    def test_no_keys_or_an_oversized_signature_never_runs_ssh_keygen(self, monkeypatch):
        def refuse(*_args):
            raise AssertionError("ssh-keygen must not run")

        monkeypatch.setattr(approvals, "_keygen", refuse)
        keys = (ApproverKey(identity="alice@corp", key=DUMMY_KEY),)
        assert approvals.signer_of((), b"-----BEGIN SSH SIGNATURE-----", b"m") is None
        assert approvals.signer_of(keys, b"s" * (approvals._SIGNATURE_MAX + 1), b"m") is None

    def test_each_key_is_tried_by_identity_in_the_approval_namespace(self, monkeypatch):
        calls = []

        def fake(args, message, timeout):
            allowed = Path(args[args.index("-f") + 1]).read_text()
            calls.append((args[args.index("-I") + 1], args[args.index("-n") + 1], message, allowed, timeout))
            return subprocess.CompletedProcess(args, 0 if args[args.index("-I") + 1] == "bob@corp" else 1)

        monkeypatch.setattr(approvals, "_keygen", fake)
        keys = (ApproverKey(identity="alice@corp", key=DUMMY_KEY), ApproverKey(identity="bob@corp", key=DUMMY_KEY))
        signature = b"s" * approvals._SIGNATURE_MAX  # exactly at the cap: still checked
        assert approvals.signer_of(keys, signature, b"the record") == "bob@corp"
        assert [c[0] for c in calls] == ["alice@corp", "bob@corp"]
        assert {c[1] for c in calls} == {approvals.NAMESPACE} and {c[2] for c in calls} == {b"the record"}
        line = 'namespaces="' + approvals.NAMESPACE + '" ' + DUMMY_KEY
        assert calls[0][3] == f"alice@corp {line}\nbob@corp {line}\n"

    def test_missing_ssh_keygen_is_an_approval_error(self, monkeypatch):
        monkeypatch.setattr(approvals.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError()))
        with pytest.raises(approvals.ApprovalError, match=r"ssh-keygen \(OpenSSH\) is needed"):
            approvals.signer_of((ApproverKey(identity="alice@corp", key=DUMMY_KEY),), b"sig", b"m")


# --- src/posture/remediation/commands.py: list_plans, approve_requested, needs_key -----------------


class TestListPlans:
    def test_rows_newest_first_with_state_hosts_and_package_count(self, remediation_ctx):
        assert commands.list_plans(remediation_ctx) == {"plans": [], "problems": []}
        home = remediation_ctx.home
        older = plans.store(home, _plan(PLAN_A), "agent")
        newer = plans.store(home, _plan(PLAN_B), "agent")
        policy = load_posture_config(home).config.remediation
        plans.reject(home, PLAN_A, "not now", "alice", NOW, policy)
        listed = commands.list_plans(remediation_ctx)
        assert listed["problems"] == []
        assert [(r["plan_id"], r["state"], r["sha256"]) for r in listed["plans"]] == [
            (PLAN_B, "pending_approval", newer),
            (PLAN_A, "rejected", older),
        ]
        row = listed["plans"][0]
        assert row["ready_hosts"] == ["h1"] and row["packages"] == 2, "refused hosts are not counted"
        assert (row["created_by"], row["selector"], row["problem"]) == ("agent", "all", None)
        assert row["expires_at"] == (NOW + timedelta(hours=72)).isoformat()

    def test_a_damaged_plan_is_reported_without_hiding_the_rest_and_limit_counts_rows(self, remediation_ctx):
        home = remediation_ctx.home
        plans.store(home, _plan(PLAN_A), "agent")
        plans.store(home, _plan(PLAN_B), "agent")
        damaged = plans.plans_dir(home) / PLAN_C
        damaged.mkdir(mode=0o700)
        (damaged / "plan.json").write_text("{broken")
        listed = commands.list_plans(remediation_ctx)
        assert [r["plan_id"] for r in listed["plans"]] == [PLAN_B, PLAN_A]
        assert listed["problems"] == [f"{PLAN_C}: PlanError: plan {PLAN_C} is not valid JSON: refusing it"]
        limited = commands.list_plans(remediation_ctx, limit=1)
        assert [r["plan_id"] for r in limited["plans"]] == [PLAN_B] and len(limited["problems"]) == 1


@pytest.fixture
def gated(approver):
    """alice's key is the approver key; a pending plan and AGENT's approval request for it."""
    _, alice, mallory = approver
    ctx = ServiceContext.from_env(now=lambda: NOW)
    digest = plans.store(ctx.home, _plan(PLAN_B), "agent")
    asked = commands.approval_request(ctx, PLAN_B, digest, AGENT)
    return ctx, asked["approval_request"], alice, mallory


def _signed(request: dict[str, Any], key: Path) -> str:
    return approvals.sign(key, request["message"].encode()).decode()


@needs_ssh_keygen
class TestApproveRequested:
    def test_the_approvers_signature_approves_the_plan_once(self, gated):
        ctx, request, alice, _ = gated
        result = commands.approve_requested(ctx, request["request_id"], _signed(request, alice), AGENT)
        assert result["plan_id"] == PLAN_B and result["state"] == "approved"
        approval = result["approval"]
        assert (approval["signer"], approval["approver"], approval["method"]) == ("alice@corp", AGENT, "signature")
        folder = plans.plans_dir(ctx.home) / PLAN_B
        assert (folder / "approval.sig").read_bytes().startswith(b"-----BEGIN SSH SIGNATURE-----")
        entries = [json.loads(line) for line in ctx.home.ledger_file.read_text().splitlines()]
        assert (entries[-1]["action"], entries[-1]["subject"], entries[-1]["actor"]) == ("plan_approved", PLAN_B, AGENT)
        with pytest.raises(gate.GateError, match="used, or never made"):
            commands.approve_requested(ctx, request["request_id"], _signed(request, alice), AGENT)

    def test_a_signature_stored_on_the_controller_is_found(self, gated):
        ctx, request, alice, _ = gated
        policy = load_posture_config(ctx.home).config.remediation
        gate.sign_stored(ctx.home, request["request_id"], alice, policy.approver_keys, NOW, "alice")
        assert commands.approve_requested(ctx, request["request_id"], None, AGENT)["state"] == "approved"

    def test_another_signer_or_caller_approves_nothing(self, gated):
        ctx, request, alice, mallory = gated
        with pytest.raises(gate.GateError, match="does not verify"):
            commands.approve_requested(ctx, request["request_id"], _signed(request, mallory), AGENT)
        with pytest.raises(gate.GateError, match="made by another caller"):
            commands.approve_requested(ctx, request["request_id"], _signed(request, alice), "someone else")
        with pytest.raises(gate.GateError, match="not signed yet"):
            commands.approve_requested(ctx, request["request_id"], None, AGENT)
        assert commands.list_plans(ctx)["plans"][0]["state"] == "pending_approval"
        assert not (plans.plans_dir(ctx.home) / PLAN_B / "approval.json").exists()

    def test_a_plan_rejected_after_the_request_is_not_approved(self, gated):
        ctx, request, alice, _ = gated
        plans.reject(ctx.home, PLAN_B, "no", "alice", NOW, load_posture_config(ctx.home).config.remediation)
        with pytest.raises(plans.PlanError, match="is rejected"):
            commands.approve_requested(ctx, request["request_id"], _signed(request, alice), AGENT)
        assert commands.list_plans(ctx)["plans"][0]["state"] == "rejected"


def test_approve_requested_needs_approver_keys(remediation_ctx):
    with pytest.raises(gate.GateError, match="approver_keys is not set"):
        commands.approve_requested(remediation_ctx, "apr-0123456789abcdef", "-----BEGIN SSH SIGNATURE-----", AGENT)


class TestNeedsKey:
    def test_true_only_with_approver_keys(self, approver):
        ctx, _, _ = approver
        assert commands.needs_key(ctx) is True

    def test_false_without_keys_or_without_posture_yaml(self, remediation_ctx, tmp_path, monkeypatch):
        assert commands.needs_key(remediation_ctx) is False
        bare = tmp_path / "bare-home"
        bare.mkdir(mode=0o700)
        monkeypatch.setenv("CROWDSENTINEL_POSTURE_HOME", str(bare))
        assert commands.needs_key(ServiceContext.from_env()) is False


# --- src/posture/remediation/planner.py: require_policy -------------------------------------------


class TestRequirePolicy:
    @pytest.mark.parametrize(
        ("policy", "message"),
        [({"enabled": False, "max_fail_percentage": 10}, r"remediation is disabled \(posture.yaml remediation.enabled\)"),
         ({"enabled": True}, "max_fail_percentage is not set: the org must choose it")],
    )  # fmt: skip
    def test_disabled_or_no_chosen_percentage_is_refused(self, policy, message):
        with pytest.raises(PostureError, match=message):
            require_policy(SimpleNamespace(remediation=RemediationConfig(**policy)))

    @pytest.mark.parametrize("percentage", [0, 100])
    def test_enabled_with_any_chosen_percentage_passes(self, percentage):
        config = SimpleNamespace(remediation=RemediationConfig(enabled=True, max_fail_percentage=percentage))
        assert require_policy(config) is None


# --- src/posture/remediation/plans.py: plan_ids ----------------------------------------------------


class TestPlanIds:
    def test_only_plan_ids_newest_first(self, tmp_path):
        home = PostureHome(tmp_path / "home")
        assert list(plans.plan_ids(home)) == [], "no plans directory yet"
        folder = plans.plans_dir(home)
        for name in (PLAN_A, PLAN_C, PLAN_B, f".new-{PLAN_A}", "notes", "plan-20261114T130000Z-XYZ", f"{PLAN_A}x"):
            (folder / name).mkdir(parents=True)
        assert list(plans.plan_ids(home)) == [PLAN_C, PLAN_B, PLAN_A]


# --- src/posture/remediation/rings.py: apply_next_ring ---------------------------------------------

RING_NOW = datetime(2026, 11, 14, 16, tzinfo=timezone.utc)
RING_PLAN = "plan-20261114T160000Z-0000beef"
INSTALLED = {
    "install_apt": {"stdout": "", "rc": 0, "msg": "", "failed": False},
    "installed": {"stdout": "ii  libc6:amd64 2.39-0ubuntu8.12\n", "rc": 0, "msg": "", "failed": False},
    "reboot_file": {"stdout": "", "rc": 0, "msg": "False", "failed": False},
}


def _ring_entry(name: str, ring: str | None, status: str = "ready") -> dict[str, Any]:
    return {
        "name": name, "host_id": name, "connect_target": "192.0.2.1", "pkg_mgr": "apt", "status": status, "ring": ring,
        "transaction": {"upgrades": [{"name": "libc6", "arch": "amd64", "from": "2.39-0ubuntu8.9",
                                      "to": "2.39-0ubuntu8.12"}], "installs": [], "removals": []},
        "apply": ["libc6:amd64=2.39-0ubuntu8.12"], "findings": [], "reasons": [], "notes": [],
    }  # fmt: skip


@pytest.fixture
def ring_rollout(configured_home, monkeypatch):
    """Rings canary (24 h soak) then broad; hosts c1 (canary) and b1 (broad). Nothing is contacted:
    host selection and the playbook runner are replaced, and every run is recorded."""
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.inventory.models import Host

    clock = {"now": RING_NOW}
    ctx = ServiceContext.from_env(now=lambda: clock["now"])
    _set_remediation(configured_home, {"enabled": True, "max_fail_percentage": 0, "approval_ttl_hours": 72,
                                       "rings": [{"name": "canary", "soak_hours": 24}, {"name": "broad"}]})  # fmt: skip
    hosts = {n: Host(name=n, host_id=n, fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
                     connection=None, connect_target="192.0.2.1", patch_user="patch", patch_key=True,
                     health_checks=(("tcp", "22"),)) for n in ("c1", "b1")}  # fmt: skip
    runnable = {"hosts": tuple(hosts.values())}
    monkeypatch.setattr(scanning, "_select", lambda c, s, a: "selection")
    monkeypatch.setattr(scanning, "scan_plan", lambda c, sel, a, windows=False: (runnable["hosts"], []))
    monkeypatch.setattr(apply, "_sha256", lambda content: "cd" * 32)
    monkeypatch.setattr(apply, "read_limited", lambda path: b"scope")
    runs: list[tuple[str, list[str], str]] = []

    def fake_run(context, selection, playbook, batch, actor, extravars, identity="scan", inputs=None, timeouts=None):
        runs.append((playbook, [h.name for h in batch], identity))
        outputs = {} if playbook == rings.HEALTH_PLAYBOOK else {h.name: dict(INSTALLED) for h in batch}
        results, run_id = tuple(HostResult(h.name, "ok") for h in batch), f"20261114T16{len(runs):04d}Z-0000beef"
        return RunOutcome(run_id, playbook, "successful", 0, results, (), outputs), None

    monkeypatch.setattr(apply, "_recorded_run", fake_run)
    monkeypatch.setattr(rings, "_recorded_run", fake_run)

    def approved_plan(entries: list[dict[str, Any]]) -> Any:
        plan = {**_plan(RING_PLAN, entries), "created_at": RING_NOW.isoformat(), "scope_sha256": "cd" * 32,
                "expires_at": (RING_NOW + timedelta(hours=72)).isoformat()}  # fmt: skip
        digest = plans.store(ctx.home, plan, "alice")
        config = load_posture_config(ctx.home).config
        plans.approve(ctx.home, RING_PLAN, digest, "bob", RING_NOW, config.remediation)
        return config

    return SimpleNamespace(ctx=ctx, clock=clock, runs=runs, runnable=runnable, hosts=hosts, plan=approved_plan)


class TestApplyNextRing:
    def test_one_ring_per_call_with_soak_and_health_recheck(self, ring_rollout):
        r = ring_rollout
        config = r.plan([_ring_entry("c1", "canary"), _ring_entry("b1", "broad")])
        first = rings.apply_next_ring(r.ctx, RING_PLAN, "carol", config)
        assert (first["status"], first["ring"], first["next_ring"]) == ("soaking", "canary", "broad")
        assert first["not_before"] == (RING_NOW + timedelta(hours=24)).isoformat()
        assert [(h["host"], h["status"]) for h in first["hosts"]] == [("c1", "applied")]
        assert r.runs == [(apply.PLAYBOOK, ["c1"], "patch")]
        started = json.loads((plans.plans_dir(r.ctx.home) / RING_PLAN / apply.STARTED).read_text())
        assert started["rings"] == [{"ring": "canary", "soak_hours": 24, "hosts": ["c1"]},
                                    {"ring": "broad", "soak_hours": 0, "hosts": ["b1"]}]  # fmt: skip

        with pytest.raises(PostureError, match="ring canary is soaking until"):
            rings.apply_next_ring(r.ctx, RING_PLAN, "carol", config)
        assert len(r.runs) == 1

        r.clock["now"] = RING_NOW + timedelta(hours=24)
        second = rings.apply_next_ring(r.ctx, RING_PLAN, "carol", config)
        assert second["status"] == "finished" and second["ring"] == "broad"
        assert {h["host"]: h["status"] for h in second["hosts"]} == {"c1": "applied", "b1": "applied"}
        assert r.runs[1:] == [(rings.HEALTH_PLAYBOOK, ["c1"], "scan"), (apply.PLAYBOOK, ["b1"], "patch")]
        with pytest.raises(PostureError, match="finished or halted"):
            rings.apply_next_ring(r.ctx, RING_PLAN, "carol", config)

    def test_a_plan_without_ready_hosts_starts_nothing(self, ring_rollout):
        r = ring_rollout
        config = r.plan([_ring_entry("c1", "canary", status="refused")])
        with pytest.raises(PostureError, match=f"plan {RING_PLAN} has no ready host"):
            rings.apply_next_ring(r.ctx, RING_PLAN, "carol", config)
        assert r.runs == [] and not (plans.plans_dir(r.ctx.home) / RING_PLAN / apply.STARTED).exists()

    def test_a_host_gone_from_scope_refuses_before_the_rollout_starts(self, ring_rollout):
        r = ring_rollout
        config = r.plan([_ring_entry("c1", "canary"), _ring_entry("b1", "broad")])
        r.runnable["hosts"] = (r.hosts["c1"],)
        with pytest.raises(PostureError, match="refused, nothing contacted: b1 no longer in scope"):
            rings.apply_next_ring(r.ctx, RING_PLAN, "carol", config)
        assert r.runs == [] and not (plans.plans_dir(r.ctx.home) / RING_PLAN / apply.STARTED).exists()

    def test_the_policy_and_the_running_lock_are_checked_first(self, ring_rollout):
        r = ring_rollout
        config = r.plan([_ring_entry("c1", "canary")])
        disabled = config.model_copy(update={"remediation": config.remediation.model_copy(update={"enabled": False})})
        with pytest.raises(PostureError, match="remediation is disabled"):
            rings.apply_next_ring(r.ctx, RING_PLAN, "carol", disabled)
        with apply._running(r.ctx, RING_PLAN), pytest.raises(PostureError, match="being applied right now"):
            rings.apply_next_ring(r.ctx, RING_PLAN, "carol", config)
        assert r.runs == []


# --- src/posture/sboms.py: host_lock ---------------------------------------------------------------


def _try_lock(path: Path) -> bool:
    fd = os.open(path, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)


class TestHostLock:
    def test_a_private_per_host_lock_held_for_the_block_and_released_on_error(self, tmp_path):
        home = PostureHome(tmp_path / "home")
        lock = home.state_dir / "sboms" / ".web01.corp.example.lock"
        with sboms.host_lock(home, "WEB01.corp.example"):
            assert stat.S_IMODE(lock.stat().st_mode) == 0o600
            assert stat.S_IMODE(lock.parent.stat().st_mode) == 0o700
            assert _try_lock(lock) is False, "held: another writer or reader waits"
        assert _try_lock(lock) is True
        with pytest.raises(RuntimeError), sboms.host_lock(home, "web01.corp.example"):
            raise RuntimeError("writer failed")
        assert _try_lock(lock) is True

    @pytest.mark.parametrize("bad", ["", "../etc", "a/b", ".hidden", "x..y"])
    def test_an_id_that_cannot_name_an_inventory_is_refused(self, tmp_path, bad):
        lock = sboms.host_lock(PostureHome(tmp_path / "home"), bad)
        with pytest.raises(sboms.SbomError, match="cannot name an inventory"), lock:
            pass

    def test_a_symlinked_lock_file_is_never_followed(self, tmp_path):
        home = PostureHome(tmp_path / "home")
        target = tmp_path / "elsewhere"
        target.write_text("untouched")
        (home.state_dir / "sboms").mkdir(parents=True, mode=0o700)
        (home.state_dir / "sboms" / ".db01.lock").symlink_to(target)
        with pytest.raises(OSError), sboms.host_lock(home, "db01"):
            pass
        assert target.read_text() == "untouched"


# --- src/posture/scanners/hardeningkitty.py: reads_of, Check.admin_only ----------------------------


class TestReadsOf:
    def test_each_kind_of_answer(self):
        values = [
            {"p": r"SOFTWARE\Policies\A", "i": "Enabled", "s": "value", "k": "DWord", "v": 1},
            {"p": r"SOFTWARE\Policies\A", "i": "Name", "s": "value", "k": "String", "v": "x"},
            {"p": r"SOFTWARE\Policies\A", "i": "List", "s": "value", "k": "MultiString", "v": ["a", "b"]},
            {"p": r"SOFTWARE\Policies\A", "i": "Blob", "s": "value", "k": "Binary", "v": "AAE="},
            {"p": r"SOFTWARE\Policies\B", "i": "Unset", "s": "missing"},
            {"p": r"SOFTWARE\Policies\C", "i": "NoKey", "s": "nokey"},
            {"p": r"SOFTWARE\Policies\D", "i": "Denied", "s": "denied"},
            {"p": r"SOFTWARE\Policies\D", "i": "Big", "s": "value", "k": "DWord", "v": 1 << 40},
            {"p": r"SOFTWARE\Policies\D", "i": "Kind", "s": "value", "k": "Weird", "v": 1},
        ]
        reads = hk.reads_of(values)
        a = r"software\policies\a"
        assert reads[(a, "enabled")] == hk.Read("value", 1)
        assert reads[(a, "name")] == hk.Read("value", "x")
        assert reads[(a, "list")] == hk.Read("value", ["a", "b"])
        assert reads[(a, "blob")] == hk.Read("value", b"\x00\x01")
        assert reads[(r"software\policies\b", "unset")] == hk.Read("missing", key_missing=False)
        assert reads[(r"software\policies\c", "nokey")] == hk.Read("missing", key_missing=True)
        assert {reads[(r"software\policies\d", i)].state for i in ("denied", "big", "kind")} == {"unreadable"}

    @pytest.mark.parametrize("values", [None, {}, "values", 7, {"p": "A", "i": "B"}])
    def test_anything_but_a_list_reads_nothing(self, values):
        assert hk.reads_of(values) == {}

    def test_malformed_entries_are_skipped_and_the_count_is_capped(self):
        values = [None, "x", {"p": 1, "i": "a"}, {"p": "A"}, {"i": "a"}, ({"p": "T", "i": "t", "s": "missing"})]
        assert list(hk.reads_of(tuple(values))) == [("t", "t")]
        many = [{"p": "K", "i": f"v{n}", "s": "missing"} for n in range(hk.MAX_VALUES + 5)]
        reads = hk.reads_of(many)
        assert len(reads) == hk.MAX_VALUES and ("k", f"v{hk.MAX_VALUES}") not in reads

    def test_paths_and_items_differing_only_in_case_are_one_read_the_last_wins(self):
        values = [
            {"p": "Key", "i": "Item", "s": "missing"},
            {"p": "KEY", "i": "ITEM", "s": "value", "k": "DWord", "v": 2},
        ]
        assert hk.reads_of(values) == {("key", "item"): hk.Read("value", 2)}  # fmt: skip


def _check(path: str, method: str = "Registry", argument: str = "") -> hk.Check:
    return hk.Check(id="1", category="c", name="n", path=path, item="Item", default="", recommended="1",
                    operator="=", severity="medium", method=method, argument=argument)  # fmt: skip


class TestAdminOnly:
    @pytest.mark.parametrize(
        ("path", "admin"),
        [(r"SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg", True),
         (r"System\CurrentControlSet\Services\EventLog\Security", True),
         (r"SYSTEM\CurrentControlSet\Services\NTDS\Parameters\Sub", True),  # a subkey
         (r"SYSTEM\CurrentControlSet\Services\EventLog\SecurityX", False),  # a sibling sharing the prefix
         (r"SYSTEM\CurrentControlSet\Services\EventLog", False),  # the parent
         (r"SOFTWARE\Policies\Microsoft\Windows\EventLog\Security", False)],
    )  # fmt: skip
    def test_keys_only_administrators_open_and_their_subkeys(self, path, admin):
        assert _check(path).admin_only is admin

    def test_an_administrator_method_is_keyed_by_method_not_path(self):
        check = _check(r"SYSTEM\CurrentControlSet\Services\EventLog\Security", method="auditpol", argument="Logon")
        assert check.key == ("auditpol", "logon") and check.admin_only is False


# --- src/posture/scanners/integrity.py: owned_paths ------------------------------------------------


def _owners(*results: dict[str, Any]) -> dict[str, Any]:
    return {"owners": {"results": list(results)}}


class TestOwnedPaths:
    def test_a_successful_lookup_owns_the_path(self):
        outputs = _owners({"item": "/usr/bin/sudo", "rc": 0, "stdout": "sudo: /usr/bin/sudo"},
                          {"item": "/opt/x/run", "rc": 1, "stdout": "no path found"})  # fmt: skip
        assert integrity.owned_paths(outputs, ["/usr/bin/sudo", "/opt/x/run", "/usr/bin/unlooked"]) == {"/usr/bin/sudo"}

    def test_a_diversion_is_not_ownership_but_the_merged_usr_alias_is(self):
        outputs = _owners({"item": "/usr/bin/mount", "rc": 0, "stdout": "diversion by evil from: /usr/bin/mount"},
                          {"item": "/bin/su", "rc": 0, "stdout": "util-linux: /bin/su"})  # fmt: skip
        assert integrity.owned_paths(outputs, ["/usr/bin/mount", "/usr/bin/su", "/usr/local/bin/su"]) == {"/usr/bin/su"}

    def test_glob_characters_are_never_owned(self):
        paths = ["/usr/bin/a*", "/usr/bin/b?", "/usr/bin/c[1]", "/usr/bin/d\\e"]
        outputs = _owners(*({"item": p, "rc": 0, "stdout": "pkg: " + p} for p in paths))
        assert integrity.owned_paths(outputs, paths) == set()

    @pytest.mark.parametrize("outputs", [{}, {"owners": None}, {"owners": {}}, _owners({"item": "/usr/bin/su"})])
    def test_no_lookup_answer_owns_nothing(self, outputs):
        assert integrity.owned_paths(outputs, ["/usr/bin/su"]) == set()


# --- src/posture/scanners/nuclei.py: pack_ignores --------------------------------------------------


class TestPackIgnores:
    def _templates(self, tmp_path: Path, ignore: str | bytes | None) -> Path:
        templates = tmp_path / "templates"
        (templates / "http").mkdir(parents=True)
        (templates / "http" / "weak.yaml").write_text("id: weak\n")
        (templates / "dir.yaml").mkdir()
        (tmp_path / "escape.yaml").write_text("id: outside\n")
        if isinstance(ignore, bytes):
            (templates / nuclei.IGNORE_FILE).write_bytes(ignore)
        elif ignore is not None:
            (templates / nuclei.IGNORE_FILE).write_text(ignore)
        return templates

    def test_valid_tags_and_existing_files_inside_the_release(self, tmp_path):
        document = {"tags": ["local-only", "Upper", "ok_tag", 3, "-dash"],
                    "files": ["http/weak.yaml", "../escape.yaml", str(tmp_path / "escape.yaml"), "missing.yaml",
                              "dir.yaml", 7]}  # fmt: skip
        templates = self._templates(tmp_path, yaml.safe_dump(document))
        assert nuclei.pack_ignores(templates) == (["local-only", "ok_tag"], [templates / "http" / "weak.yaml"])

    @pytest.mark.parametrize(
        "content",
        [None, "tags: [unclosed\n", "- a list\n- not a mapping\n", b"tags: [\xff\xfe]\n", "", "tags: null\n"],
    )
    def test_missing_malformed_or_empty_ignores_nothing(self, tmp_path, content):
        assert nuclei.pack_ignores(self._templates(tmp_path, content)) == ([], [])

    def test_an_oversized_or_symlinked_file_is_ignored(self, tmp_path):
        big = self._templates(tmp_path, "tags: [dos]\n" + "#" * nuclei.MAX_IGNORE_BYTES)
        assert nuclei.pack_ignores(big) == ([], [])
        linked = tmp_path / "linked"
        linked.mkdir()
        real = tmp_path / "real-ignore"
        real.write_text("tags: [dos]\n")
        (linked / nuclei.IGNORE_FILE).symlink_to(real)
        assert nuclei.pack_ignores(linked) == ([], [])


# --- src/posture/scanners/os_packages.py: trivy_sbom -----------------------------------------------


class TestTrivySbom:
    def test_an_offline_os_only_inventory_in_a_minimal_environment(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
        monkeypatch.setenv("TRIVY_DB_REPOSITORY", "registry.example/db")
        home, calls = PostureHome(tmp_path / "home"), []

        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, stdout='{"bomFormat":"CycloneDX"}\n', stderr="")

        rootfs = tmp_path / "collected" / "h1"
        assert os_packages.trivy_sbom(run, Path("/opt/trivy"), rootfs, home) == b'{"bomFormat":"CycloneDX"}\n'
        ((argv, kwargs),) = calls
        assert argv[:2] == ["/opt/trivy", "rootfs"] and argv[-1] == str(rootfs)
        assert {"--skip-db-update", "--offline-scan", "--quiet"} <= set(argv) and "--scanners" not in argv
        assert [argv[argv.index(flag) + 1] for flag in ("--format", "--pkg-types", "--cache-dir")] == [
            "cyclonedx", "os", str(home.root / "cache" / "trivy")]  # fmt: skip
        assert (kwargs["timeout"], kwargs["cwd"]) == (os_packages.SCAN_TIMEOUT, "/")
        assert kwargs["env"] == scanner_env(home, "trivy")
        assert "HTTPS_PROXY" not in kwargs["env"] and "TRIVY_DB_REPOSITORY" not in kwargs["env"]

    @pytest.mark.parametrize(
        ("returncode", "stdout", "stderr", "shown"),
        [(1, "", "FATAL rootfs scan error", "FATAL rootfs scan error"), (0, "  \n", "", ""), (2, "{}", "", "{}"),
         (1, "", "x" * 1000 + "the cause", "x" * 291 + "the cause")],  # only the tail of stderr
    )  # fmt: skip
    def test_a_failed_or_empty_run_is_a_scan_error(self, tmp_path, returncode, stdout, stderr, shown):
        def run(argv, **_kwargs):
            return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr=stderr)

        with pytest.raises(os_packages.ScanError) as raised:
            os_packages.trivy_sbom(run, Path("/opt/trivy"), tmp_path, PostureHome(tmp_path / "home"))
        assert str(raised.value) == f"trivy failed: {shown}"


# --- src/posture/scanners/windows_os.py: map_product -----------------------------------------------


def _identity(product: str, kind: str, build: int, version: str, arch: str = "AMD64") -> dict[str, Any]:
    return {"product_name": product, "installation_type": kind, "build": build, "display_version": version,
            "architecture": arch, "ubr": 1, "apps": []}  # fmt: skip


class TestMapProduct:
    @pytest.mark.parametrize(
        ("identity", "product"),
        [
            (_identity("Windows 10 Pro", "Client", 22631, "23H2"), "Windows 11 Version 23H2 for x64-based Systems"),
            (_identity("Windows 10 Pro", "Client", 21999, "21H2"), "Windows 10 Version 21H2 for x64-based Systems"),
            (_identity("Windows 10 Enterprise LTSC 2019", "Client", 17763, "1809", "x86"),
             "Windows 10 Version 1809 for 32-bit Systems"),
            (_identity("Windows 11 Pro", "Client", 26100, "24H2", "ARM64"),
             "Windows 11 Version 24H2 for ARM64-based Systems"),
            (_identity("Windows Server 2022 Datacenter", "Server Core", 20348, "21H2"),
             "Windows Server 2022 (Server Core installation)"),
            (_identity("Windows Server 2022 Standard", "Server", 25398, "23H2"), "Windows Server 2022, 23H2 Edition"),
            (_identity("Windows Server 2012 R2 Standard", "Server", 9600, ""), "Windows Server 2012 R2"),
        ],
    )  # fmt: skip
    def test_registry_identity_to_msrc_product(self, identity, product):
        assert windows_os.map_product(identity) == product

    def test_a_parsed_inventory_maps(self):
        stdout = json.dumps({"product_name": "Windows Server 2019 Standard", "installation_type": "Server",
                             "current_build": "17763", "ubr": "6189", "display_version": "",
                             "release_id": "1809", "architecture": "AMD64"})  # fmt: skip
        assert windows_os.map_product(windows_os.parse_inventory(stdout)) == "Windows Server 2019"

    @pytest.mark.parametrize(
        ("product", "version", "arch"),
        [("Windows 10 Pro", "22H2", "IA64"), ("Windows 10 Pro", "", "AMD64"), ("Windows 10 Pro", "22h2", "AMD64"),
         ("Windows 8.1 Pro", "2004", "AMD64"), ("Windows Embedded", "22H2", "AMD64")],
    )  # fmt: skip
    def test_what_posture_cannot_map_is_none(self, product, version, arch):
        assert windows_os.map_product(_identity(product, "Client", 19045, version, arch)) is None


# --- src/posture/scope.py: utc_now -----------------------------------------------------------------


def test_utc_now_is_the_current_time_in_utc():
    before = datetime.now(timezone.utc)
    value = scope.utc_now()
    after = datetime.now(timezone.utc)
    assert value.tzinfo is timezone.utc and value.utcoffset() == timedelta(0)
    assert before <= value <= after
    assert ServiceContext(home=PostureHome(Path("/nonexistent"))).now is scope.utc_now, "the service's default clock"


# --- src/posture/service.py: holds_list ------------------------------------------------------------


def _hold(investigation: str, held_at: datetime, released_at: datetime | None = None, **host: Any) -> dict:
    entry = {"investigation_id": investigation, "host": host, "reason": "suspected credential theft",
             "held_by": "analyst@soc", "held_at": held_at.isoformat()}  # fmt: skip
    if released_at is not None:
        entry |= {"released_at": released_at.isoformat(), "released_by": "lead@soc", "evidence_collected": True}
    return entry


@pytest.fixture
def holds_home(configured_home, inventory_file, tmp_path, write_yaml):
    """Points posture.yaml's ir_bridge at tmp_path/ir/holds.json; returns a writer for that file."""
    path = tmp_path / "ir" / "holds.json"

    def configure(holds: list[dict] | None, **bridge: Any) -> Path:
        write_yaml(configured_home / "config" / "posture.yaml", {"config_version": 1,
                   "inventory": {"sources": [str(inventory_file)]}, "ir_bridge": {"holds_file": str(path), **bridge}})  # fmt: skip
        if holds is not None:
            path.parent.mkdir(mode=0o700, exist_ok=True)
            path.write_text(json.dumps({"holds_version": 1, "holds": holds}))
            path.chmod(0o600)
        return path

    return configure


class TestHoldsList:
    def test_not_configured(self, configured_home):
        assert holds_list(ServiceContext.from_env(now=lambda: NOW)) == {
            "path": None, "configured": False, "present": False, "active": 0, "holds": []}  # fmt: skip

    def test_configured_but_no_file_yet(self, holds_home):
        path = holds_home(None)
        listed = holds_list(ServiceContext.from_env(now=lambda: NOW))
        assert listed == {"path": str(path), "configured": True, "present": False, "active": 0, "holds": []}

    def test_a_required_file_that_is_missing_is_an_error(self, holds_home):
        holds_home(None, holds_required=True)
        with pytest.raises(HoldsError, match="holds_required is set"):
            holds_list(ServiceContext.from_env(now=lambda: NOW))

    def test_active_holds_first_then_released_each_oldest_first(self, holds_home):
        """A release in the future still holds; one at exactly `now` has ended."""
        path = holds_home([
            _hold("INV-3", NOW - timedelta(hours=9), released_at=NOW - timedelta(hours=1), name="old01"),
            _hold("INV-2", NOW - timedelta(hours=2), fqdn="web01.corp.example"),
            _hold("INV-1", NOW - timedelta(hours=5), released_at=NOW + timedelta(hours=1), addresses=["192.0.2.10"]),
            _hold("INV-4", NOW - timedelta(hours=8), released_at=NOW, name="db01"),
        ])  # fmt: skip
        listed = holds_list(ServiceContext.from_env(now=lambda: NOW))
        assert (listed["path"], listed["configured"], listed["present"], listed["active"]) == (str(path), True, True, 2)
        assert [(r["investigation_id"], r["active"]) for r in listed["holds"]] == [
            ("INV-1", True), ("INV-2", True), ("INV-3", False), ("INV-4", False)]  # fmt: skip
        released = listed["holds"][2]
        assert released["released_at"] == (NOW - timedelta(hours=1)).isoformat()
        assert (released["released_by"], released["evidence_collected"]) == ("lead@soc", True)
        active = listed["holds"][1]
        assert active["host"] == {"fqdn": "web01.corp.example", "addresses": ()}, "unset host fields are left out"
        assert listed["holds"][0]["host"] == {"addresses": ("192.0.2.10",)}
        assert (active["released_at"], active["released_by"], active["evidence_collected"]) == (None, None, None)
        assert (active["held_by"], active["reason"]) == ("analyst@soc", "suspected credential theft")
        assert active["held_at"] == (NOW - timedelta(hours=2)).isoformat()


# --- src/posture/tooling.py: path_with_posture_first -----------------------------------------------


class TestPathWithPostureFirst:
    def test_the_interpreters_bin_dir_first_and_empty_segments_dropped(self, monkeypatch, tmp_path):
        monkeypatch.setattr(tooling.sys, "executable", str(tmp_path / "venv" / "bin" / "python3"))
        first = str(tmp_path / "venv" / "bin")
        assert tooling.path_with_posture_first("/usr/local/bin:/usr/bin") == f"{first}:/usr/local/bin:/usr/bin"
        assert tooling.path_with_posture_first("::/usr/bin::/bin:") == f"{first}:/usr/bin:/bin"
        assert tooling.path_with_posture_first("") == first

    def test_none_reads_the_environment(self, monkeypatch):
        first = str(tooling.bin_dir())
        monkeypatch.setenv("PATH", "/opt/a:/opt/b")
        assert tooling.path_with_posture_first() == f"{first}:/opt/a:/opt/b"
        monkeypatch.delenv("PATH")
        assert tooling.path_with_posture_first(None) == first


# --- src/posture/toolstore/archive.py: normalise, copy_capped, extract_member ----------------------


class TestNormalise:
    @pytest.mark.parametrize(
        ("name", "normal"),
        [("trivy", "trivy"), ("./trivy", "trivy"), ("./bin/./trivy", "bin/trivy"), ("bin//trivy", "bin/trivy"),
         ("bin/trivy/", "bin/trivy"), ("./", ""), ("", ""), ("../trivy", "../trivy")],
    )  # fmt: skip
    def test_dot_and_empty_segments_are_dropped(self, name, normal):
        assert archive.normalise(name) == normal
        assert archive.normalise("/" + name) != normal, "an absolute name never equals a relative one"


class TestCopyCapped:
    def test_copies_exactly_into_a_new_private_file(self, tmp_path):
        destination = tmp_path / "out"
        archive.copy_capped(io.BytesIO(b"0123456789"), destination, 10)
        assert destination.read_bytes() == b"0123456789" and stat.S_IMODE(destination.stat().st_mode) == 0o600

    def test_one_byte_over_the_cap_is_refused_across_chunks(self, tmp_path, monkeypatch):
        monkeypatch.setattr(archive, "CHUNK", 4)
        archive.copy_capped(io.BytesIO(b"0123456789"), tmp_path / "fits", 10)
        assert (tmp_path / "fits").read_bytes() == b"0123456789"
        with pytest.raises(ToolStoreError, match="over is larger than 9 bytes"):
            archive.copy_capped(io.BytesIO(b"0123456789"), tmp_path / "over", 9)
        assert len((tmp_path / "over").read_bytes()) <= 9

    def test_an_existing_file_or_symlink_is_never_written(self, tmp_path):
        existing = tmp_path / "existing"
        existing.write_bytes(b"keep")
        link = tmp_path / "link"
        link.symlink_to(existing)
        for destination in (existing, link):
            with pytest.raises(FileExistsError):
                archive.copy_capped(io.BytesIO(b"new"), destination, 10)
        assert existing.read_bytes() == b"keep"


def _tar_gz(path: Path, members: dict[str, bytes], symlinks: dict[str, str] | None = None) -> Path:
    with tarfile.open(path, "w:gz") as tar:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(content), 0o755
            tar.addfile(info, io.BytesIO(content))
        for name, target in (symlinks or {}).items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tar.addfile(info)
    return path


def _zip(path: Path, members: list[tuple[str, bytes, int | None]]) -> Path:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # duplicate names are the point of one test
        with zipfile.ZipFile(path, "w") as bundle:
            for name, content, mode in members:
                info = zipfile.ZipInfo(name)
                if mode is not None:
                    info.external_attr = mode << 16
                bundle.writestr(info, content)
    return path


class TestExtractMember:
    def test_tar_member_packed_with_dot_slash(self, tmp_path):
        source = _tar_gz(tmp_path / "t.tar.gz", {"./README": b"r", "./bin/scanner": b"#!/bin/sh\n"})
        archive.extract_member(source, "tar.gz", "bin/scanner", tmp_path / "out", 1024)
        assert (tmp_path / "out").read_bytes() == b"#!/bin/sh\n"
        assert stat.S_IMODE((tmp_path / "out").stat().st_mode) == 0o600
        with pytest.raises(ToolStoreError, match="File exists"):  # never overwritten
            archive.extract_member(source, "tar.gz", "./README", tmp_path / "out", 1024)
        assert (tmp_path / "out").read_bytes() == b"#!/bin/sh\n"

    def test_zip_member(self, tmp_path):
        source = _zip(tmp_path / "t.zip", [("dir/scanner.exe", b"MZ", stat.S_IFREG | 0o755), ("other", b"x", None)])
        archive.extract_member(source, "zip", "./dir/scanner.exe", tmp_path / "out", 1024)
        assert (tmp_path / "out").read_bytes() == b"MZ"

    @pytest.mark.parametrize(
        ("members", "symlinks", "message"),
        [({"other": b"x"}, None, "scanner not found in t.tar.gz"),
         ({"scanner": b"a", "./scanner": b"b"}, None, "scanner appears more than once in t.tar.gz"),
         ({}, {"scanner": "/bin/sh"}, "scanner is not a regular file in t.tar.gz"),
         ({"scanner": b"x" * 11}, None, "scanner is larger than 10 bytes"),
         ({"scanner": b"x", "padding": b"p" * 80}, None, "t.tar.gz expands beyond 8x the 10-byte size cap")],
    )  # fmt: skip
    def test_tar_refusals(self, tmp_path, members, symlinks, message):
        source = _tar_gz(tmp_path / "t.tar.gz", members, symlinks)
        with pytest.raises(ToolStoreError, match=message):
            archive.extract_member(source, "tar.gz", "scanner", tmp_path / "out", 10)
        assert not (tmp_path / "out").exists()

    def test_tar_budget_boundary_is_inclusive(self, tmp_path):
        source = _tar_gz(tmp_path / "t.tar.gz", {"scanner": b"x", "padding": b"p" * 79})
        archive.extract_member(source, "tar.gz", "scanner", tmp_path / "out", 10)
        assert (tmp_path / "out").read_bytes() == b"x"

    @pytest.mark.parametrize(
        ("members", "message"),
        [([("other", b"x", None)], "scanner not found in t.zip"),
         ([("scanner", b"a", None), ("./scanner", b"b", None)], "scanner appears more than once in t.zip"),
         ([("scanner/", b"", None)], "scanner is not a regular file in t.zip"),
         ([("scanner", b"/bin/sh", stat.S_IFLNK | 0o777)], "scanner is not a regular file in t.zip"),
         ([("scanner", b"x" * 11, None)], "scanner is larger than 10 bytes"),
         ([("scanner", b"x", None), ("padding", b"p" * 80, None)], "t.zip expands beyond 8x")],
    )  # fmt: skip
    def test_zip_refusals(self, tmp_path, members, message):
        source = _zip(tmp_path / "t.zip", members)
        with pytest.raises(ToolStoreError, match=message):
            archive.extract_member(source, "zip", "scanner", tmp_path / "out", 10)
        assert not (tmp_path / "out").exists()

    @pytest.mark.parametrize("fmt", ["tar.gz", "zip"])
    def test_an_unreadable_archive_is_a_tool_store_error(self, tmp_path, fmt):
        source = tmp_path / "broken.bin"
        source.write_bytes(b"this is not an archive at all" * 4)
        with pytest.raises(ToolStoreError, match="cannot read broken.bin"):
            archive.extract_member(source, fmt, "scanner", tmp_path / "out", 1024)


# --- src/posture/toolstore/galaxy.py: collections_root, collections_path_value ---------------------


class TestCollectionsPaths:
    def test_the_pinned_tree_lives_under_the_home(self, tmp_path):
        home = PostureHome(tmp_path / "home")
        root = galaxy.collections_root(home)
        assert root == tmp_path / "home" / "ansible" / "collections" and not root.exists(), "naming creates nothing"
        assert galaxy.collection_dir(home, "ansible.posix") == root / "ansible_collections" / "ansible" / "posix"

    def test_the_search_path_puts_the_pinned_tree_before_ansibles_defaults(self, tmp_path):
        home = PostureHome(tmp_path / "home")
        value = galaxy.collections_path_value(home)
        assert value.split(":") == [
            str(galaxy.collections_root(home)), "~/.ansible/collections", "/usr/share/ansible/collections"]  # fmt: skip
        env = galaxy.ansible_env(home)
        assert env["ANSIBLE_COLLECTIONS_PATH"] == env["ANSIBLE_COLLECTIONS_PATHS"] == value


# --- src/posture/toolstore/store.py: ToolStore.current_matches -------------------------------------

SHA = "ab" * 32


def _tool_store(tmp_path: Path) -> ToolStore:
    artifact = {"url": "https://downloads.example/scan/scan.tar.gz", "sha256": SHA, "format": "tar.gz",
                "member": "scanner"}  # fmt: skip
    lock = Lockfile.model_validate({"lock_version": 1, "tools": {"scan": {
        "version": "1.2.3", "license": "Apache-2.0", "distribution": "bundled", "binary": "scanner",
        "provenance": {"checksums_url": "https://downloads.example/scan/checksums.txt"},
        "artifacts": {"linux-x86_64": artifact}}}})  # fmt: skip
    return ToolStore(PostureHome(tmp_path / "home"), lock, ToolStoreConfig())


class TestCurrentMatches:
    @pytest.mark.parametrize(
        ("target", "platform", "matches"),
        [(f"1.2.3/{SHA}", "linux-x86_64", True), (f"1.2.3/{SHA}", "linux-aarch64", False),  # no artefact for it
         (f"1.2.2/{SHA}", "linux-x86_64", False), (f"1.2.3/{'cd' * 32}", "linux-x86_64", False),
         ("1.2.3", "linux-x86_64", False), (f"/abs/1.2.3/{SHA}", "linux-x86_64", False)],
    )  # fmt: skip
    def test_current_must_name_the_locked_version_and_artifact(self, tmp_path, target, platform, matches):
        store, link = _tool_store(tmp_path), tmp_path / "home" / "tool-store" / "scan" / "current"
        link.parent.mkdir(parents=True)
        link.symlink_to(target)
        assert store.current_matches("scan", platform) is matches

    def test_false_without_a_current_link(self, tmp_path):
        store = _tool_store(tmp_path)
        assert store.current_matches("scan", "linux-x86_64") is False
        (tmp_path / "home" / "tool-store" / "scan" / "current").mkdir(parents=True)  # not posture's symlink
        assert store.current_matches("scan", "linux-x86_64") is False

    def test_an_unknown_tool_is_an_error(self, tmp_path):
        with pytest.raises(ToolStoreError, match="unknown tool 'nmap'"):
            _tool_store(tmp_path).current_matches("nmap", "linux-x86_64")

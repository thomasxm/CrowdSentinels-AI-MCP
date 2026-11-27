"""P8 slice 3: rollback plans, remediation jobs and the remediate_* MCP tools. The live rollback
on the lab (Rocky 9 openssl 3.5.8-2 -> 3.5.5-6, curl-minimal el9_8.9 -> el9_8.5, through a signed
rollback plan and the normal apply) is in the commit."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone

import pytest
import yaml
from fastmcp import Client
from fastmcp.exceptions import ToolError

from src.posture.remediation import plans

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")
NOW = datetime(2026, 11, 14, 15, tzinfo=timezone.utc)
DNF_ENTRY = {
    "name": "rocky9", "host_id": "rocky9", "connect_target": "192.0.2.1", "pkg_mgr": "dnf", "status": "ready",
    "transaction": {
        "upgrades": [{"name": "openssl", "arch": "x86_64", "from": "1:3.5.5-6.el9_8", "to": "1:3.5.8-2.el9_8"}],
        "installs": [{"name": "kernel-core", "arch": "x86_64", "from": None, "to": "5.14.0-570.el9"}],
        "removals": [],
    },
    "apply": ["kernel-core-5.14.0-570.el9.x86_64", "openssl-1:3.5.8-2.el9_8.x86_64"],
    "findings": ["aa" * 32], "reasons": [], "notes": [],
}  # fmt: skip


def test_targets_are_the_versions_before_the_apply():
    from src.posture.remediation.rollback import _targets

    assert _targets(DNF_ENTRY) == ["openssl-1:3.5.5-6.el9_8.x86_64"], "installs are kept, not removed"
    apt = {**DNF_ENTRY, "pkg_mgr": "apt", "transaction": {"upgrades": [
        {"name": "libc6", "arch": "amd64", "from": "2.39-0ubuntu8.9", "to": "2.39-0ubuntu8.12"},
        {"name": "tzdata", "arch": "all", "from": "2024a-3", "to": "2025b-0"}], "installs": [], "removals": []}}  # fmt: skip
    assert _targets(apt) == ["libc6:amd64=2.39-0ubuntu8.9", "tzdata=2024a-3"]


DNF_DOWN = [
    "Installed: openssl-1:3.5.5-6.el9_8.x86_64",
    "Removed: openssl-1:3.5.8-2.el9_8.x86_64",
]


def _out(stdout: str = "", rc: int | None = 0, msg: str = "", lines=None, failed: bool = False) -> dict:
    return {"stdout": stdout, "rc": rc, "msg": msg, "lines": lines or [], "failed": failed, "stderr": ""}


@pytest.fixture
def remediating(configured_home, monkeypatch):
    """Remediation enabled, an applied plan for one dnf host, stand-in inventory and runs."""
    from src.posture import scanning
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.inventory.models import Host
    from src.posture.remediation import apply, rollback
    from src.posture.service import ServiceContext

    ctx = ServiceContext.from_env(now=lambda: NOW)
    config_file = ctx.home.config_dir / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0}
    config_file.write_text(yaml.safe_dump(document))
    plan = {"plan_version": 1, "plan_id": "plan-20261114T140000Z-0000abcd", "kind": "packages",
            "created_at": NOW.isoformat(), "expires_at": (NOW + timedelta(hours=72)).isoformat(),
            "selector": "all", "created_by": "alice", "scope_sha256": "cd" * 32, "hosts": [DNF_ENTRY]}  # fmt: skip
    plans.store(ctx.home, plan, "alice")
    host = Host(name="rocky9", host_id="rocky9", fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
                connection=None, connect_target="192.0.2.1", patch_user="patch", patch_key=True,
                health_checks=(("tcp", "22"),))  # fmt: skip
    monkeypatch.setattr(scanning, "_select", lambda c, s, a: "selection")
    monkeypatch.setattr(scanning, "scan_plan", lambda c, sel, a, windows=False: ((host,), []))
    for module in (rollback, apply):
        monkeypatch.setattr(module, "_sha256", lambda content: "cd" * 32)
        monkeypatch.setattr(module, "read_limited", lambda path: b"scope")
    runs = []
    check = {"facts": _out(msg="dnf Rocky 9.8"), "become": _out("0"), "refresh": _out(),
             "simulate_dnf": _out(msg="Check mode: No changes made, but would have if not in check mode", lines=DNF_DOWN),
             "reboot_file": _out(msg="False"), "health": _out(""),
             "disk": _out("F 1 1 A C M\n/d 1 1 9000000 1% /\n/d 1 1 9000000 1% /var\n")}  # fmt: skip
    applied = {"install_dnf": _out(), "health_pre_tcp": _out(), "health_post_tcp": _out(),
               "installed": _out("openssl:x86_64 1:3.5.5-6.el9_8\n"), "needs_restarting": _out(rc=0)}  # fmt: skip

    def fake_run(context, selection, playbook, batch, actor, extravars, identity, inputs=None, timeouts=None):
        runs.append({"playbook": playbook, "extravars": extravars, "identity": identity})
        outputs = {"rocky9": check if playbook == "remediate_check.yml" else applied}
        run_id = f"20261114T15000{len(runs)}Z-0000abcd"
        return RunOutcome(run_id, playbook, "successful", 0, (HostResult("rocky9", "ok"),), (), outputs), None

    monkeypatch.setattr(rollback, "_recorded_run", fake_run)
    monkeypatch.setattr(apply, "_recorded_run", fake_run)
    return ctx, plan["plan_id"], runs


def _mark_applied(ctx, plan_id: str, status: str = "applied") -> None:
    folder = plans.plans_dir(ctx.home) / plan_id
    record = {"plan_id": plan_id, "hosts": [{"host": "rocky9", "status": status, "reasons": []}], "halted": None}
    (folder / "apply.json").write_bytes(plans.canonical(record))


class TestRollback:
    def test_a_never_applied_plan_has_nothing_to_roll_back(self, remediating):
        from src.posture.remediation.rollback import make_rollback

        ctx, plan_id, runs = remediating
        with pytest.raises(Exception, match="never applied"):
            make_rollback(ctx, plan_id, "carol")
        assert runs == []

    def test_untouched_hosts_are_not_rolled_back(self, remediating):
        from src.posture.remediation.rollback import make_rollback

        ctx, plan_id, runs = remediating
        _mark_applied(ctx, plan_id, "untouched")
        with pytest.raises(Exception, match="changed no package"):
            make_rollback(ctx, plan_id, "carol")
        assert runs == []

    def test_rollback_is_a_new_plan_that_needs_approval_and_may_downgrade(self, remediating):
        from src.posture.config.loader import load_posture_config
        from src.posture.remediation import apply
        from src.posture.remediation.rollback import make_rollback

        ctx, plan_id, runs = remediating
        _mark_applied(ctx, plan_id)
        result = make_rollback(ctx, plan_id, "carol")
        check = runs[0]
        assert check["playbook"] == "remediate_check.yml" and check["identity"] == "patch"
        assert check["extravars"]["posture_remediate_exact"] == {"rocky9": ["openssl-1:3.5.5-6.el9_8.x86_64"]}
        plan = result["plan"]
        assert plan["kind"] == "rollback" and plan["rollback_of"] == plan_id
        (host,) = plan["hosts"]
        assert host["status"] == "ready" and host["apply"] == ["openssl-1:3.5.5-6.el9_8.x86_64"]
        assert "kept (installed by the plan, not removed): kernel-core" in host["notes"]
        assert (
            plans.status(ctx.home, plan["plan_id"], NOW, load_posture_config(ctx.home).config.remediation)["state"]
            == "pending_approval"
        )
        with pytest.raises(apply.PostureError, match="pending_approval"):
            apply.apply_plan(ctx, plan["plan_id"], "carol")
        plans.approve(
            ctx.home, plan["plan_id"], result["sha256"], "bob", NOW, load_posture_config(ctx.home).config.remediation
        )
        done = apply.apply_plan(ctx, plan["plan_id"], "carol")
        assert done["hosts"][0]["status"] == "applied"
        assert runs[-1]["extravars"]["posture_remediate_downgrade"] is True

    def test_an_ordinary_plan_never_downgrades(self):
        from src.posture.inventory.models import Host
        from src.posture.remediation.apply import _batch_extravars

        host = Host(
            name="rocky9", host_id="rocky9", fqdn=None, addresses=(), groups=(), asset_class="unknown", connection=None
        )
        assert _batch_extravars([DNF_ENTRY], {"rocky9": host})["posture_remediate_downgrade"] is False

    def test_a_version_gone_from_the_repositories_refuses_the_host(self, remediating, monkeypatch):
        from src.posture.remediation import rollback

        ctx, plan_id, runs = remediating
        _mark_applied(ctx, plan_id)
        real = rollback._recorded_run

        def gone(*args, **kwargs):
            outcome, warning = real(*args, **kwargs)
            outcome.outputs["rocky9"]["simulate_dnf"] = _out(
                rc=1, msg="No package openssl-1:3.5.5-6 available.", failed=True
            )
            return outcome, warning

        monkeypatch.setattr(rollback, "_recorded_run", gone)
        (host,) = rollback.make_rollback(ctx, plan_id, "carol")["plan"]["hosts"]
        assert host["status"] == "refused" and "restore from a snapshot" in host["reasons"][-1]


def test_check_playbook_downgrades_only_in_exact_mode():
    from src.posture.executors.runner import PLAYBOOK_DIR

    play = yaml.safe_load((PLAYBOOK_DIR / "remediate_check.yml").read_text())[0]
    sims = [t for t in play["tasks"] if t["name"] in {"collect: simulate_apt", "collect: simulate_dnf"}]
    exact = [t for t in sims if "posture_exact" in t["when"]]
    latest = [t for t in sims if "posture_packages" in t["when"]]
    assert len(exact) == len(latest) == 2 and all(t["check_mode"] is True for t in sims)
    assert all(
        next(v for k, v in t.items() if k.startswith("ansible.builtin."))["allow_downgrade"] is True for t in exact
    )
    assert all(
        "allow_downgrade" not in next(v for k, v in t.items() if k.startswith("ansible.builtin.")) for t in latest
    )
    apply_text = (PLAYBOOK_DIR / "remediate_apply.yml").read_text()
    assert apply_text.count('allow_downgrade: "{{ posture_remediate_downgrade | default(false) | bool }}"') == 4


class TestJobs:
    def test_unknown_kinds_are_refused(self, configured_home):
        from src.posture import jobs
        from src.posture.service import ServiceContext

        with pytest.raises(jobs.JobError, match="unknown remediation job"):
            jobs.queue_remediation(ServiceContext.from_env(), "remediate_approve", "t", plan_id="x")

    def test_a_queued_plan_runs_through_run_one(self, configured_home, monkeypatch):
        from src.posture import jobs
        from src.posture.remediation import commands
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        monkeypatch.setattr(jobs, "kick", lambda c: "test")
        seen = {}

        def fake_plan(context, selector, actor, criteria, acknowledged, layer="os_packages"):
            seen.update(selector=selector, actor=actor, kev=criteria.kev_only)
            return {"plan_id": "plan-x", "sha256": "ab" * 32, "status": "pending approval: 1 host(s) ready",
                    "plan": {"hosts": [{"name": "h", "status": "ready"}]}, "not_planned": []}  # fmt: skip

        monkeypatch.setattr(commands, "plan", fake_plan)
        from src.posture.remediation.planner import Criteria

        queued = jobs.queue_remediation(ctx, "remediate_plan", "mcp:alice", selector="group:linux",
                                        criteria=Criteria(kev_only=True).to_dict())  # fmt: skip
        done = jobs.run_one(ctx, queued["job_id"])
        assert done["status"] == "finished" and done["result"]["plan_id"] == "plan-x"
        assert seen == {"selector": "group:linux", "actor": f"mcp:alice (job {queued['job_id']})", "kev": True}
        entries = [json.loads(line)["action"] for line in ctx.home.ledger_file.read_text().splitlines()]
        assert "remediate_plan_queued" in entries


def _enable(home) -> None:
    config_file = home / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0}
    config_file.write_text(yaml.safe_dump(document))


@pytest.mark.asyncio
async def test_mcp_remediation_tools_exist_only_when_enabled_and_approve_only_signed(configured_home, monkeypatch):
    from src.posture import jobs
    from src.posture.server import build_server

    async with Client(build_server()) as client:
        assert not [t for t in await client.list_tools() if t.name.startswith("remediate_")]
    _enable(configured_home)
    monkeypatch.setattr(jobs, "kick", lambda c: "test")
    async with Client(build_server()) as client:
        tools = {t.name: t for t in await client.list_tools()}
        remediation = sorted(n for n in tools if n.startswith("remediate_"))
        assert remediation == ["remediate_apply", "remediate_approval_request", "remediate_approve", "remediate_list",
                               "remediate_plan", "remediate_plan_show", "remediate_reject", "remediate_rollback",
                               "remediate_status", "remediate_ticket", "remediate_ticket_sync",
                               "remediate_verify"]  # fmt: skip
        with pytest.raises(
            ToolError, match="needs remediation.approver_keys"
        ):  # no keys: a person approves at a terminal
            await client.call_tool("remediate_approval_request", {"plan_id": "plan-20261114T140000Z-0000abcd",
                                                                  "sha256": "ab" * 32})  # fmt: skip
        with pytest.raises(ToolError, match="approver_keys is not set"):
            await client.call_tool("remediate_approve", {"request_id": "apr-0123456789abcdef"})
        assert tools["remediate_apply"].annotations.destructiveHint is True
        assert tools["remediate_plan_show"].annotations.readOnlyHint is True
        with pytest.raises(ToolError, match="confirm_all"):
            await client.call_tool("remediate_plan", {"selector": "all"})
        with pytest.raises(ToolError, match="fingerprints"):
            await client.call_tool("remediate_plan", {"selector": "group:linux", "fingerprints": ["abc"]})
        with pytest.raises(ToolError, match="no plan"):
            await client.call_tool("remediate_apply", {"plan_id": "plan-20261114T140000Z-0000abcd"})
        queued = json.loads((await client.call_tool("remediate_plan", {"selector": "group:linux"}))[0].text)
        assert queued["kind"] == "remediate_plan" and queued["status"] == "queued"


@pytest.mark.asyncio
async def test_remediate_status_is_the_same_over_mcp_and_the_cli(remediating, monkeypatch, capsys):
    """`status` lives in the remediation commands (an MCP tool never runs CLI code); both front
    ends return the plan's state and its stored apply outcome."""
    from src.cli.main import main
    from src.posture.server import build_server

    ctx, plan_id, _runs = remediating
    _mark_applied(ctx, plan_id)
    async with Client(build_server()) as client:
        over_mcp = json.loads((await client.call_tool("remediate_status", {"plan_id": plan_id}))[0].text)
    monkeypatch.setattr(sys, "argv", ["crowdsentinel", "posture", "remediate", "status", plan_id, "-o", "json"])
    with pytest.raises(SystemExit) as exit_info:
        main()
    over_cli = json.loads(capsys.readouterr().out)

    assert exit_info.value.code == 0
    assert over_mcp["plan_id"] == plan_id
    assert over_mcp["apply"]["hosts"] == [{"host": "rocky9", "status": "applied", "reasons": []}]
    assert {k: over_cli[k] for k in over_mcp} == over_mcp


class TestReviewFixes:
    def test_editing_the_kind_to_rollback_makes_the_plan_tampered(self, remediating):
        from src.posture.config.loader import load_posture_config
        from src.posture.remediation import apply

        ctx, plan_id, runs = remediating
        policy = load_posture_config(ctx.home).config.remediation
        plans.approve(ctx.home, plan_id, plans.load(ctx.home, plan_id)[1], "bob", NOW, policy)
        path = plans.plans_dir(ctx.home) / plan_id / "plan.json"
        path.write_bytes(path.read_bytes().replace(b'"kind":"packages"', b'"kind":"rollback"'))
        assert plans.status(ctx.home, plan_id, NOW, policy)["state"] == "tampered"
        with pytest.raises(apply.PostureError, match="tampered"):
            apply.apply_plan(ctx, plan_id, "carol")
        assert runs == []

    def test_an_ordinary_plan_is_applied_without_downgrade(self, remediating):
        from src.posture.config.loader import load_posture_config
        from src.posture.remediation import apply

        ctx, plan_id, runs = remediating
        plans.approve(
            ctx.home,
            plan_id,
            plans.load(ctx.home, plan_id)[1],
            "bob",
            NOW,
            load_posture_config(ctx.home).config.remediation,
        )
        apply.apply_plan(ctx, plan_id, "carol")
        assert (
            runs[-1]["playbook"] == "remediate_apply.yml"
            and runs[-1]["extravars"]["posture_remediate_downgrade"] is False
        )

    def test_a_running_apply_is_not_mistaken_for_a_killed_one(self, remediating):
        from src.posture.remediation import apply, verify
        from src.posture.remediation.rollback import make_rollback

        ctx, plan_id, _ = remediating
        apply._start(ctx, plan_id, "ab" * 32, "carol", ["rocky9"])
        with apply._running(ctx, plan_id):
            record = apply.applied(ctx, plan_id)
            assert record["in_progress"] and record["hosts"][0]["status"] == "in_progress"
            with pytest.raises(apply.PostureError, match="being applied right now"):
                verify.verify_plan(ctx, plan_id, "carol")
            with pytest.raises(apply.PostureError, match="being applied right now"):
                make_rollback(ctx, plan_id, "carol")
        killed = apply.applied(ctx, plan_id)
        assert killed["halted"].startswith("killed") and killed["hosts"][0]["status"] == "unknown"
        assert killed["reported_by"].startswith("the hosts")

    def test_verify_after_a_rollback_does_not_claim_verified(self, remediating, monkeypatch):
        from src.posture import scanning
        from src.posture.config.loader import load_posture_config
        from src.posture.remediation import apply, verify
        from src.posture.remediation.rollback import make_rollback

        ctx, plan_id, _ = remediating
        _mark_applied(ctx, plan_id)
        result = make_rollback(ctx, plan_id, "carol")
        plans.approve(
            ctx.home, result["plan_id"], result["sha256"], "bob", NOW, load_posture_config(ctx.home).config.remediation
        )
        apply.apply_plan(ctx, result["plan_id"], "carol")
        monkeypatch.setattr(
            scanning, "scan", lambda c, sel, actor, layers: {"results": [{"host": "rocky9", "status": "scanned"}]}
        )
        checked = verify.verify_plan(ctx, result["plan_id"], "carol")
        assert checked["status"].startswith("rescanned: this plan addressed no findings")

    def test_jobs_validate_plan_ids_and_ledger_remediation_cancels(self, configured_home, monkeypatch):
        from src.posture import jobs
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        monkeypatch.setattr(jobs, "kick", lambda c: "test")
        with pytest.raises(jobs.JobError, match="plan_id"):
            jobs.queue_remediation(ctx, "remediate_verify", "t", plan_id="../../etc")
        queued = jobs.queue_remediation(ctx, "remediate_verify", "t", plan_id="plan-20261114T140000Z-0000abcd")
        jobs.cancel(ctx, queued["job_id"], "t")
        actions = [json.loads(line)["action"] for line in ctx.home.ledger_file.read_text().splitlines()]
        assert actions[-1] == "remediate_verify_cancelled"

    def test_host_reported_facts_are_bounded(self):
        from src.posture.inventory.models import Host
        from src.posture.remediation.planner import _host_entry

        host = Host(name="h", host_id="h", fqdn=None, addresses=(), groups=(), asset_class="unknown", connection=None)
        entry = _host_entry(
            host, {"facts": _out(msg="apt Ubuntu​<script>alert(1)</script> 24.04")}, {"packages": [], "findings": []}
        )
        assert entry["pkg_mgr"] == "apt" and "<" not in entry["os"] and len(entry["os"]) <= 65


@pytest.mark.asyncio
async def test_mcp_apply_refuses_a_stored_unapproved_plan(configured_home, monkeypatch):
    from src.posture.server import build_server
    from src.posture.service import ServiceContext

    _enable(configured_home)
    ctx = ServiceContext.from_env()
    plan = {"plan_version": 1, "plan_id": "plan-20261114T140000Z-0000beef", "kind": "packages",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=72)).isoformat(),
            "selector": "all", "created_by": "llm", "scope_sha256": "cd" * 32, "hosts": [DNF_ENTRY]}  # fmt: skip
    plans.store(ctx.home, plan, "llm")
    async with Client(build_server()) as client:
        with pytest.raises(ToolError, match="pending_approval"):
            await client.call_tool("remediate_apply", {"plan_id": plan["plan_id"]})
        shown = json.loads((await client.call_tool("remediate_plan_show", {"plan_id": plan["plan_id"]}))[0].text)
    assert shown["state"] == "pending_approval"

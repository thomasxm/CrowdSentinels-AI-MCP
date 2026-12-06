"""P8 slice 1: remediation planning, plan storage and approval (src/posture/remediation/). The apt
and dnf outputs below are as the modules returned them in check mode on Ubuntu 24.04 and Rocky 9
(2026-11-14); the live plan/approve run is in the commit."""

from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from src.posture.config.models import ApproverKey, RemediationConfig
from src.posture.remediation import plans, transactions
from src.posture.remediation.planner import Criteria

NOW = datetime(2026, 11, 14, 14, tzinfo=timezone.utc)
POLICY = RemediationConfig(enabled=True, max_fail_percentage=0)
APT = """Reading package lists...
The following packages will be upgraded:
  libc-bin libc6 perl-base
Inst perl-base [5.38.2-3.2ubuntu0.6] (5.38.2-3.2ubuntu0.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Conf perl-base (5.38.2-3.2ubuntu0.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst libc6 [2.39-0ubuntu8.9] (2.39-0ubuntu8.12 Ubuntu:24.04/noble-updates [amd64])
Inst libc-bin [2.39-0ubuntu8.9] (2.39-0ubuntu8.12 Ubuntu:24.04/noble-updates [amd64])
3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."""
DNF = [
    "Installed: openssl-1:3.5.8-2.el9_8.x86_64",
    "Installed: openssl-libs-1:3.5.8-2.el9_8.x86_64",
    "Removed: openssl-1:3.5.5-2.el9_8.x86_64",
    "Removed: openssl-libs-1:3.5.5-2.el9_8.x86_64",
]


class TestTransactions:
    def test_apt_upgrades(self):
        found = transactions.parse_apt(APT)
        assert [(c.name, c.old, c.new, c.arch) for c in found.upgrades][0] == (
            "perl-base", "5.38.2-3.2ubuntu0.6", "5.38.2-3.2ubuntu0.7", "amd64"
        )  # fmt: skip
        assert len(found.upgrades) == 3 and not found.installs and not found.removals and found.unparsed == 0

    def test_apt_installs_removals_multiarch_and_unusable_lines(self):
        found = transactions.parse_apt(
            "Inst libnew1 (1.0-1 Debian:12/stable [amd64])\nRemv gone [2.0-1]\n"
            "Inst libc6:i386 [2.36-9] (2.36-9+deb12u9 Debian:12/stable [i386]) []\n"
            "Inst $(x) [1] (2 a [amd64])\nInst libc6:amd64 [1] (2 a [i386])"
        )
        assert [c.name for c in found.installs] == ["libnew1"] and [c.name for c in found.removals] == ["gone"]
        assert [(c.name, c.arch) for c in found.upgrades] == [("libc6", "i386")]
        assert found.unparsed == 2, "a name the apply step could not pass back, or a mismatched arch, is never taken"

    def test_apt_lines_with_several_dependency_notes_are_read(self):
        # Ubuntu 24.04, 2026-11-21: a PAM update ends with two notes; reading one only refused the whole host
        found = transactions.parse_apt(
            "Inst libpam-modules-bin [1.5.3-5ubuntu5.1] (1.5.3-5ubuntu5.7 Ubuntu:24.04/noble-updates, "
            "Ubuntu:24.04/noble-security [amd64]) [libpam-modules:amd64 on libpam-modules-bin:amd64] [libpam-modules:amd64 ]\n"
            "Inst libnew1 (1.0-1 Debian:12/stable [amd64]) [a:amd64 on b:amd64] [a:amd64 ]\n"
            "Remv gone [2.0-1] [libx:amd64 ]"
        )
        assert [(c.name, c.old, c.new, c.arch) for c in found.upgrades] == [
            ("libpam-modules-bin", "1.5.3-5ubuntu5.1", "1.5.3-5ubuntu5.7", "amd64")
        ]
        assert [c.name for c in found.installs] == ["libnew1"] and [c.name for c in found.removals] == ["gone"]
        assert found.unparsed == 0

    def test_anything_after_the_notes_is_still_refused(self):
        found = transactions.parse_apt(
            "Inst a [1] (2 x [amd64]) [n:amd64 ] ; rm -rf /\nInst b [1] (2 x [amd64]) [n:amd64 ]]\nRemv c [1] trailing"
        )
        assert not found.upgrades and not found.removals and found.unparsed == 3

    def test_dnf_pairs_installed_and_removed(self):
        found = transactions.parse_dnf(
            DNF + ["Installed: kernel-core-5.14.0-570.el9.x86_64", "Removed: oldpkg-1.0-1.el9.noarch", "junk"]
        )
        assert [(c.name, c.old, c.new) for c in found.upgrades] == [
            ("openssl", "1:3.5.5-2.el9_8", "1:3.5.8-2.el9_8"),
            ("openssl-libs", "1:3.5.5-2.el9_8", "1:3.5.8-2.el9_8"),
        ]
        assert [c.name for c in found.installs] == ["kernel-core"] and [c.name for c in found.removals] == ["oldpkg"]
        assert found.unparsed == 1


def _plan(plan_id: str = "plan-20261114T140000Z-0000abcd", hours: int = 72) -> dict:
    return {
        "plan_version": 1, "plan_id": plan_id, "kind": "packages", "created_at": NOW.isoformat(),
        "expires_at": (NOW + timedelta(hours=hours)).isoformat(), "selector": "all", "created_by": "alice",
        "hosts": [{"name": "h1", "status": "ready", "apply": ["libc6=2.39-0ubuntu8.12"], "findings": ["ab" * 32]}],
    }  # fmt: skip


@pytest.fixture
def home(posture_home):
    from src.posture.service import ServiceContext

    return ServiceContext.from_env().home


class TestPlanStore:
    def test_stored_once_with_its_hash_in_the_ledger(self, home):
        digest = plans.store(home, _plan(), "alice")
        document, again = plans.load(home, _plan()["plan_id"])
        assert again == digest and document["hosts"][0]["apply"] == ["libc6=2.39-0ubuntu8.12"]
        with pytest.raises(plans.PlanError, match="already exists"):
            plans.store(home, _plan(), "alice")
        entries = [json.loads(line) for line in home.ledger_file.read_text().splitlines()]
        assert entries[-1]["action"] == "plan_created" and entries[-1]["detail"]["sha256"] == digest
        assert oct((plans.plans_dir(home) / _plan()["plan_id"] / "plan.json").stat().st_mode & 0o777) == "0o600"
        assert not list(plans.plans_dir(home).glob(".new-*")), "staged atomically"

    def test_approval_needs_exactly_the_plan_hash(self, home):
        plan_id = _plan()["plan_id"]
        digest = plans.store(home, _plan(), "alice")
        with pytest.raises(plans.PlanError, match="not the one given"):
            plans.approve(home, plan_id, "0" * 64, "bob", NOW, POLICY)
        with pytest.raises(plans.PlanError, match="64-character"):
            plans.approve(home, plan_id, "latest", "bob", NOW, POLICY)
        record = plans.approve(home, plan_id, digest.upper(), "bob", NOW, POLICY)
        assert record["approver"] == "bob" and record["expires_at"] == (NOW + timedelta(hours=24)).isoformat()
        assert plans.status(home, plan_id, NOW, POLICY)["state"] == "approved"
        assert plans.status(home, plan_id, NOW + timedelta(hours=25), POLICY)["state"] == "approval_expired"
        with pytest.raises(plans.PlanError, match="only a pending plan"):
            plans.approve(home, plan_id, digest, "bob", NOW, POLICY)

    def test_an_approval_never_outlives_its_plan(self, home):
        digest = plans.store(home, _plan(hours=2), "alice")
        record = plans.approve(home, _plan()["plan_id"], digest, "bob", NOW, POLICY)
        assert record["expires_at"] == (NOW + timedelta(hours=2)).isoformat()

    def test_expired_rejected_and_tampered_plans(self, home):
        first, second = _plan(), _plan("plan-20261114T140000Z-0000beef")
        plans.store(home, first, "alice")
        digest = plans.store(home, second, "alice")
        late = NOW + timedelta(hours=73)
        assert plans.status(home, first["plan_id"], late, POLICY)["state"] == "expired"
        with pytest.raises(plans.PlanError, match="only a pending plan"):
            plans.approve(home, first["plan_id"], plans.load(home, first["plan_id"])[1], "bob", late, POLICY)
        plans.reject(home, first["plan_id"], "no", "bob", NOW, POLICY)
        assert plans.status(home, first["plan_id"], NOW, POLICY)["state"] == "rejected"
        plans.approve(home, second["plan_id"], digest, "bob", NOW, POLICY)
        path = plans.plans_dir(home) / second["plan_id"] / "plan.json"
        path.write_bytes(path.read_bytes().replace(b"libc6=", b"evil6="))
        assert plans.status(home, second["plan_id"], NOW, POLICY)["state"] == "tampered"

    def test_files_alone_cannot_approve_or_extend(self, home):
        """Writing approval.json by hand (no ledger entry), or editing its expiry, counts for nothing."""
        plan_id = _plan()["plan_id"]
        digest = plans.store(home, _plan(), "alice")
        forged = {"plan_id": plan_id, "sha256": digest, "approver": "mallory", "approved_at": NOW.isoformat(),
                  "expires_at": (NOW + timedelta(hours=5)).isoformat(), "method": "terminal"}  # fmt: skip
        target = plans.plans_dir(home) / plan_id / "approval.json"
        target.write_bytes(plans.canonical(forged))
        state = plans.status(home, plan_id, NOW, POLICY)
        assert state["state"] == "tampered" and "plan_approved" in state["problem"]
        target.unlink()
        record = plans.approve(home, plan_id, digest, "bob", NOW, POLICY)
        target.write_bytes(plans.canonical({**record, "expires_at": (NOW + timedelta(days=30)).isoformat()}))
        assert plans.status(home, plan_id, NOW, POLICY)["state"] == "tampered"

    def test_a_plan_replaced_after_it_was_recorded_is_tampered(self, home):
        plan_id = _plan()["plan_id"]
        plans.store(home, _plan(), "alice")
        path = plans.plans_dir(home) / plan_id / "plan.json"
        path.write_bytes(plans.canonical({**_plan(), "selector": "all-of-it"}))
        state = plans.status(home, plan_id, NOW, POLICY)
        assert state["state"] == "tampered" and "ledger recorded" in state["problem"]

    def test_ids_links_and_odd_records_are_refused(self, home, tmp_path):
        with pytest.raises(plans.PlanError, match="not a plan id"):
            plans.load(home, "../../etc")
        plan_id = _plan()["plan_id"]
        plans.store(home, _plan(), "alice")
        target = plans.plans_dir(home) / plan_id / "approval.json"
        (tmp_path / "elsewhere.json").write_text("{}")
        target.symlink_to(tmp_path / "elsewhere.json")
        with pytest.raises(plans.PlanError, match="cannot be read safely"):
            plans.status(home, plan_id, NOW, POLICY)
        target.unlink()
        (plans.plans_dir(home) / plan_id / "rejection.json").write_text("null")
        with pytest.raises(plans.PlanError, match="not a record of this plan"):
            plans.status(home, plan_id, NOW, POLICY)
        other = plans.plans_dir(home) / "plan-20261114T140000Z-0000cafe"
        other.symlink_to(plans.plans_dir(home) / plan_id)
        with pytest.raises(plans.PlanError, match="not a plain directory"):
            plans.load(home, other.name)


def _keypair(folder: Path, name: str) -> tuple[Path, str]:
    key = folder / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return key, (folder / f"{name}.pub").read_text().strip()


class TestSignedApproval:
    def test_only_a_configured_key_approves_and_the_signature_is_rechecked(self, home, tmp_path):
        alice, alice_pub = _keypair(tmp_path, "alice")
        mallory, _ = _keypair(tmp_path, "mallory")
        policy = RemediationConfig(enabled=True, max_fail_percentage=0,
                                   approver_keys=[ApproverKey(identity="alice@corp", key=alice_pub)])  # fmt: skip
        plan_id = _plan()["plan_id"]
        digest = plans.store(home, _plan(), "agent")
        with pytest.raises(plans.PlanError, match="--key"):
            plans.approve(home, plan_id, digest, "agent", NOW, policy)
        with pytest.raises(plans.PlanError, match="not one of remediation.approver_keys"):
            plans.approve(home, plan_id, digest, "agent", NOW, policy, mallory)
        record = plans.approve(home, plan_id, digest, "alice", NOW, policy, alice)
        assert record["signer"] == "alice@corp" and record["method"] == "signature"
        assert plans.status(home, plan_id, NOW, policy)["state"] == "approved"
        sig = plans.plans_dir(home) / plan_id / "approval.sig"
        sig.write_bytes(sig.read_bytes().replace(b"A", b"B", 1))
        state = plans.status(home, plan_id, NOW, policy)
        assert state["state"] == "tampered" and "signature does not verify" in state["problem"]

    def test_terminal_confirmation(self, monkeypatch):
        from src.posture import cli_remediate
        from src.posture.errors import PostureError

        monkeypatch.setattr("sys.stdin.isatty", lambda: False)
        with pytest.raises(PostureError, match="interactive terminal"):
            cli_remediate._confirm_at_terminal("plan-x", "ab" * 32)
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        monkeypatch.setattr("sys.stdout.isatty", lambda: True)
        monkeypatch.setattr("builtins.input", lambda prompt: "ABABABABABAB")
        cli_remediate._confirm_at_terminal("plan-x", "ab" * 32)
        monkeypatch.setattr("builtins.input", lambda prompt: "abababababa")
        with pytest.raises(PostureError, match="did not match"):
            cli_remediate._confirm_at_terminal("plan-x", "ab" * 32)


def _host(name: str, patch: bool = True, host_id: str | None = None):
    from src.posture.inventory.models import Host

    return Host(
        name=name, host_id=host_id or name, fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
        connection=None, connect_target="192.0.2.1", patch_user="patch" if patch else None, patch_key=patch,
    )  # fmt: skip


def _out(stdout: str = "", rc: int | None = 0, msg: str = "", lines=None, failed: bool = False) -> dict:
    return {"stdout": stdout, "rc": rc, "msg": msg, "lines": lines or [], "failed": failed, "stderr": ""}


DF = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 50 9000000 1% /\n/dev/sda1 100 50 9000000 1% /\n"


def _apt_outputs(**override) -> dict:
    found = {
        "facts": _out(msg="apt Ubuntu 24.04"),
        "become": _out("0"),
        "refresh": _out(),
        "simulate_apt": _out(APT, rc=None),
        "reboot_file": _out(msg="False"),
        "disk": _out(DF),
        "health": _out(""),
    }
    return {**found, **override}


@pytest.fixture
def planning(configured_home, monkeypatch):
    """A remediation-enabled home, hosts with fixable findings, a stand-in check run."""
    from src.posture import scanning
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.remediation import planner
    from src.posture.service import ServiceContext

    ctx = ServiceContext.from_env(now=lambda: NOW)
    config_file = ctx.home.config_dir / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0}
    config_file.write_text(yaml.safe_dump(document))
    hosts = [_host("h1"), _host("h2"), _host("noid", patch=False)]
    selection = type(
        "Sel", (), {"result": type("R", (), {"selector": type("S", (), {"raw": "all"})(), "in_scope": ()})()}
    )()
    monkeypatch.setattr(scanning, "_select", lambda c, s, a: selection)
    monkeypatch.setattr(scanning, "scan_plan", lambda c, sel, a, windows=False: (tuple(hosts), []))
    monkeypatch.setattr(scanning, "_refused", lambda result: [])
    fixable = {"h1": {"packages": ["libc6", "perl-base"], "findings": ["aa" * 32],
                      "by_package": {"libc6": ["aa" * 32], "perl-base": []}},
               "h2": {"packages": ["libc6"], "findings": ["bb" * 32], "by_package": {"libc6": ["bb" * 32]}}}  # fmt: skip
    monkeypatch.setattr(
        planner, "_fixable", lambda c, hs, crit: {h.host_id: fixable[h.host_id] for h in hs if h.host_id in fixable}
    )
    runs = []
    outputs: dict = {"h1": _apt_outputs(), "h2": _apt_outputs()}

    def fake_run(context, sel, playbook, run_hosts, actor, extravars, identity):
        runs.append(
            {"playbook": playbook, "hosts": [h.name for h in run_hosts], "extravars": extravars, "identity": identity}
        )
        results = tuple(HostResult(h.name, "ok") for h in run_hosts)
        return RunOutcome(f"20261114T14000{len(runs)}Z-0000abcd", playbook, "successful", 0, results, (), outputs), None

    monkeypatch.setattr(planner, "_recorded_run", fake_run)
    monkeypatch.setattr(planner, "_sha256", lambda content: "cd" * 32)
    monkeypatch.setattr(planner, "read_limited", lambda path: b"scope")
    return ctx, runs, outputs, hosts


class TestPlanner:
    def test_plans_exact_versions_with_the_patch_identity(self, planning):
        from src.posture.remediation.planner import make_plan

        ctx, runs, _, _ = planning
        result = make_plan(ctx, "all", "alice", Criteria())
        (run,) = runs
        assert run["playbook"] == "remediate_check.yml" and run["identity"] == "patch" and run["hosts"] == ["h1", "h2"]
        assert run["extravars"]["posture_remediate_packages"] == {"h1": ["libc6", "perl-base"], "h2": ["libc6"]}
        assert all(k.startswith("posture_remediate") for k in run["extravars"])
        h1 = result["plan"]["hosts"][0]
        assert h1["status"] == "ready" and h1["apply"] == [
            "libc-bin:amd64=2.39-0ubuntu8.12", "libc6:amd64=2.39-0ubuntu8.12", "perl-base:amd64=5.38.2-3.2ubuntu0.7"
        ]  # fmt: skip
        assert h1["dependencies"] == ["libc-bin"], "what the findings did not ask for is shown to the approver"
        assert h1["reboot_likely"] is True and h1["findings"] == ["aa" * 32]
        assert [r["host"] for r in result["not_planned"]] == ["noid"] and "patch identity" in result["not_planned"][0][
            "detail"
        ]
        assert result["status"] == "pending approval: 2 host(s) ready"
        assert plans.load(ctx.home, result["plan_id"])[1] == result["sha256"]

    @pytest.mark.parametrize(
        ("override", "reason"),
        [
            ({"become": _out("1000")}, "could not become root"),
            ({"health": _out(" libfoo half-configured")}, "not healthy"),
            ({"health": _out("", rc=None)}, "not healthy"),
            ({"disk": _out(DF.replace("9000000 1% /\n", "1000 99% /var\n", 1))}, "less than 512 MB free: /var 0 MB"),
            ({"disk": _out("")}, "could not be read"),
            ({"simulate_apt": _out(APT + "\nRemv openssh-server [1:9.6p1]", rc=None)}, "would remove packages"),
            ({"simulate_apt": _out(APT + "\nInst bad name [1] (2 x [amd64])", rc=None)}, "could not be read"),
            ({"simulate_apt": _out("E: Unable to locate package libc6", rc=None)}, "simulation failed"),
            ({"simulate_apt": _out("", rc=100)}, "simulation failed"),
            (
                {"simulate_apt": _out(rc=None, msg="python3-apt must be installed to use check mode. If run ...")},
                "python3-apt is not installed",
            ),
            ({"facts": _out(msg="zypper SLES 15.6"), "simulate_apt": None}, "not supported"),
        ],
    )
    def test_prechecks_fail_closed(self, planning, override, reason):
        from src.posture.remediation.planner import make_plan

        ctx, _, outputs, _ = planning
        outputs["h1"] = {k: v for k, v in _apt_outputs(**override).items() if v is not None}
        h1 = make_plan(ctx, "all", "alice", Criteria())["plan"]["hosts"][0]
        assert h1["status"] == "refused" and any(reason in r for r in h1["reasons"]), h1["reasons"]

    def test_dnf_needs_its_check_mode_message(self, planning):
        from src.posture.remediation.planner import make_plan

        ctx, _, outputs, _ = planning
        dnf = {"facts": _out(msg="dnf Rocky 9.8"), "simulate_apt": None, "health": _out("")}
        ok = _out(rc=0, msg="Check mode: No changes made, but would have if not in check mode", lines=DNF)
        outputs["h1"] = {k: v for k, v in _apt_outputs(**dnf, simulate_dnf=ok).items() if v is not None}
        outputs["h2"] = {
            k: v for k, v in _apt_outputs(**dnf, simulate_dnf=_out(rc=0, msg="", lines=DNF)).items() if v is not None
        }
        h1, h2 = make_plan(ctx, "all", "alice", Criteria())["plan"]["hosts"]
        assert h1["status"] == "ready" and h1["apply"] == [
            "openssl-1:3.5.8-2.el9_8.x86_64",
            "openssl-libs-1:3.5.8-2.el9_8.x86_64",
        ]
        assert h2["status"] == "refused" and "simulation failed" in h2["reasons"][0]

    def test_too_many_new_packages_is_not_targeted(self, planning):
        from src.posture.remediation.planner import make_plan

        ctx, _, outputs, _ = planning
        extra = "\n".join(f"Inst libextra{n} (1.0-1 Ubuntu:24.04/noble [amd64])" for n in range(30))
        outputs["h1"] = _apt_outputs(simulate_apt=_out(APT.replace("3 upgraded", extra + "\n3 upgraded"), rc=None))
        h1 = make_plan(ctx, "all", "alice", Criteria())["plan"]["hosts"][0]
        assert h1["status"] == "refused" and "installs 30 new packages" in h1["reasons"][0]

    def test_nothing_offered_is_nothing_to_do(self, planning):
        from src.posture.remediation.planner import make_plan

        ctx, _, outputs, _ = planning
        outputs["h2"] = _apt_outputs(
            simulate_apt=_out("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.", rc=None)
        )
        h2 = make_plan(ctx, "all", "alice", Criteria())["plan"]["hosts"][1]
        assert h2["status"] == "nothing_to_do" and "no newer version offered" in h2["notes"][0]
        assert h2["findings"] == [] and h2["not_offered"] == ["bb" * 32], "verify only expects what the plan upgrades"

    def test_held_package_is_skipped_not_fatal(self, planning):
        """A requested package held by the host (apt-mark / pin / versionlock) is left alone;
        the rest of the request is still simulated, so one pinned package does not jam the plan."""
        from src.posture.remediation.planner import make_plan

        ctx, _, outputs, _ = planning
        # h1 requests libc6 + perl-base; mark perl-base as held on the host
        outputs["h1"] = _apt_outputs(apt_held=_out("perl-base\n"))
        h1 = make_plan(ctx, "all", "alice", Criteria())["plan"]["hosts"][0]
        assert h1["status"] == "ready" and h1["held"] == ["perl-base"]
        assert any("held on the host" in n and "perl-base" in n for n in h1["notes"]), h1["notes"]

    def test_every_requested_held_is_nothing_to_do(self, planning):
        """A request where every package is held yields nothing-to-do (never 'not supported')."""
        from src.posture.remediation.planner import make_plan

        ctx, _, outputs, _ = planning
        outputs["h2"] = _apt_outputs(apt_held=_out("libc6\n"), simulate_apt=None)
        h2 = make_plan(ctx, "all", "alice", Criteria())["plan"]["hosts"][1]
        assert h2["status"] == "nothing_to_do" and h2["held"] == ["libc6"]
        assert not any("simulation failed" in r or "not supported" in r for r in h2["reasons"]), h2["reasons"]

    def test_dnf_versionlock_name_is_parsed_to_a_package_name(self, planning):
        """`dnf versionlock list` emits name-EPOCH:VERSION-REL.ARCH; the playbook's awk must
        strip to the plain package name so the request-vs-held diff lines up with wanted
        package names (an epoch-tagged name would never match and the pin would still jam)."""
        from src.posture.remediation.planner import _held_packages

        # the shape the collector feeds the planner: the awk has already stripped to names
        outputs_dnf = {"dnf_held": _out("libc6\nopenssl\n"), "apt_held": None}
        assert _held_packages(outputs_dnf, "dnf") == ["libc6", "openssl"]
        # if the awk failed and left the full NVR in place, the planner still returns them
        # verbatim (defensive; the intersection with `wanted["packages"]` then wouldn't match)
        outputs_bad = {"dnf_held": _out("openssl-1:3.0.7-28.el9.*\n"), "apt_held": None}
        assert _held_packages(outputs_bad, "dnf") == ["openssl-1:3.0.7-28.el9.*"], (
            "the planner does not try to reparse NVRs; the playbook awk is authoritative"
        )

    def test_duplicate_host_ids_are_never_planned(self, planning):
        from src.posture.remediation.planner import make_plan

        ctx, runs, _, hosts = planning
        hosts[1] = _host("h2", host_id="h1")
        result = make_plan(ctx, "all", "alice", Criteria())
        assert runs == [] and result["plan_id"] is None
        assert {r["host"] for r in result["not_planned"] if "not unique" in r["detail"]} == {"h1", "h2"}

    def test_policy_must_be_set(self, planning):
        from src.posture.errors import PostureError
        from src.posture.remediation.planner import make_plan

        ctx, runs, _, _ = planning
        config_file = ctx.home.config_dir / "posture.yaml"
        document = yaml.safe_load(config_file.read_text())
        document["remediation"] = {"enabled": True}
        config_file.write_text(yaml.safe_dump(document))
        with pytest.raises(PostureError, match="max_fail_percentage is not set"):
            make_plan(ctx, "all", "alice", Criteria())
        document["remediation"] = {"enabled": False, "max_fail_percentage": 5}
        config_file.write_text(yaml.safe_dump(document))
        with pytest.raises(PostureError, match="remediation is disabled"):
            make_plan(ctx, "all", "alice", Criteria())
        assert runs == [], "no host is contacted when the policy refuses"

    def test_criteria_validate_themselves(self):
        from src.posture.errors import PostureError

        for bad in (
            {"fingerprints": ("",)},
            {"fingerprints": ("abc",)},
            {"severities": ("urgent",)},
            {"due_within_days": -1},
        ):
            with pytest.raises(PostureError):
                Criteria(**bad)


def test_fixable_reads_every_page_and_only_fixed_findings(configured_home):
    from src.posture.remediation.planner import _fixable
    from src.posture.service import ServiceContext, ingest_batch

    ctx = ServiceContext.from_env()
    fixed = {"available": True, "version": "2.0", "state": "fixed"}
    findings = [
        {"host_id": "h1", "layer": "os_packages", "vulnerability": {"id": f"CVE-2026-{1000 + n}", "severity": "high"},
         "package": {"name": f"pkg{n % 7}", "version": "1.0"}, "fix": fixed}
        for n in range(520)
    ] + [
        {"host_id": "h1", "layer": "os_packages", "vulnerability": {"id": "CVE-2026-9", "severity": "high"},
         "package": {"name": "nofix", "version": "1.0"}, "fix": {"available": False, "state": "will_not_fix"}},
        {"host_id": "h2", "layer": "os_packages", "vulnerability": {"id": "CVE-2026-8", "severity": "low"},
         "package": {"name": "other", "version": "1.0"}, "fix": fixed},
    ]  # fmt: skip
    batch = {"batch_version": 1, "run_id": "r1", "scanner": {"name": "trivy", "version": "1"},
             "observed_at": datetime.now(timezone.utc).isoformat(),
             "coverage": [{"host_id": h, "host_name": h, "layer": "os_packages", "complete": True} for h in ("h1", "h2")],
             "findings": findings}  # fmt: skip
    ingest_batch(ctx, json.dumps(batch).encode(), "test", "t", sync=False)
    found = _fixable(ctx, (_host("h1"), _host("h2")), Criteria())
    assert found["h1"]["packages"] == [f"pkg{n}" for n in range(7)] and len(found["h1"]["findings"]) == 520
    assert found["h2"]["packages"] == ["other"]
    only_high = _fixable(ctx, (_host("h1"), _host("h2")), Criteria(severities=("low",)))
    assert list(only_high) == ["h2"]
    one = found["h1"]["findings"][0]
    assert _fixable(ctx, (_host("h1"),), Criteria(fingerprints=(one[:12],)))["h1"]["findings"] == [one]


class TestRunnerIdentity:
    def _request(self, playbook: str, identity: str):
        from src.posture.executors.runner import RunRequest

        return RunRequest("20261114T140000Z-0000abcd", playbook, ("h1",), ("inv",), 60, 60,
                          pins={"h1": {"target": "192.0.2.1", "connection": "ssh"}}, identity=identity)  # fmt: skip

    def test_only_remediation_playbooks_run_as_the_patch_identity(self):
        from src.posture.executors.runner import BUILTIN_PLAYBOOKS, _validate

        _validate(self._request("remediate_check.yml", "patch"))
        _validate(self._request("collect_integrity.yml", "scan"))
        for playbook, identity in (("collect_integrity.yml", "patch"), ("remediate_check.yml", "scan")):
            with pytest.raises(ValueError, match="patch identity"):
                _validate(self._request(playbook, identity))
        with pytest.raises(ValueError, match="unknown identity"):
            _validate(self._request("remediate_check.yml", "root"))
        assert "patch_identity.yml" not in BUILTIN_PLAYBOOKS, "a task file is never a playbook"

    def test_identity_extravars(self):
        from src.posture.executors.runner import _identity_extravars

        assert _identity_extravars("scan") == {"ansible_become": False}
        patch = _identity_extravars("patch")
        assert patch["ansible_user"] == "{{ posture_patch_user }}" and patch["ansible_become"] is True
        assert patch["ansible_become_flags"] == "-n" and patch["ansible_become_password"] == ""

    def test_string_results_are_kept_as_lines(self):
        from src.posture.executors.runner import _output

        assert _output({"results": DNF[:1] + [{"rc": 0}]})["lines"] == DNF[:1]


def _play(tmp_path: Path, hostvars: str) -> subprocess.CompletedProcess[str]:
    """Run patch_identity.yml with real ansible-playbook on a local connection."""
    from src.posture.executors.runner import PLAYBOOK_DIR, _identity_extravars
    from src.posture.tooling import ansible_tool

    play = tmp_path / "play.yml"
    play.write_text(yaml.safe_dump([{"hosts": "all", "gather_facts": False, "tasks": [
        {"ansible.builtin.import_tasks": str(PLAYBOOK_DIR / "patch_identity.yml")}]}]))  # fmt: skip
    (tmp_path / "inv.ini").write_text(
        f"h ansible_connection=local posture_patch_user=patch posture_patch_private_key_file=/k {hostvars}\n"
    )
    env = {
        **os.environ,
        "ANSIBLE_LOCALHOST_WARNING": "false",
        "ANSIBLE_NOCOLOR": "1",
        "ANSIBLE_HOME": str(tmp_path / "a"),
    }
    tool = ansible_tool("ansible-playbook")
    assert tool, "ansible-playbook is part of the posture extra"
    # the runner's patch identity, as a real run passes it (escalation left out: no sudo on the test machine)
    identity = {k: v for k, v in _identity_extravars("patch").items() if not k.startswith("ansible_become")}
    command = [tool, "-i", str(tmp_path / "inv.ini"), "-e", json.dumps(identity), str(play)]
    return subprocess.run(command, capture_output=True, text=True, env=env, timeout=120)


@pytest.mark.parametrize("alias", ["ansible_ssh_user=scan", "ansible_private_key=x", "ansible_become_exe=/tmp/x"])
def test_inventory_aliases_cannot_override_the_patch_identity(tmp_path, alias):
    done = _play(tmp_path, alias)
    assert done.returncode != 0 and "would override the patch identity" in done.stdout


@pytest.mark.parametrize("hostvars", ["", "ansible_ssh_user=patch"])
def test_a_clean_inventory_passes_the_alias_check_and_the_host_confirms_the_user(tmp_path, hostvars):
    done = _play(tmp_path, hostvars)
    assert "would override" not in done.stdout and "collect: patch_identity" in done.stdout
    assert done.returncode != 0, "no sudo on a local connection: the host never confirmed the patch user"


def test_inventory_patch_identity_and_criticality():
    from src.posture.inventory.ansible_source import _host as from_inventory

    host = from_inventory("h", {"ansible_host": "192.0.2.1", "posture_patch_user": "patch",
                                "posture_patch_private_key_file": "/k", "posture_criticality": "critical"}, ())  # fmt: skip
    assert (host.patch_user, host.patch_key, host.criticality) == ("patch", True, "critical")
    odd = from_inventory("h", {"ansible_host": "192.0.2.1", "posture_patch_user": "{{ lookup('x') }}"}, ())
    assert (odd.patch_user, odd.patch_key, odd.criticality) == (None, False, None)


def test_check_playbook_simulates_only():
    from src.posture.executors.runner import BUILTIN_PLAYBOOKS, PLAYBOOK_DIR

    text = (PLAYBOOK_DIR / "remediate_check.yml").read_text()
    play = yaml.safe_load(text)[0]
    by_name = {t["name"]: t for t in play["tasks"]}
    assert "remediate_check.yml" in BUILTIN_PLAYBOOKS and [t["ansible.builtin.import_tasks"] for t in play["pre_tasks"]] == [
        "scope_pin.yml", "patch_identity.yml"
    ]  # fmt: skip
    assert (
        by_name["collect: simulate_apt"]["check_mode"] is True
        and by_name["collect: simulate_dnf"]["check_mode"] is True
    )
    assert [t["name"] for t in play["tasks"] if t.get("check_mode") is False] == [
        "collect: refresh",
        "collect: apt_held",
        "collect: dnf_held",
    ]  # the held collectors read dpkg/apt/dnf state; they change nothing
    assert "become" not in play, "the runner sets the identity and escalation, never the playbook"


def test_remediation_policy_config():
    from pydantic import ValidationError

    policy = RemediationConfig(windows=[{"days": ["sat"], "start": "22:00", "end": "04:00"}])
    assert policy.windows[0].days == ("sat",) and policy.max_fail_percentage is None
    for bad in ({"windows": [{"start": "25:00", "end": "01:00"}]}, {"max_fail_percentage": 101},
                {"freeze_periods": [{"start": "2026-12-31", "end": "2026-12-01", "reason": "x"}]},
                {"approver_keys": [{"identity": "a b", "key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"}]}):  # fmt: skip
        with pytest.raises(ValidationError):
            RemediationConfig(**bad)

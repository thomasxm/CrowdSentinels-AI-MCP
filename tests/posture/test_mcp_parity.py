"""Every posture operation over MCP, important patching actions behind a person's signature
(src/posture/approval_gate.py, src/posture/operations.py, src/posture/tools/operations.py)."""

from __future__ import annotations

import base64
import json
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.posture import approval_gate as gate
from src.posture.config.models import ApproverKey, RemediationConfig
from src.posture.remediation import plans

NOW = datetime(2026, 11, 14, 14, tzinfo=timezone.utc)
PLAN_ID = "plan-20261114T140000Z-0000abcd"


def _plan(hours: int = 72) -> dict:
    return {
        "plan_version": 1, "plan_id": PLAN_ID, "kind": "packages", "created_at": NOW.isoformat(),
        "expires_at": (NOW + timedelta(hours=hours)).isoformat(), "selector": "all", "created_by": "agent",
        "hosts": [{"name": "h1", "status": "ready", "apply": ["libc6=2.39-0ubuntu8.12"], "findings": ["ab" * 32]}],
    }  # fmt: skip


def _keypair(folder: Path, name: str) -> tuple[Path, str]:
    key = folder / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return key, (folder / f"{name}.pub").read_text().strip()


@pytest.fixture
def signed(posture_home, tmp_path):
    """A stored plan, an approver (alice) and someone else (mallory)."""
    from src.posture.service import ServiceContext

    home = ServiceContext.from_env().home
    alice, alice_pub = _keypair(tmp_path, "alice")
    mallory, _ = _keypair(tmp_path, "mallory")
    policy = RemediationConfig(enabled=True, max_fail_percentage=0,
                               approver_keys=[ApproverKey(identity="alice@corp", key=alice_pub)])  # fmt: skip
    digest = plans.store(home, _plan(), "agent")
    return home, policy, digest, alice, mallory


AGENT = "mcp client via agent"


def _request(home, policy, digest, now=NOW):
    core = plans.approval_core(home, PLAN_ID, digest, AGENT, now, policy)
    return core, gate.request(home, "remediate_approve", PLAN_ID, plans.canonical(core), AGENT, now)


def _sign_anywhere(shown: dict, key: Path) -> str:
    """What the person runs elsewhere: the request's own ssh-keygen command, with their key."""
    # the placeholder names the approver key expected (`<the approver key for alice@corp (SHA256:...)>`)
    command = re.sub(r"-f <[^>]*>", lambda _m: f"-f {key}", shown["sign_anywhere"])
    return subprocess.run(["sh", "-c", command], capture_output=True, text=True, check=True).stdout


class TestGate:
    def test_a_signature_made_anywhere_approves_once(self, signed):
        home, policy, digest, alice, _ = signed
        core, shown = _request(home, policy, digest)
        assert json.loads(shown["message"]) == core and shown["request_id"].startswith("apr-")
        assert oct(gate._path(home, shown["request_id"]).stat().st_mode & 0o777) == "0o600"
        record, message, signature, signer = gate.take(home, shown["request_id"], "remediate_approve",
                                                       _sign_anywhere(shown, alice), policy.approver_keys, NOW, AGENT)  # fmt: skip
        assert signer == "alice@corp" and json.loads(message) == core
        approval = plans.approve_signed(home, json.loads(message), signature, signer, "mcp client", NOW, policy)
        assert approval["signer"] == "alice@corp" and approval["method"] == "signature"
        assert plans.status(home, PLAN_ID, NOW, policy)["state"] == "approved", "re-verified like a CLI approval"
        with pytest.raises(gate.GateError, match="used, or never made"):
            gate.take(home, shown["request_id"], "remediate_approve", _sign_anywhere(shown, alice),
                      policy.approver_keys, NOW, AGENT)  # fmt: skip
        entries = [json.loads(line)["action"] for line in home.ledger_file.read_text().splitlines()]
        assert entries[-2:] == ["approval_requested", "plan_approved"]

    def test_a_signature_by_anyone_else_never_counts_and_keeps_the_request(self, signed):
        home, policy, digest, alice, mallory = signed
        _, shown = _request(home, policy, digest)
        with pytest.raises(gate.GateError, match="does not verify"):
            gate.take(home, shown["request_id"], "remediate_approve", _sign_anywhere(shown, mallory),
                      policy.approver_keys, NOW, AGENT)  # fmt: skip
        with pytest.raises(gate.GateError, match="armoured SSH signature"):
            gate.take(home, shown["request_id"], "remediate_approve", "yes, approved", policy.approver_keys, NOW, AGENT)
        assert gate.take(home, shown["request_id"], "remediate_approve", _sign_anywhere(shown, alice),
                         policy.approver_keys, NOW, AGENT)[3] == "alice@corp"  # fmt: skip

    def test_signing_on_the_controller_stores_the_signature_for_the_client(self, signed):
        home, policy, digest, alice, mallory = signed
        _, shown = _request(home, policy, digest)
        with pytest.raises(gate.GateError, match="not signed yet"):
            gate.take(home, shown["request_id"], "remediate_approve", None, policy.approver_keys, NOW, AGENT)
        with pytest.raises(gate.GateError, match="not one of remediation.approver_keys"):
            gate.sign_stored(home, shown["request_id"], mallory, policy.approver_keys, NOW, "mallory")
        assert gate.pending(home, NOW)[0]["signed"] is False
        assert (
            gate.sign_stored(home, shown["request_id"], alice, policy.approver_keys, NOW, "alice")["signer"]
            == "alice@corp"
        )
        assert gate.pending(home, NOW)[0]["signed"] is True
        assert (
            gate.take(home, shown["request_id"], "remediate_approve", None, policy.approver_keys, NOW, AGENT)[3]
            == "alice@corp"
        )
        assert gate.pending(home, NOW) == []

    def test_requests_expire_need_keys_and_match_their_action(self, signed):
        home, policy, digest, alice, _ = signed
        _, shown = _request(home, policy, digest)
        later = NOW + gate.REQUEST_TTL
        with pytest.raises(gate.GateError, match="expired"):
            gate.take(home, shown["request_id"], "remediate_approve", _sign_anywhere(shown, alice),
                      policy.approver_keys, later, AGENT)  # fmt: skip
        with pytest.raises(gate.GateError, match="approver_keys is not set"):
            gate.take(home, shown["request_id"], "remediate_approve", None, (), NOW, AGENT)
        with pytest.raises(gate.GateError, match="not remediate_reject"):
            gate.take(home, shown["request_id"], "remediate_reject", None, policy.approver_keys, NOW, AGENT)
        for bad in ("apr-x", "../../etc/passwd", ""):
            with pytest.raises(gate.GateError, match="request_id"):
                gate.take(home, bad, "remediate_approve", None, policy.approver_keys, NOW, AGENT)
        with pytest.raises(gate.GateError):
            gate.request(home, "reboot", "x", b"{}", "agent", NOW)

    def test_a_plan_that_changed_or_was_rejected_is_never_approved(self, signed):
        home, policy, digest, alice, _ = signed
        core, shown = _request(home, policy, digest)
        _, message, signature, signer = gate.take(home, shown["request_id"], "remediate_approve",
                                                  _sign_anywhere(shown, alice), policy.approver_keys, NOW, AGENT)  # fmt: skip
        plans.reject(home, PLAN_ID, "changed my mind", "alice", NOW, policy)
        with pytest.raises(plans.PlanError, match="rejected"):
            plans.approve_signed(home, json.loads(message), signature, signer, "mcp", NOW, policy)
        forged = {**core, "expires_at": (NOW + timedelta(days=30)).isoformat(), "extra": 1}
        with pytest.raises(plans.PlanError, match="not one posture made"):
            plans.approve_signed(home, forged, signature, signer, "mcp", NOW, policy)

    def test_the_sign_command_round_trips_the_exact_bytes(self):
        message = json.dumps({"a": 'it\'s "quoted" and $HOME'}).encode()
        encoded = gate.sign_command(message).split("'")[1]
        assert base64.b64decode(encoded) == message


class TestOperations:
    @pytest.mark.parametrize(
        ("kind", "request_", "error"),
        [
            ("check_access", {}, "selector"), ("tools_install", {"tools": []}, "one or more"),
            ("tools_install", {"tools": ["../etc"]}, "not a name"), ("data_refresh", {"parts": ["everything"]}, "parts"),
            ("sbom_rematch", {"scanners": ["clamav"]}, "scanners"), ("sbom_rematch", {"hosts": "h1"}, "a list"),
            ("reboot", {}, "unknown operation"),
        ],
    )  # fmt: skip
    def test_malformed_requests_are_refused_when_queued(self, kind, request_, error):
        from src.posture import operations

        with pytest.raises(operations.OperationError, match=error):
            operations.validate(kind, request_)

    def test_requests_are_normalised(self):
        from src.posture import operations

        assert operations.validate("data_refresh", {}) == {"parts": ["databases", "feeds"], "feeds": []}
        assert operations.validate("sbom_rematch", {"hosts": ["h1", "h1"]}) == {
            "hosts": ["h1"],
            "scanners": ["trivy", "grype"],
        }
        assert operations.validate("findings_sync", {"full": 1}) == {"full": True}
        assert operations.validate("network_discover", {"anything": "ignored"}) == {}

    def test_a_queued_check_access_runs_as_a_job_in_the_ledger(self, configured_home, monkeypatch):
        from src.posture import jobs, service
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        monkeypatch.setattr(jobs, "kick", lambda c: "test")
        with pytest.raises(jobs.JobError, match="confirm_all"):
            jobs.queue_operation(ctx, "check_access", "agent", {"selector": "all"})
        seen = {}
        monkeypatch.setattr(service, "check_access", lambda c, selector, actor, acknowledged: (
            seen.update(selector=selector, actor=actor, acknowledged=acknowledged) or {"results": [], "refused": []}))  # fmt: skip
        queued = jobs.queue_operation(ctx, "check_access", "agent", {"selector": "group:linux"})
        assert queued["kind"] == "check_access" and queued["status"] == "queued"
        done = jobs.run_one(ctx, queued["job_id"])
        assert done["status"] == "finished" and done["result"] == {"results": [], "refused": []}
        assert seen == {
            "selector": "group:linux",
            "actor": f"agent (job {queued['job_id']})",
            "acknowledged": frozenset(),
        }
        assert jobs.list_jobs(ctx)["jobs"][0]["kind"] == "check_access"
        actions = [json.loads(line)["action"] for line in ctx.home.ledger_file.read_text().splitlines()]
        assert "check_access_queued" in actions

    def test_a_failing_operation_is_a_failed_job_not_a_crash(self, configured_home, monkeypatch):
        from src.posture import jobs, service
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        monkeypatch.setattr(jobs, "kick", lambda c: "test")
        monkeypatch.setattr(service, "tools_install", lambda *a: (_ for _ in ()).throw(KeyError("trivy")))
        queued = jobs.queue_operation(ctx, "tools_install", "agent", {"tools": ["trivy"]})
        done = jobs.run_one(ctx, queued["job_id"])
        assert done["status"] == "failed" and "KeyError" in done["error"]


@pytest.mark.asyncio
async def test_the_approval_tools_drive_the_whole_flow_with_a_person_signing(configured_home, tmp_path, monkeypatch):
    """Over a real MCP session: request -> the person signs (anywhere) -> approve -> approved."""
    import yaml
    from fastmcp import Client
    from fastmcp.exceptions import ToolError

    from src.posture.server import build_server
    from src.posture.service import ServiceContext

    alice, alice_pub = _keypair(tmp_path, "alice")
    config_file = configured_home / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0,
                               "approver_keys": [{"identity": "alice@corp", "key": alice_pub}]}  # fmt: skip
    config_file.write_text(yaml.safe_dump(document))
    home = ServiceContext.from_env().home
    plan = {**_plan(), "created_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=72)).isoformat()}  # fmt: skip
    digest = plans.store(home, plan, "agent")
    async with Client(build_server()) as client:
        asked = json.loads((await client.call_tool("remediate_approval_request",
                                                   {"plan_id": PLAN_ID, "sha256": digest}))[0].text)  # fmt: skip
        request = asked["approval_request"]
        assert asked["state"] == "pending_approval" and request["action"] == "remediate_approve"
        with pytest.raises(ToolError, match="not signed yet"):
            await client.call_tool("remediate_approve", {"request_id": request["request_id"]})
        signature = _sign_anywhere(request, alice)
        approved = json.loads((await client.call_tool("remediate_approve", {"request_id": request["request_id"],
                                                                            "signature": signature}))[0].text)  # fmt: skip
        assert approved["state"] == "approved" and approved["approval"]["signer"] == "alice@corp"
        pending = json.loads((await client.call_tool("posture_approval_requests", {}))[0].text)
        assert pending == {"requests": []}

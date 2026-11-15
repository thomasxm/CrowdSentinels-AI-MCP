"""What changes what the AI may do, over MCP, only with a person's signature (src/posture/gated.py,
src/posture/tools/gated.py): scope import, IR hold acknowledgement, tokens, setup apply."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from src.posture import approval_gate as gate
from src.posture import gated


def _keypair(folder: Path, name: str) -> tuple[Path, str]:
    key = folder / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return key, (folder / f"{name}.pub").read_text().strip()


def _sign(shown: dict, key: Path) -> str:
    command = shown["sign_anywhere"].replace("<your approver key>", str(key))
    return subprocess.run(["sh", "-c", command], capture_output=True, text=True, check=True).stdout


@pytest.fixture
def approver(configured_home, tmp_path):
    """A configured home whose posture.yaml names alice's key as the approver; also mallory's key."""
    from src.posture.service import ServiceContext

    alice, alice_pub = _keypair(tmp_path, "alice")
    mallory, _ = _keypair(tmp_path, "mallory")
    config_file = configured_home / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0,
                               "approver_keys": [{"identity": "alice@corp", "key": alice_pub}]}  # fmt: skip
    config_file.write_text(yaml.safe_dump(document))
    return ServiceContext.from_env(), alice, mallory


def _actions(ctx) -> list[tuple[str, str]]:
    return [(e["action"], e["actor"]) for e in map(json.loads, ctx.home.ledger_file.read_text().splitlines())]


class TestScopeImport:
    def test_a_signed_scope_is_installed_exactly_and_attributed(self, approver, make_scope):
        ctx, alice, mallory = approver
        scope = make_scope(datetime.now(timezone.utc), authorised_by="CISO (change 4711)")
        content = yaml.safe_dump(scope)
        shown = gated.scope_import_request(ctx, content, "mcp client")
        record = json.loads(shown["message"])
        assert record["action"] == "scope_import" and record["authorised_by"] == "CISO (change 4711)"
        assert "192.0.2.0/24" in json.dumps(record["include"]), "the person sees what comes into scope"
        before = ctx.home.scope_file.read_bytes()
        with pytest.raises(gate.GateError, match="does not verify"):
            gated.scope_import_confirm(ctx, shown["request_id"], _sign(shown, mallory), "mcp client")
        assert ctx.home.scope_file.read_bytes() == before, "nothing installed without the approver"
        result = gated.scope_import_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp client")
        assert result["approved_by"] == "alice@corp" and ctx.home.scope_file.read_bytes() == content.encode()
        assert ("scope_imported", "mcp client, approved by alice@corp") in _actions(ctx)
        assert not list((ctx.home.root / "state" / "approvals").glob("*.payload")), "the content is not kept"

    def test_content_changed_after_signing_is_never_installed(self, approver, make_scope):
        ctx, alice, _ = approver
        shown = gated.scope_import_request(ctx, yaml.safe_dump(make_scope(datetime.now(timezone.utc))), "mcp")
        gate._path(ctx.home, shown["request_id"], ".payload").write_bytes(b"version: 1\n")
        before = ctx.home.scope_file.read_bytes()
        with pytest.raises(gate.GateError, match="not what was signed"):
            gated.scope_import_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp")
        assert ctx.home.scope_file.read_bytes() == before

    @pytest.mark.parametrize("content", ["version: 1\n", "{not yaml", ""])
    def test_an_invalid_scope_is_refused_before_anyone_signs(self, approver, content):
        from src.posture.errors import PostureError

        with pytest.raises(PostureError):
            gated.scope_import_request(approver[0], content, "mcp")
        assert gate.pending(approver[0].home, approver[0].now()) == []

    def test_an_expired_scope_is_refused(self, approver, make_scope):
        from src.posture.errors import PostureError

        old = make_scope(datetime.now(timezone.utc) - timedelta(days=400))
        with pytest.raises(PostureError, match="expired"):
            gated.scope_import_request(approver[0], yaml.safe_dump(old), "mcp")


class TestHoldGrant:
    def test_a_grant_acknowledges_exactly_its_investigations_for_its_selector(self, approver):
        from src.posture.errors import PostureError

        ctx, alice, _ = approver
        shown = gated.hold_ack_request(ctx, "group:linux", ["IR-2026-0042"], "mcp")
        grant = gated.hold_ack_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp")
        assert grant["approved_by"] == "alice@corp" and grant["investigations"] == ["IR-2026-0042"]
        assert gated.acknowledged(ctx, grant["grant_id"], "group:linux") == frozenset({"IR-2026-0042"})
        assert gated.acknowledged(ctx, None, "group:linux") == frozenset()
        with pytest.raises(PostureError, match="not 'all'"):
            gated.acknowledged(ctx, grant["grant_id"], "all")
        with pytest.raises(PostureError, match="no hold grant"):
            gated.acknowledged(ctx, "apr-0000000000000000", "group:linux")
        later = type(ctx)(home=ctx.home, now=lambda: datetime.now(timezone.utc) + gated.GRANT_TTL)
        with pytest.raises(PostureError, match="expired"):
            gated.acknowledged(later, grant["grant_id"], "group:linux")
        assert ("hold_ack_granted", "mcp, approved by alice@corp") in _actions(ctx)

    @pytest.mark.parametrize("ids", [[], ["../x"], [f"IR-{n}" for n in range(51)]])
    def test_malformed_acknowledgements_are_refused(self, approver, ids):
        from src.posture.errors import PostureError

        with pytest.raises(PostureError, match="investigations"):
            gated.hold_ack_request(approver[0], "group:linux", ids, "mcp")

    def test_a_grant_reaches_the_scan_and_the_check_access_jobs(self, approver, monkeypatch, tmp_path):
        from src.posture import jobs

        ctx, alice, _ = approver
        held_at = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        holds = tmp_path / "ir" / "holds.json"
        holds.parent.mkdir(mode=0o700)
        holds.write_text(json.dumps({"holds_version": 1, "holds": [{
            "investigation_id": "INV-2026-0042", "host": {"fqdn": "web01.corp.example"},
            "reason": "suspected credential theft", "held_by": "analyst@soc", "held_at": held_at}]}))  # fmt: skip
        holds.chmod(0o600)
        config_file = ctx.home.config_dir / "posture.yaml"
        config_file.write_text(yaml.safe_dump({**yaml.safe_load(config_file.read_text()),
                                               "ir_bridge": {"holds_file": str(holds)}}))  # fmt: skip
        monkeypatch.setattr(jobs, "kick", lambda c: "test")
        without = jobs.prepare(ctx, "group:linux", "mcp")
        assert without["will_scan"] == [] and "ir_hold:INV-2026-0042" in json.dumps(without["refused"])
        shown = gated.hold_ack_request(ctx, "group:linux", ["INV-2026-0042"], "mcp")
        grant = gated.hold_ack_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp")
        held = gated.acknowledged(ctx, grant["grant_id"], "group:linux")
        prepared = jobs.prepare(ctx, "group:linux", "mcp", acknowledged=held)
        assert [h["host"] for h in prepared["will_scan"]] == ["web01.corp.example"]
        job = jobs.start(ctx, prepared["prepare_token"], "mcp")
        assert json.loads(jobs._job_path(ctx, job["job_id"]).read_text())["acknowledged"] == ["INV-2026-0042"]
        queued = jobs.queue_operation(
            ctx, "check_access", "mcp", {"selector": "group:linux", "acknowledged": sorted(held)}
        )
        assert queued["request"] == {"selector": "group:linux", "acknowledged": ["INV-2026-0042"]}


class TestTokensAndSetup:
    def test_a_token_is_issued_only_once_signed(self, approver):
        from src.posture.auth import generate_signing_pair, signing_key_path, signing_public_path
        from src.posture.errors import PostureError
        from src.posture.setup.files import atomic_write

        ctx, alice, mallory = approver
        private, public = generate_signing_pair()
        atomic_write(signing_key_path(ctx.home), private)
        atomic_write(signing_public_path(ctx.home), public)
        with pytest.raises(PostureError):
            gated.token_create_request(ctx, "soc-dashboard", "forever", [], "mcp")
        shown = gated.token_create_request(ctx, "soc-dashboard", "1h", [], "mcp")
        with pytest.raises(gate.GateError, match="does not verify"):
            gated.token_create_confirm(ctx, shown["request_id"], _sign(shown, mallory), "mcp")
        issued = gated.token_create_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp")
        assert issued["subject"] == "soc-dashboard" and issued["token"] and issued["approved_by"] == "alice@corp"
        assert ("token_issued", "mcp, approved by alice@corp") in _actions(ctx)

    def test_setup_runs_with_exactly_the_signed_answers(self, approver, tmp_path, monkeypatch):
        from src.posture.setup import engine

        ctx, alice, _ = approver
        answers = tmp_path / "answers.yaml"
        answers.write_text("setup_version: 1\n")
        seen = {}

        def fake_run(setup, steps, *, only=None, skip=frozenset(), uninstall=False):
            seen.update(check=setup.check, actor=setup.actor, only=only)
            return {"exit_code": 0, "steps": []}

        monkeypatch.setattr(engine, "run_setup", fake_run)
        shown = gated.setup_apply_request(ctx, str(answers), ["config"], "mcp")
        answers.write_text("setup_version: 1\n# changed after the request: not what was signed\n")
        report = gated.setup_apply_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp")
        assert report["approved_by"] == "alice@corp"
        assert seen == {"check": False, "actor": "mcp, approved by alice@corp", "only": frozenset({"config"})}


def test_without_approver_keys_nothing_gated_can_even_be_requested(configured_home):
    from src.posture.service import ServiceContext

    with pytest.raises(gate.GateError, match="approver_keys"):
        gated.hold_ack_request(ServiceContext.from_env(), "group:linux", ["IR-1"], "mcp")


@pytest.mark.asyncio
async def test_over_mcp_a_scope_needs_the_person(approver, make_scope):
    from fastmcp import Client
    from fastmcp.exceptions import ToolError

    from src.posture.server import build_server

    ctx, alice, _ = approver
    content = yaml.safe_dump(make_scope(datetime.now(timezone.utc), authorised_by="CISO"))
    async with Client(build_server()) as client:
        shown = json.loads((await client.call_tool("posture_scope_import_request", {"scope_yaml": content}))[0].text)
        with pytest.raises(ToolError, match="not signed yet"):
            await client.call_tool("posture_scope_import", {"request_id": shown["request_id"]})
        installed = json.loads((await client.call_tool("posture_scope_import", {
            "request_id": shown["request_id"], "signature": _sign(shown, alice)}))[0].text)  # fmt: skip
    assert installed["approved_by"] == "alice@corp" and ctx.home.scope_file.read_bytes() == content.encode()

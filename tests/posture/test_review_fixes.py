"""Regression tests for the P1 code-review findings (ledger integrity, scope recording, inventory
robustness, DNS-checked connection targets, no tool output to MCP clients)."""

from __future__ import annotations

import json
import shutil
import sys
from datetime import datetime, timezone

import pytest

from src.posture.config.models import ScopeFile
from src.posture.doctor import run_doctor
from src.posture.errors import ConfigError, InventoryError, LedgerError
from src.posture.inventory.ansible_source import parse_inventory_json
from src.posture.inventory.resolve import parse_selector, resolve
from src.posture.ledger import LockedLedger, append_entry, head_path, verify_ledger
from src.posture.scope import ScopeGuard
from src.posture.service import ServiceContext, scope_import, scope_summary


class TestLedgerIntegrity:
    def test_truncated_tail_is_detected(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        for n in range(3):
            append_entry(path, actor="a", action="x", subject="s", detail={"n": n})
        path.write_text("".join(path.read_text().splitlines(keepends=True)[:2]))
        result = verify_ledger(path)
        assert not result.ok and "truncated" in result.error

    def test_deleted_ledger_with_surviving_anchor_is_detected(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        append_entry(path, actor="a", action="x", subject="s", detail={})
        path.unlink()
        assert not verify_ledger(path).ok

    def test_replaced_ledger_without_anchor_is_detected(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        append_entry(path, actor="a", action="x", subject="s", detail={})
        head_path(path).unlink()
        assert "anchor missing" in verify_ledger(path).error

    def test_an_append_killed_before_its_anchor_is_accepted_and_repaired(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        for n in range(2):
            append_entry(path, actor="a", action="x", subject="s", detail={"n": n})
        anchor = head_path(path).read_bytes()
        append_entry(path, actor="a", action="x", subject="s", detail={"n": 2})
        head_path(path).write_bytes(anchor)  # as if killed between the entry and its anchor
        assert verify_ledger(path).ok and verify_ledger(path).entries == 3
        append_entry(path, actor="a", action="x", subject="s", detail={"n": 3})
        assert json.loads(head_path(path).read_bytes())["entries"] == 4 and verify_ledger(path).entries == 4

    def test_a_first_append_killed_before_its_anchor_is_accepted(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        append_entry(path, actor="a", action="x", subject="s", detail={})
        head_path(path).write_text('{"entries": 0, "sha256": "' + "0" * 64 + '"}')
        assert verify_ledger(path).ok

    def test_a_torn_last_line_is_ignored_then_cut(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        append_entry(path, actor="a", action="x", subject="s", detail={})
        with path.open("ab") as handle:
            handle.write(b'{"ts": "2026-11-13T00:00')  # killed mid-write: no newline
        assert verify_ledger(path).ok and verify_ledger(path).entries == 1
        append_entry(path, actor="a", action="x", subject="s", detail={"n": 1})
        assert verify_ledger(path).entries == 2 and b'2026-11-13T00:00"' not in path.read_bytes()

    def test_an_anchor_two_entries_behind_is_damage(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        append_entry(path, actor="a", action="x", subject="s", detail={})
        anchor = head_path(path).read_bytes()
        for n in range(2):
            append_entry(path, actor="a", action="x", subject="s", detail={"n": n})
        head_path(path).write_bytes(anchor)
        assert not verify_ledger(path).ok

    def test_non_utf8_bytes_are_reported_not_raised(self, tmp_path):
        path = tmp_path / "ledger.jsonl"
        path.write_bytes(b"\xff\xfe\n")
        result = verify_ledger(path)
        assert not result.ok and result.first_bad_line == 1
        with pytest.raises(LedgerError):
            append_entry(path, actor="a", action="x", subject="s", detail={})


class TestScopeRecording:
    @pytest.fixture
    def scope_files(self, tmp_path, write_yaml, make_scope):
        now = datetime.now(timezone.utc)
        return (
            write_yaml(tmp_path / "a.yaml", make_scope(now)),
            write_yaml(tmp_path / "b.yaml", make_scope(now, authorised_by="Deputy CISO (test fixture)")),
        )

    def test_failed_recording_restores_the_previous_scope(self, posture_home, scope_files, monkeypatch):
        ctx = ServiceContext.from_env()
        scope_import(ctx, scope_files[0], actor="t")
        installed = posture_home / "config" / "scope.yaml"
        before = installed.read_bytes()

        def disk_full(self, **_kwargs):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(LockedLedger, "append", disk_full)
        with pytest.raises(OSError):
            scope_import(ctx, scope_files[1], actor="t")
        assert installed.read_bytes() == before

    def test_failed_first_recording_leaves_no_scope(self, posture_home, scope_files, monkeypatch):
        monkeypatch.setattr(LockedLedger, "append", lambda self, **_: (_ for _ in ()).throw(OSError(13, "denied")))
        with pytest.raises(OSError):
            scope_import(ServiceContext.from_env(), scope_files[0], actor="t")
        assert not (posture_home / "config" / "scope.yaml").exists()

    def test_hand_installed_scope_is_refused_until_imported(self, posture_home, scope_files):
        (posture_home / "config").mkdir(mode=0o700)
        shutil.copy(scope_files[0], posture_home / "config" / "scope.yaml")
        ctx = ServiceContext.from_env()
        with pytest.raises(ConfigError, match="not the scope recorded in the ledger"):
            scope_summary(ctx)
        checks = {c["name"]: c for c in run_doctor(ctx)["checks"]}
        assert checks["scope"]["status"] == "fail" and "not the scope recorded" in checks["scope"]["detail"]
        assert scope_import(ctx, scope_files[0], actor="t")["status"] == "imported"
        assert scope_summary(ctx)["status"] == "active"

    def test_reimport_of_recorded_scope_is_unchanged(self, posture_home, scope_files):
        ctx = ServiceContext.from_env()
        scope_import(ctx, scope_files[0], actor="t")
        assert scope_import(ctx, scope_files[0], actor="t")["status"] == "unchanged"


class TestInventoryRobustness:
    @pytest.mark.parametrize("payload", [[], "text", 7])
    def test_non_object_output_is_an_inventory_error(self, payload):
        with pytest.raises(InventoryError):
            parse_inventory_json(payload)

    def test_odd_shapes_do_not_crash(self):
        data = {"_meta": {"hostvars": {"h1": "not-a-mapping"}}, "all": {"hosts": "h1", "children": None}, "g": []}
        (host,) = parse_inventory_json(data)  # h1 is a real host; its malformed vars are treated as empty
        assert host.name == "h1" and host.addresses == () and host.groups == () and host.asset_class == "unknown"

    def test_mapped_addresses_are_canonicalised(self):
        data = {"_meta": {"hostvars": {"n1": {"ansible_host": "::ffff:192.0.2.81"}}}, "ungrouped": {"hosts": ["n1"]}}
        (host,) = parse_inventory_json(data)
        assert host.addresses == ("192.0.2.81",) and host.connect_name is None


class TestDnsCheckedTargets:
    INVENTORY = {
        "_meta": {"hostvars": {"app.corp.example": {}, "relay.corp.example": {"ansible_host": "relay-gw.example.net"}}},
        "all": {"children": ["ungrouped"]},
        "ungrouped": {"hosts": ["app.corp.example", "relay.corp.example"]},
    }

    def test_hostname_targets_are_resolved_and_checked(self, make_scope, now):
        guard = ScopeGuard(ScopeFile.model_validate(make_scope(now)), now=lambda: now)
        answers = {"app.corp.example": ("192.0.2.90",), "relay-gw.example.net": ("198.51.100.20",)}
        result = resolve(parse_selector("all"), parse_inventory_json(self.INVENTORY), guard, resolver=answers.get)
        assert [h.name for h in result.in_scope] == ["app.corp.example"]
        assert {r.host.name: r.reasons for r in result.refused} == {
            "relay.corp.example": (
                "address_outside_include_cidrs:198.51.100.20",
                "connect_name_outside_include_suffixes:relay-gw.example.net",
            )
        }

    def test_unresolvable_targets_are_refused(self, make_scope, now):
        guard = ScopeGuard(ScopeFile.model_validate(make_scope(now)), now=lambda: now)
        result = resolve(parse_selector("all"), parse_inventory_json(self.INVENTORY), guard, resolver=lambda _n: ())
        assert result.in_scope == ()
        assert all(any(r.startswith("connect_name_unresolved:") for r in ref.reasons) for ref in result.refused)


@pytest.mark.skipif(
    sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11 (ansible-core controller floor)"
)
@pytest.mark.asyncio
async def test_inventory_tool_output_never_reaches_mcp_clients(configured_home, inventory_file):
    from fastmcp import Client
    from fastmcp.exceptions import ToolError

    from src.posture.server import build_server

    inventory_file.write_text("all:\n  hosts: [TOKEN-a1b2c3: not valid\n")
    async with Client(build_server()) as client:
        with pytest.raises(ToolError) as error:
            await client.call_tool("posture_inventory_resolve", {"selector": "all"})
    message = str(error.value)
    assert "ansible-inventory failed" in message
    assert "TOKEN-a1b2c3" not in message and str(inventory_file) not in message
    assert json.dumps(message)  # a plain, serialisable message

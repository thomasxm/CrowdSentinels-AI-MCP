"""IR -> posture handoffs: import, the `handoff:` selector, and posture's report."""

from __future__ import annotations

import json
import stat
import sys
from datetime import datetime, timedelta, timezone

import pytest
from tests.posture.test_findings import SSH_CVE, XZ_CVE, _write_batch, batch, vuln

from src.posture.errors import PostureError
from src.posture.ledger import read_entries
from src.shared.handoff_schema import Handoff

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")

NOW = datetime.now(timezone.utc)


def _handoff(**over) -> dict:
    data = {"handoff_version": 1, "investigation_id": "INV-2026-0042", "created_at": NOW.isoformat(),
            "created_by": "analyst@soc",
            "hosts": [{"name": "web01", "reason": "beaconing from this host"},
                      {"addresses": ["198.51.100.7"], "reason": "lateral movement target"},
                      {"fqdn": "unknown99.corp.example"}],
            "hints": {"cves": ["cve-2024-3094"], "techniques": ["T1190"], "packages": ["xz-utils", "openssh-server"]}}  # fmt: skip
    return {**data, **over}


def _ctx():
    from src.posture.service import ServiceContext

    return ServiceContext.from_env()


def _import(ctx, data: dict):
    from src.posture.handoff import import_handoff

    return import_handoff(ctx, json.dumps(data).encode(), "test", "analyst@test")


class TestContract:
    def test_a_valid_handoff_and_normalised_hints(self):
        handoff = Handoff.model_validate(_handoff())
        assert handoff.hints.cves == ("CVE-2024-3094",) and len(handoff.hosts) == 3

    @pytest.mark.parametrize(
        "change, message",
        [({"iocs": ["203.0.113.5"]}, "Extra inputs"),
         ({"hints": {"cves": ["CVE-24-1"]}}, "not a CVE id"),
         ({"hints": {"techniques": ["TA0001"]}}, "ATT&CK technique"),
         ({"hosts": [{"reason": "no identity"}]}, "needs a name, fqdn or address"),
         ({"hosts": [{"name": "a"}, {"name": "a"}]}, "listed twice"),
         ({"investigation_id": "../etc"}, "plain identifier"),
         ({"hosts": []}, "at least 1")],
    )  # fmt: skip
    def test_what_the_contract_refuses(self, change, message):
        with pytest.raises(ValueError, match=message):
            Handoff.model_validate(_handoff(**change))


class TestImport:
    def test_stored_private_ledgered_and_replays_refused(self, configured_home):
        ctx = _ctx()
        assert _import(ctx, _handoff())["status"] == "imported"
        stored = configured_home / "handoffs" / "INV-2026-0042.json"
        assert stat.S_IMODE(stored.stat().st_mode) == 0o600
        entry = [e for e in read_entries(ctx.home.ledger_file) if e["action"] == "handoff_imported"][-1]
        assert entry["subject"] == "INV-2026-0042" and entry["detail"]["cves"] == ["CVE-2024-3094"]
        assert _import(ctx, _handoff())["status"] == "already_imported"
        with pytest.raises(PostureError, match="replay"):
            _import(ctx, _handoff(created_at=(NOW - timedelta(hours=1)).isoformat()))
        with pytest.raises(PostureError, match="different content"):
            _import(ctx, _handoff(created_by="someone-else@soc"))
        assert (
            _import(ctx, _handoff(created_at=(NOW + timedelta(minutes=5)).isoformat(), hosts=[{"name": "web01"}]))[
                "hosts"
            ]
            == 1
        )


class TestSelectorAndReport:
    def test_the_selector_takes_only_named_hosts_and_the_scope_still_decides(self, configured_home):
        from src.posture.service import inventory_resolve

        ctx = _ctx()
        _import(ctx, _handoff())
        resolved = inventory_resolve(ctx, "handoff:INV-2026-0042")
        assert [h["name"] for h in resolved["in_scope"]] == ["web01.corp.example"]
        assert [h["name"] for h in resolved["refused"]] == ["ext01.example.net"]  # named by IR, outside the scope

    def test_the_report_answers_the_hints_per_host(self, configured_home, tmp_path):
        from src.posture import sboms
        from src.posture.handoff import report
        from src.posture.service import findings_import

        ctx = _ctx()
        _import(ctx, _handoff())
        findings_import(ctx, _write_batch(tmp_path, batch("r1", [vuln(SSH_CVE, host="web01.corp.example"),
                        vuln(XZ_CVE, package="xz-utils", version="5.6.0", host="web01.corp.example")],
                        hosts=("web01.corp.example",))), "t")  # fmt: skip
        cdx = {"bomFormat": "CycloneDX", "components": [{"name": "xz-utils", "version": "5.6.0"}]}
        sboms.save(ctx.home, sboms.HostInventory(host_id="web01.corp.example", host_name="web01.corp.example",
                                                 collected_at=NOW, run_id="20261117T000000Z-0000abcd", os="debian 12",
                                                 packages=1, complete=True),
                   {"trivy": json.dumps(cdx).encode()})  # fmt: skip
        target = tmp_path / "report.json"
        answer = report(ctx, "INV-2026-0042", "analyst@test", target)
        assert answer["label"].startswith("posture context, not evidence")
        web, ext, unknown = answer["hosts"]
        found = web["matched"][0]
        assert found["in_scope"] and [f["package"] for f in found["hinted_cves"]["CVE-2024-3094"]] == ["xz-utils"]
        assert found["packages"] == {"xz-utils": ["5.6.0"], "openssh-server": None} and found["active"] == 2
        assert not ext["matched"][0]["in_scope"] and ext["matched"][0]["refused"]
        assert unknown["known_to_posture"] is False and unknown["matched"] == []
        assert json.loads(target.read_text())["investigation_id"] == "INV-2026-0042"
        assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_cli_and_mcp(configured_home, tmp_path):
    import asyncio

    from fastmcp import Client
    from tests.posture.test_cli import run_cli

    from src.posture.server import build_server

    source = tmp_path / "handoff.json"
    source.write_text(json.dumps(_handoff()))
    imported = run_cli(configured_home, "posture", "handoff", "import", str(source), "-o", "summary")
    assert imported.returncode == 0 and "handoff:INV-2026-0042" in imported.stdout, imported.stderr
    for fmt in ("json", "table", "summary"):
        assert run_cli(configured_home, "posture", "handoff", "list", "-o", fmt).returncode == 0
        shown = run_cli(configured_home, "posture", "handoff", "report", "INV-2026-0042", "-o", fmt)
        assert shown.returncode == 0 and "INV-2026-0042" in shown.stdout, shown.stderr
    missing = run_cli(configured_home, "posture", "handoff", "report", "INV-NOPE")
    assert missing.returncode == 2 and "no handoff imported" in missing.stderr

    async def mcp() -> dict:
        async with Client(build_server()) as client:
            await client.call_tool(
                "posture_handoff_import", {"handoff": _handoff(created_at=(NOW + timedelta(minutes=1)).isoformat())}
            )
            listed = json.loads((await client.call_tool("posture_handoffs", {}))[0].text)
            answered = json.loads(
                (await client.call_tool("posture_handoff_report", {"investigation_id": "INV-2026-0042"}))[0].text
            )
            return {"listed": listed, "answered": answered}

    result = asyncio.run(mcp())
    assert result["listed"]["handoffs"][0]["selector"] == "handoff:INV-2026-0042"
    assert len(result["answered"]["hosts"]) == 3


def test_a_short_name_never_selects_several_hosts(configured_home):
    from types import SimpleNamespace

    from src.posture.handoff import matched
    from src.shared.handoff_schema import HandoffHost

    host = lambda name, address: SimpleNamespace(name=name, host_id=name, fqdn=name, connect_name=None,  # noqa: E731
                                                 addresses=(address,), resolved_addresses=())  # fmt: skip
    inventory = [
        host("web.a.example", "192.0.2.1"),
        host("web.b.example", "192.0.2.2"),
        host("db.a.example", "192.0.2.3"),
    ]
    assert matched(HandoffHost(name="web"), inventory) == []  # ambiguous: not both
    assert [h.name for h in matched(HandoffHost(name="db"), inventory)] == ["db.a.example"]  # the only one
    assert [h.name for h in matched(HandoffHost(fqdn="web.b.example"), inventory)] == ["web.b.example"]


# ── direct tests (CI policy: every public function named by a test) ──


def test_list_handoffs_is_empty_before_any_import(configured_home):
    from src.posture.handoff import list_handoffs

    assert list_handoffs(_ctx()) == {"handoffs": []}


def test_list_handoffs_lists_each_import_by_id_and_names_a_file_it_cannot_trust(configured_home):
    from src.posture.handoff import list_handoffs

    ctx = _ctx()
    _import(ctx, _handoff())
    _import(ctx, _handoff(investigation_id="INV-2026-0001", created_by="lead@soc", hosts=[{"name": "db01"}]))
    shared = configured_home / "handoffs" / "INV-2026-0099.json"
    shared.write_text((configured_home / "handoffs" / "INV-2026-0001.json").read_text())
    shared.chmod(0o644)  # readable by others: never read as a handoff
    rows = list_handoffs(ctx)["handoffs"]
    assert [r["investigation_id"] for r in rows] == ["INV-2026-0001", "INV-2026-0042", "INV-2026-0099"]
    assert rows[0] == {"investigation_id": "INV-2026-0001", "created_at": NOW.isoformat(), "created_by": "lead@soc",
                       "hosts": 1, "selector": "handoff:INV-2026-0001"}  # fmt: skip
    assert rows[1]["hosts"] == 3 and rows[1]["selector"] == "handoff:INV-2026-0042"
    assert set(rows[2]) == {"investigation_id", "problem"} and "private regular file" in rows[2]["problem"]

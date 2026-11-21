"""Exceptions and VEX: requested, approved by a person, in force until they end,
then the findings reopen."""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

import pytest
from tests.posture.test_findings import SSH_CVE, T0, XZ_CVE, _write_batch, batch, vuln
from tests.posture.test_mcp_gated import _sign

from src.posture import exceptions, gated, vex
from src.posture.findings.store import Filters, FindingsStore

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")

UNTIL = (datetime.now(timezone.utc) + timedelta(days=30)).date().isoformat()
OPENVEX = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://vendor.example/vex/1", "author": "Vendor PSIRT",
           "statements": [{"vulnerability": {"name": "CVE-2024-3094"}, "products": [{"@id": "pkg:deb/debian/xz-utils@5.6.0-0.2"}],
                           "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"},
                          {"vulnerability": {"name": "CVE-2024-6387"}, "products": [{"@id": "pkg:deb/debian/openssh-server@1"}],
                           "status": "affected"}]}  # fmt: skip


def _ctx(days: int = 0):
    from src.posture.service import ServiceContext

    return ServiceContext.from_env(now=lambda: datetime.now(timezone.utc) + timedelta(days=days))


def _xz(host: str, version: str = "5.6.0-0.2") -> dict:
    return {**vuln(XZ_CVE, host=host), "package": {"name": "xz-utils", "version": version, "type": "deb"}}


def _seed(ctx, tmp_path, run="r1", hosts=("web01", "db01")):
    from src.posture.service import findings_import

    found = [vuln(SSH_CVE, host="web01"), *(_xz(h) for h in hosts)]
    findings_import(ctx, _write_batch(tmp_path, batch(run, found, hosts=hosts), f"{run}.json"), "t")


def _states(ctx) -> dict[tuple[str, str], str]:
    page = FindingsStore(ctx.home.findings_db).query("default", Filters(states=(), limit=500))
    return {
        (d["host"]["id"], (d.get("vulnerability") or {}).get("id")): d["posture"]["state"] for d in page["findings"]
    }


def _accepted_xz(ctx, kind="accepted", selector=None):
    rules = exceptions.build_rules(ctx, [], "CVE-2024-3094", selector, "xz-utils")
    requested = exceptions.request(ctx, "analyst", kind=kind, justification="not reachable: no sshd linkage on these",
                                   owner="platform team", until=UNTIL, rules=rules, compensating="egress filtering")  # fmt: skip
    return requested


def test_a_request_changes_nothing_and_an_approval_excepts_until_revoked(configured_home, tmp_path):
    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    assert requested["state"] == "requested" and requested["matches_now"]["findings"] == 2
    exceptions.enforce(ctx)  # every command and job runs this: a request still hides nothing
    assert set(_states(ctx).values()) == {"new"}, "a request hides nothing"
    approved = exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    assert approved["applied"]["excepted"] == 2
    states = _states(ctx)
    assert states[("web01", "CVE-2024-3094")] == states[("db01", "CVE-2024-3094")] == "accepted"
    assert states[("web01", "CVE-2024-6387")] == "new", "only what the exception names"
    active = FindingsStore(ctx.home.findings_db).query("default", Filters())
    assert active["total"] == 1, "accepted findings leave the active views"
    listed = exceptions.listing(ctx)["exceptions"][0]
    assert (listed["state"], listed["findings"], listed["approver"]) == ("approved", 2, "manager")
    revoked = exceptions.revoke(ctx, requested["exception_id"], "the vendor fix is out", "manager")
    assert revoked["applied"]["reopened"] == 2 and set(_states(ctx).values()) == {"new", "reopened"}


def test_expiry_reopens_and_is_recorded_once(configured_home, tmp_path):
    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    later = _ctx(days=31)
    assert exceptions.status(later, requested["exception_id"])["state"] == "expired"
    assert exceptions.enforce(later)["reopened"] == 2
    exceptions.enforce(later)
    expiries = [e for e in map(json.loads, ctx.home.ledger_file.read_text().splitlines())
                if e["action"] == "exception_expired"]  # fmt: skip
    assert len(expiries) == 1


def test_new_matching_findings_are_excepted_at_ingest_and_absent_ones_fixed(configured_home, tmp_path):
    ctx = _ctx()
    _seed(ctx, tmp_path, "r1", hosts=("web01",))
    requested = _accepted_xz(ctx)  # every host
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    _seed(ctx, tmp_path, "r2", hosts=("web01", "db01"))
    states = _states(ctx)
    assert states[("db01", "CVE-2024-3094")] == "accepted", "a new finding the rule covers is excepted on arrival"
    assert states[("web01", "CVE-2024-3094")] == "accepted", "seen again: still accepted"
    from src.posture.service import findings_import

    later = batch("r3", [vuln(SSH_CVE, host="web01")], hosts=("web01",), at=T0 + timedelta(days=1))
    findings_import(ctx, _write_batch(tmp_path, later, "r3.json"), "t")
    assert _states(ctx)[("web01", "CVE-2024-3094")] == "fixed", "a complete rescan without it: fixed, as any finding"


def test_a_selector_and_a_package_narrow_the_rule(configured_home, tmp_path):
    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx, selector="host:db01.corp.example")
    assert [r["host"] for r in requested["rules"]] == ["db01.corp.example"]
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    states = _states(ctx)
    assert states[("db01", "CVE-2024-3094")] == "accepted" and states[("web01", "CVE-2024-3094")] == "new"


def test_a_tampered_request_applies_nothing(configured_home, tmp_path):
    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    path = ctx.home.state_dir / "exceptions" / requested["exception_id"] / "request.json"
    record = json.loads(path.read_text())
    path.write_text(json.dumps({**record, "until": (datetime.now(timezone.utc) + timedelta(days=300)).isoformat()}))
    assert exceptions.status(ctx, requested["exception_id"])["state"] == "tampered"
    assert exceptions.enforce(ctx)["reopened"] == 2


@pytest.mark.parametrize("until, message", [
    ("2020-01-01", "in the past"),
    ((datetime.now(timezone.utc) + timedelta(days=400)).date().isoformat(), "365 days"),
    ("2027-01-01T00:00:00", "zone"),
    ("soon", "a date"),
])  # fmt: skip
def test_an_end_date_is_mandatory_and_bounded(configured_home, until, message):
    ctx = _ctx()
    with pytest.raises(exceptions.ExceptionError, match=message):
        exceptions.request(ctx, "a", kind="accepted", justification="j", owner="o", until=until,
                           rules=[{"fingerprint": "a" * 64}])  # fmt: skip


def test_what_a_request_must_name(configured_home):
    ctx = _ctx()
    cases = [
        (([], None, None, None), "name the findings"),
        ((["ab"], None, None, None), "fingerprint"),
        ((["a" * 64], "CVE-1", None, None), "name the findings"),
        (([], "CVE-2024-3094", "host:nowhere.example", None), "no host"),
        (([], "bad id!", None, None), "issue"),
    ]
    for args, message in cases:
        with pytest.raises(Exception, match=message):
            exceptions.build_rules(ctx, *args)
    with pytest.raises(exceptions.ExceptionError, match="justification"):
        exceptions.request(ctx, "a", kind="accepted", justification=" \x07 ", owner="o", until=UNTIL,
                           rules=[{"fingerprint": "a" * 64}])  # fmt: skip


def test_approval_needs_the_exact_request_and_happens_once(configured_home, tmp_path):
    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    with pytest.raises(exceptions.ExceptionError, match="not the one"):
        exceptions.approve(ctx, requested["exception_id"], "0" * 64, "manager")
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    with pytest.raises(exceptions.ExceptionError, match="only a requested one"):
        exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")


def test_with_approver_keys_only_a_listed_key_approves(approver, tmp_path):
    ctx, alice, mallory = approver
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    with pytest.raises(exceptions.ExceptionError, match="--key"):
        exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    with pytest.raises(exceptions.ExceptionError, match="not one of"):
        exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager", mallory)
    approved = exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager", alice)
    assert approved["signer"] == "alice@corp" and approved["applied"]["excepted"] == 2


def test_over_mcp_a_person_signs_the_approval(approver, tmp_path):
    from src.posture import approval_gate as gate

    ctx, alice, mallory = approver
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    shown = gated.exception_approve_request(ctx, requested["exception_id"], requested["sha256"], "mcp client")
    record = json.loads(shown["message"])
    assert record["action"] == "exception_approve" and record["justification"].startswith("not reachable")
    with pytest.raises(gate.GateError, match="does not verify"):
        gated.exception_approve_confirm(ctx, shown["request_id"], _sign(shown, mallory), "mcp client")
    assert set(_states(ctx).values()) == {"new"}, "nothing excepted without the approver"
    result = gated.exception_approve_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp client")
    assert result["signer"] == "alice@corp" and result["applied"]["excepted"] == 2


def test_vex_not_affected_statements_become_a_request(configured_home, tmp_path):
    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = vex.vex_import(ctx, "analyst", json.dumps(OPENVEX).encode(), UNTIL, "security architecture")
    assert requested["kind"] == "not_affected" and requested["vex"]["other"] == 1
    assert requested["rules"] == [{"issue_id": "CVE-2024-3094", "host": None, "package_name": "xz-utils",
                                   "package_type": "deb", "package_version": "5.6.0-0.2"}]  # fmt: skip
    assert requested["scope"]["packages"] == ["deb:xz-utils@5.6.0-0.2"] and requested["scope"]["hosts"] == "every host"
    kept = ctx.home.state_dir / "exceptions" / requested["exception_id"] / "source.bin"
    assert json.loads(kept.read_bytes()) == OPENVEX, "the evidence is kept verbatim"
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    page = FindingsStore(ctx.home.findings_db).query("default", Filters(states=("not_affected",)))
    assert page["total"] == 2 and page["findings"][0]["posture"]["vex_status"] == "not_affected"
    assert page["findings"][0]["posture"]["exception_id"] == requested["exception_id"]


def test_cyclonedx_and_csaf_vex_are_read():
    cyclonedx = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"bom-ref": "x", "purl": "pkg:rpm/redhat/expat@2.5.0"}],
                 "vulnerabilities": [{"id": "CVE-2024-45491", "analysis": {"state": "not_affected", "justification": "code_not_reachable"},
                                      "affects": [{"ref": "x"}]},
                                     {"id": "CVE-2024-0001", "analysis": {"state": "exploitable"}}]}  # fmt: skip
    parsed = vex.parse(json.dumps(cyclonedx).encode())
    assert parsed["format"] == "cyclonedx"
    assert parsed["statements"] == [("CVE-2024-45491", ("rpm", "expat", "2.5.0"), "code_not_reachable")]
    csaf = {"document": {"category": "csaf_vex", "csaf_version": "2.0", "publisher": {"name": "Vendor"}, "tracking": {"id": "V-1"}},
            "product_tree": {"branches": [{"branches": [{"product": {"product_id": "P1", "name": "openssl",
                                           "product_identification_helper": {"purl": "pkg:deb/debian/openssl@3"}}}]}]},
            "vulnerabilities": [{"cve": "CVE-2024-5535", "product_status": {"known_not_affected": ["P1"], "fixed": ["P2"]},
                                 "flags": [{"label": "vulnerable_code_not_present", "product_ids": ["P1"]}]}]}  # fmt: skip
    parsed = vex.parse(json.dumps(csaf).encode())
    assert parsed["statements"] == [("CVE-2024-5535", ("deb", "openssl", "3"), "vulnerable_code_not_present")]
    assert parsed["other"] == 1
    for bad, message in ((b"[]", "JSON object"), (b"{", "not JSON"), (b'{"a": 1}', "not a VEX document")):
        with pytest.raises(exceptions.ExceptionError, match=message):
            vex.parse(bad)
    assert vex.purl("pkg:npm/%40scope/left-pad@1.0") == ("npm", "left-pad", "1.0")
    assert vex.purl("pkg:deb/debian/openssh-server@1%3A9.2p1-2") == ("deb", "openssh-server", "1:9.2p1-2")
    assert vex.purl("not-a-purl") is None and vex.purl("pkg:foo") is None


def test_exports_mark_excepted_findings(configured_home, tmp_path):
    from src.posture.export_dojo import finding
    from src.posture.export_ocsf import event

    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    document = FindingsStore(ctx.home.findings_db).query("default", Filters(states=("accepted",)))["findings"][0]
    assert event(document, "default", "test")["status_id"] == 3, "OCSF: suppressed"
    found = finding(document)
    assert found["active"] is False and f"exception-{requested['exception_id']}" in found["tags"]


def test_an_existing_store_is_upgraded_in_place(configured_home, tmp_path):
    ctx = _ctx()
    _seed(ctx, tmp_path)
    db = sqlite3.connect(ctx.home.findings_db)
    db.execute("DROP TABLE exception_rules")
    db.execute("ALTER TABLE findings DROP COLUMN exception_id")
    db.execute("ALTER TABLE findings DROP COLUMN exception_until")
    db.execute("PRAGMA user_version = 1")
    db.commit()
    db.close()
    assert len(_states(ctx)) == 3, "a reader of the older store still works"
    requested = _accepted_xz(ctx)
    assert exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "m")["applied"]["excepted"] == 2
    assert sqlite3.connect(ctx.home.findings_db).execute("PRAGMA user_version").fetchone()[0] == 3


def test_cli_exceptions_in_every_format(configured_home, tmp_path):
    from tests.posture.test_cli import run_cli

    ctx = _ctx()
    _seed(ctx, tmp_path)
    home = ctx.home.root
    made = run_cli(home, "posture", "exception", "request", "--issue", "CVE-2024-3094", "--package", "xz-utils",
                   "--justification", "not reachable", "--owner", "platform", "--until", UNTIL, "-o", "json")  # fmt: skip
    assert made.returncode == 0, made.stderr
    exception_id = json.loads(made.stdout)["exception_id"]
    for fmt in ("json", "table", "summary"):
        for args in (("exception", "list"), ("exception", "show", exception_id)):
            shown = run_cli(home, "posture", *args, "-o", fmt)
            assert shown.returncode == 0 and exception_id in shown.stdout, (args, fmt, shown.stderr)
    refused = run_cli(home, "posture", "exception", "approve", exception_id, "--sha256", "0" * 64)
    assert refused.returncode == 2 and "not the one" in refused.stderr
    no_terminal = run_cli(
        home, "posture", "exception", "approve", exception_id, "--sha256", json.loads(made.stdout)["sha256"]
    )
    assert no_terminal.returncode == 2 and "interactive terminal" in no_terminal.stderr
    vex_file = tmp_path / "vex.json"
    vex_file.write_text(json.dumps(OPENVEX))
    imported = run_cli(
        home, "posture", "vex", "import", str(vex_file), "--owner", "arch", "--until", UNTIL, "-o", "summary"
    )
    assert imported.returncode == 0 and "openvex" in imported.stdout, imported.stderr
    revoked = run_cli(home, "posture", "exception", "revoke", exception_id, "--reason", "withdrawn", "-o", "summary")
    assert revoked.returncode == 0 and "revoked" in revoked.stdout, revoked.stderr


def test_expiry_reopens_at_the_next_ingest_even_before_enforcement(configured_home, tmp_path):
    from src.posture.service import findings_import

    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    later = _ctx(days=31)  # expired; nothing has re-applied the rules yet
    again = batch("r9", [_xz("web01")], hosts=("web01",), at=T0 + timedelta(days=2))
    findings_import(later, _write_batch(tmp_path, again, "r9.json"), "t")
    assert _states(ctx)[("web01", "CVE-2024-3094")] == "reopened", "the store compares the rule's end with now"


def test_a_tampered_request_cannot_be_approved(configured_home, tmp_path):
    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    path = ctx.home.state_dir / "exceptions" / requested["exception_id"] / "request.json"
    record = json.loads(path.read_text())
    path.write_text(
        json.dumps({**record, "rules": [{"issue_id": "CVE-2024-6387", "host": None, "package_name": None}]})
    )
    current = exceptions.status(ctx, requested["exception_id"])
    assert current["state"] == "tampered" and "ledger" in current["problem"]
    with pytest.raises(exceptions.ExceptionError, match="tampered"):
        exceptions.approve(ctx, requested["exception_id"], current["sha256"], "manager")


def test_vex_never_widens_beyond_its_statements(configured_home, tmp_path):
    def statement(**over):
        return {"vulnerability": {"name": "CVE-2024-3094"}, "status": "not_affected",
                "products": [{"@id": "pkg:deb/debian/xz-utils@5.6.0-0.2"}], **over}  # fmt: skip

    document = {**OPENVEX, "statements": [
        statement(products=[]),                                     # no product: skipped, not "every package"
        statement(products=[{"@id": "https://vendor.example/p"}]),  # not a purl: skipped
        statement(products=[{"@id": "pkg:foo"}]),                   # no name: skipped
        statement(vulnerability={}),                                # no CVE id: skipped (never the issue "None")
        statement(products=[{"@id": "pkg:deb/debian/xz-utils@9.9"}]),  # another version
    ]}  # fmt: skip
    parsed = vex.parse(json.dumps(document).encode())
    assert parsed["skipped"] == 4 and parsed["statements"] == [("CVE-2024-3094", ("deb", "xz-utils", "9.9"), "")]
    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = vex.vex_import(ctx, "a", json.dumps(document).encode(), UNTIL, "arch")
    assert requested["matches_now"]["findings"] == 0, "the hosts run 5.6.0-0.2: a statement about 9.9 covers none"
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    assert set(_states(ctx).values()) == {"new"}
    with pytest.raises(exceptions.ExceptionError, match="no usable"):
        vex.vex_import(ctx, "a", json.dumps({**OPENVEX, "statements": [statement(products=[])]}).encode(), UNTIL, "o")


def test_hostile_vex_fails_cleanly():
    deep = b"[" * 100000 + b"]" * 100000
    for bad in (deep, b'{"document": {"csaf_version": "2.0"}, "vulnerabilities": [{"product_status": ["x"]}]}',
                b'{"@context": "openvex", "statements": "nope"}', b'{"bomFormat": "CycloneDX", "vulnerabilities": [1, "x"]}'):  # fmt: skip
        try:
            vex.parse(bad)
        except exceptions.ExceptionError:
            pass  # a clean refusal; anything else is a crash and fails the test
    nested: dict = {"product": {"product_id": "P", "product_identification_helper": {"purl": "pkg:deb/d/x@1"}}}
    for _ in range(200):
        nested = {"branches": [nested]}
    parsed = vex.parse(json.dumps({"document": {"category": "csaf_vex"}, "product_tree": nested,
                                   "vulnerabilities": [{"cve": "CVE-2024-1111", "product_status": {"known_not_affected": ["P"]}}]}).encode())  # fmt: skip
    assert parsed["statements"] == [] and parsed["skipped"] == 1, "a product deeper than the cap is not read"


def test_vex_text_is_cleaned_before_it_is_shown():
    document = {**OPENVEX, "author": "Vendor\x1b[2J\x1b]0;owned\x07 PSIRT", "@id": "id‮"}
    parsed = vex.parse(json.dumps(document).encode())
    assert "\x1b" not in parsed["author"] and "‮" not in parsed["id"]


def test_the_approver_sees_what_a_request_covers(approver, tmp_path):
    ctx, _alice, _mallory = approver
    _seed(ctx, tmp_path)
    rules = exceptions.build_rules(ctx, [], "CVE-2024-3094", None, None)
    requested = exceptions.request(ctx, "ai", kind="accepted", justification="j", owner="o", until=UNTIL, rules=rules)
    shown = json.loads(
        gated.exception_approve_request(ctx, requested["exception_id"], requested["sha256"], "ai")["message"]
    )
    assert shown["scope"]["hosts"] == "every host" and shown["scope"]["packages"] == "every package"
    assert shown["matches_now"] == 2


def test_enforcement_is_skipped_when_nothing_changed_and_runs_when_an_end_passes(configured_home, tmp_path):
    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    assert exceptions.enforce(ctx, force=False).get("skipped") is True
    assert exceptions.enforce(_ctx(days=31), force=False)["reopened"] == 2


def test_a_ledger_failure_cannot_keep_expired_findings_hidden(configured_home, tmp_path, monkeypatch):
    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")

    def full_disk(*_args, **_kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(exceptions, "append_entry", full_disk)
    exceptions.enforce_quietly(_ctx(days=31))
    assert _states(ctx)[("web01", "CVE-2024-3094")] == "reopened"


def test_a_store_restored_from_before_a_revocation_is_corrected(configured_home, tmp_path):
    import shutil

    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    backup = tmp_path / "backup.db"
    with sqlite3.connect(ctx.home.findings_db) as db:  # a consistent copy, as a backup tool takes it
        db.execute("PRAGMA wal_checkpoint(FULL)")
    shutil.copy(ctx.home.findings_db, backup)
    exceptions.revoke(ctx, requested["exception_id"], "fixed upstream", "manager")
    with sqlite3.connect(backup) as old, sqlite3.connect(ctx.home.findings_db) as live:
        old.backup(live)  # the store goes back to before the revocation
    assert _states(ctx)[("web01", "CVE-2024-3094")] == "accepted"
    exceptions.enforce_quietly(ctx)
    assert _states(ctx)[("web01", "CVE-2024-3094")] == "reopened", "the revoked exception hides nothing again"


def test_the_ledger_is_read_once_per_change_not_once_per_exception(configured_home, tmp_path, monkeypatch):
    ctx = _ctx()
    _seed(ctx, tmp_path)
    for _ in range(5):
        _accepted_xz(ctx)
    reads = []
    original = exceptions.read_entries
    monkeypatch.setattr(exceptions, "read_entries", lambda path: reads.append(path) or original(path))
    exceptions.enforce_quietly(ctx)
    exceptions.enforce_quietly(ctx)
    assert len(reads) <= 1


def test_a_purl_version_with_control_characters_is_refused():
    assert vex.purl("pkg:deb/debian/openssl@1.0%0A%1B%5B2J%E2%80%AEevil") is None
    assert vex.purl("pkg:rpm/rocky/expat@2.5.0-6.el9_8.7") == ("rpm", "expat", "2.5.0-6.el9_8.7")


def test_rules_mixing_missing_and_present_values_sort_without_error():
    rows = exceptions.rule_rows([
        {"exception_id": "exc-1", "kind": "not_affected", "until": "u", "issue_id": "CVE-1", "host": None,
         "package_name": "p", "package_type": "deb", "package_version": None},
        {"exception_id": "exc-1", "kind": "not_affected", "until": "u", "issue_id": "CVE-1", "host": None,
         "package_name": "p", "package_type": "deb", "package_version": "1.0"},
        {"exception_id": "exc-1", "kind": "not_affected", "until": "u", "fingerprint": "a" * 64}])  # fmt: skip
    assert len(rows) == 3
    document = {**OPENVEX, "statements": [
        {"vulnerability": {"name": "CVE-2024-3094"}, "status": "not_affected", "products": [{"@id": "pkg:deb/d/xz-utils"}]},
        {"vulnerability": {"name": "CVE-2024-3094"}, "status": "not_affected", "products": [{"@id": "pkg:deb/d/xz-utils@5"}]}]}  # fmt: skip
    assert len(vex.parse(json.dumps(document).encode())["statements"]) == 2


# ── direct tests (CI policy: every public function named by a test) ──

NOON = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)


def test_parse_until_takes_a_date_or_a_zoned_datetime_ahead_of_now_within_a_year():
    assert exceptions.parse_until("2027-03-31", NOON) == datetime(2027, 3, 31, tzinfo=timezone.utc), "start of day"
    assert exceptions.parse_until(" 2026-12-01T10:00:00Z ", NOON) == datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
    shifted = exceptions.parse_until("2026-12-01T10:00:00+02:00", NOON)
    assert shifted == datetime(2026, 12, 1, 8, tzinfo=timezone.utc) and shifted.utcoffset() == timedelta(0)
    assert exceptions.parse_until("2027-11-20", NOON) <= NOON + timedelta(days=exceptions.MAX_DAYS)


@pytest.mark.parametrize("value, message", [
    ("2026-11-20T12:00:00Z", "in the past"),  # exactly now
    ("2026-11-19", "in the past"),
    ("2027-11-21", "365 days"),
    ("2026-12-01T10:00:00", "give the zone"),
    ("next week", "a date"),
    ("", "a date"),
    (None, "a date"),
])  # fmt: skip
def test_parse_until_refuses_past_far_off_zoneless_and_unreadable_ends(value, message):
    with pytest.raises(exceptions.ExceptionError, match=message):
        exceptions.parse_until(value, NOON)


def test_none_safe_sorts_none_first_and_never_compares_none_with_text():
    rows = [("exc-1", "deb"), ("exc-1", None), ("exc-0", "rpm"), (None, "x")]
    with pytest.raises(TypeError):
        sorted(rows)  # what the key is for
    assert sorted(rows, key=exceptions.none_safe) == [(None, "x"), ("exc-0", "rpm"), ("exc-1", None), ("exc-1", "deb")]
    assert exceptions.none_safe((None, 3, "a")) == ((False, ""), (True, "3"), (True, "a"))


def test_exception_ids_lists_only_exception_folders_newest_first(configured_home, tmp_path):
    ctx = _ctx()
    assert exceptions.exception_ids(ctx.home) == [], "no exceptions folder yet"
    _seed(ctx, tmp_path)
    made = _accepted_xz(ctx)["exception_id"]
    folder = ctx.home.state_dir / "exceptions"
    for name in ("exc-20260101T000000Z-aaaaaaaa", "exc-29990101T000000Z-bbbbbbbb", "exc-bad", "notes"):
        (folder / name).mkdir()
    assert exceptions.exception_ids(ctx.home) == [
        "exc-29990101T000000Z-bbbbbbbb",
        made,
        "exc-20260101T000000Z-aaaaaaaa",
    ]


def test_in_force_gives_the_rules_of_approved_exceptions_of_this_tenant_until_they_end(configured_home, tmp_path):
    import yaml

    from src.posture.findings.store import ts

    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    (ctx.home.state_dir / "exceptions" / "exc-20260101T000000Z-deadbeef").mkdir()  # unreadable: applies nothing
    assert exceptions.in_force(ctx) == [], "a request is not in force"
    exceptions.approve(ctx, requested["exception_id"], requested["sha256"], "manager")
    until = ts(datetime.fromisoformat(requested["until"]))
    assert exceptions.in_force(ctx) == [{**requested["rules"][0], "exception_id": requested["exception_id"],
                                         "kind": "accepted", "until": until}]  # fmt: skip
    assert exceptions.in_force(_ctx(days=31)) == [], "ended"
    config_file = ctx.home.root / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    config_file.write_text(yaml.safe_dump({**document, "tenant": "blue"}))
    assert exceptions.in_force(ctx) == [], "another tenant's exception"
    config_file.write_text(yaml.safe_dump(document))
    exceptions.revoke(ctx, requested["exception_id"], "fixed upstream", "manager")
    assert exceptions.in_force(ctx) == [], "revoked"


def test_store_approval_writes_the_approval_once_ledgers_it_and_applies_it(configured_home, tmp_path):
    from src.posture.ledger import read_entries

    ctx = _ctx()
    _seed(ctx, tmp_path)
    requested = _accepted_xz(ctx)
    exception_id = requested["exception_id"]
    core = exceptions.approval_core(ctx, exception_id, requested["sha256"], "manager", "terminal")
    stored = exceptions.store_approval(ctx, core, "manager", b"signature bytes")
    assert {k: stored[k] for k in core} == core and stored["applied"]["excepted"] == 2
    folder = ctx.home.state_dir / "exceptions" / exception_id
    assert json.loads((folder / "approval.json").read_bytes()) == core
    assert (folder / "approval.sig").read_bytes() == b"signature bytes"
    (entry,) = [e for e in read_entries(ctx.home.ledger_file) if e["action"] == "exception_approved"]
    assert entry["subject"] == exception_id and entry["actor"] == "manager"
    assert entry["detail"] == {"sha256": requested["sha256"], "method": "terminal", "signer": None}
    assert exceptions.status(ctx, exception_id)["state"] == "approved"
    with pytest.raises(exceptions.ExceptionError, match="written once"):
        exceptions.store_approval(ctx, core, "manager")
    with pytest.raises(exceptions.ExceptionError, match="no exception"):
        exceptions.store_approval(ctx, {**core, "exception_id": "exc-20260101T000000Z-00000000"}, "manager")


def test_read_document_reads_a_regular_file_and_refuses_links_fifos_and_oversize(tmp_path, monkeypatch):
    import os

    document = tmp_path / "vex.json"
    document.write_bytes(json.dumps(OPENVEX).encode())
    assert vex.read_document(document) == document.read_bytes()
    (tmp_path / "link.json").symlink_to(document)
    os.mkfifo(tmp_path / "fifo")  # no writer: a blocking open would hang
    for path, message in ((tmp_path / "link.json", "link.json: "), (tmp_path / "fifo", "not a regular file"),
                          (tmp_path / "absent.json", "No such file")):  # fmt: skip
        with pytest.raises(exceptions.ExceptionError, match=message):
            vex.read_document(path)
    monkeypatch.setattr(vex, "MAX_VEX_BYTES", len(document.read_bytes()))
    assert vex.read_document(document) == document.read_bytes(), "exactly the cap is read"
    monkeypatch.setattr(vex, "MAX_VEX_BYTES", len(document.read_bytes()) - 1)
    with pytest.raises(exceptions.ExceptionError, match="larger than"):
        vex.read_document(document)


@pytest.mark.asyncio
async def test_register_exception_tools_adds_the_exception_and_vex_tools(configured_home):
    from fastmcp import Client, FastMCP
    from fastmcp.exceptions import ToolError

    from src.posture.tools.exceptions import register_exception_tools

    mcp = FastMCP("test")
    register_exception_tools(mcp, _ctx())
    async with Client(mcp) as client:
        tools = {t.name: t for t in await client.list_tools()}
        listed = json.loads((await client.call_tool("posture_exceptions", {}))[0].text)
        with pytest.raises(ToolError, match="not an exception id"):
            await client.call_tool("posture_exception_show", {"exception_id": "../../etc"})
    assert set(tools) == {"posture_exception_request", "posture_exceptions", "posture_exception_show",
                          "posture_exception_revoke", "posture_exception_approve_request",
                          "posture_exception_approve", "posture_vex_import"}  # fmt: skip
    assert tools["posture_exceptions"].annotations.readOnlyHint is True
    assert tools["posture_exception_show"].annotations.readOnlyHint is True
    assert tools["posture_exception_request"].annotations.readOnlyHint is False, "it records a request"
    assert listed == {"exceptions": []}


def test_a_vex_path_that_is_a_directory_is_refused_and_leaves_no_file_open(tmp_path):
    """fdopen refused a directory before the regular-file check ran, and the fd stayed open."""
    import os

    from src.posture import vex

    before = len(os.listdir("/proc/self/fd"))
    for _ in range(5):
        with pytest.raises(vex.ExceptionError, match="not a regular file"):
            vex.read_document(tmp_path)
    assert len(os.listdir("/proc/self/fd")) == before

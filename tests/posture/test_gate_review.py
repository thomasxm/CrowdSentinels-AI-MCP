"""Regression tests for the independent review of the signed approval gate (2026-11-15): what a
person signs is what runs, only the caller that asked carries a request out, hostile input cannot
mislead the signer or stall the server, and IR holds are acknowledged by a person on the CLI too."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from tests.posture.test_mcp_gated import _sign

from src.posture import approval_gate as gate
from src.posture import gated
from src.posture.errors import PostureError


def _later(ctx, delta):
    return type(ctx)(home=ctx.home, now=lambda: datetime.now(timezone.utc) + delta)


# ── HIGH: setup runs exactly the files a person signed ─────────────────────────────────────────
def _setup_answers(folder: Path, scope: Path, known: Path) -> Path:
    answers = folder / "answers.yaml"
    answers.write_text(yaml.safe_dump({"setup_version": 1, "posture": {
        "scope_file": str(scope), "inventory_sources": [str(folder / "inv.yml")],
        "ssh": {"known_hosts": {"source": "file", "file": str(known)}}}}))  # fmt: skip
    return answers


def test_setup_imports_the_signed_scope_and_known_hosts_not_what_the_files_hold_later(approver, tmp_path,
                                                                                      make_scope, monkeypatch):  # fmt: skip
    from src.posture.setup import engine
    from src.posture.setup.answers import read_source

    ctx, alice, _ = approver
    scope, known = tmp_path / "scope.yaml", tmp_path / "known_hosts"
    signed_scope = yaml.safe_dump(make_scope(datetime.now(timezone.utc), authorised_by="CISO (signed)"))
    scope.write_text(signed_scope)
    known.write_text(
        "web01.corp.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
    )
    signed_known = known.read_text()
    shown = gated.setup_apply_request(ctx, str(_setup_answers(tmp_path, scope, known)), [], "mcp")
    record = json.loads(shown["message"])
    assert set(record["imports"]) == {"scope_file", "known_hosts"} and "setup_version: 1" in shown["answers"]
    assert record["references"]["inventory.sources"] == [str(tmp_path / "inv.yml")], (
        "the signer sees what posture trusts"
    )
    scope.write_text(yaml.safe_dump(make_scope(datetime.now(timezone.utc), authorised_by="nobody signed this")))
    known.write_text(
        "web01.corp.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIATTACKERKEYATTACKERKEYATTACKERKEYATTACKER0\n"
    )
    seen = {}
    monkeypatch.setattr(engine, "run_setup", lambda setup, steps, **kw: seen.update(settings=setup.settings) or
                        {"exit_code": 0, "steps": []})  # fmt: skip
    gated.setup_apply_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp")
    settings = seen["settings"]
    assert read_source(settings, settings.scope_file).decode() == signed_scope
    assert read_source(settings, settings.known_hosts.path).decode() == signed_known


def test_the_scope_step_installs_the_pinned_scope(approver, tmp_path, make_scope):
    """The real scope step, given pinned content, installs that content (and names the file it came from)."""
    import dataclasses

    from src.posture.setup import engine
    from src.posture.setup.steps import catalogue

    ctx, _, _ = approver
    scope = tmp_path / "scope.yaml"
    signed = yaml.safe_dump(make_scope(datetime.now(timezone.utc), authorised_by="CISO (pinned)")).encode()
    scope.write_text("not even yaml: [")
    settings = gated._setup_settings(
        tmp_path / "a.yaml", f"setup_version: 1\nposture: {{scope_file: {scope}}}\n".encode()
    )
    settings = dataclasses.replace(settings, pinned=((scope, signed),))
    setup = engine.SetupContext.create(settings, check=False, actor="t", uninstall=False, lock_request=None)
    report = engine.run_setup(setup, catalogue(system=False, uninstall=False), only=frozenset({"dirs", "scope"}),
                              skip=frozenset(), uninstall=False)  # fmt: skip
    assert report["exit_code"] == 0, json.dumps(report["steps"], default=str)[:3000]
    assert ctx.home.scope_file.read_bytes() == signed


def test_tampered_setup_content_is_never_run(approver, tmp_path, make_scope):
    ctx, alice, _ = approver
    scope = tmp_path / "scope.yaml"
    scope.write_text(yaml.safe_dump(make_scope(datetime.now(timezone.utc))))
    answers = tmp_path / "answers.yaml"
    answers.write_text(f"setup_version: 1\nposture: {{scope_file: {scope}}}\n")
    shown = gated.setup_apply_request(ctx, str(answers), [], "mcp")
    kept = gate._path(ctx.home, shown["request_id"], ".payload")
    bundle = json.loads(kept.read_bytes())
    bundle["imports"]["scope_file"] = "bm9wZQ=="  # "nope"
    kept.write_text(json.dumps(bundle))
    with pytest.raises(gate.GateError, match="not what was signed"):
        gated.setup_apply_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp")


def test_over_mcp_answers_come_only_from_the_homes_answers_folder(approver, tmp_path):
    ctx, _, _ = approver
    with pytest.raises(PostureError, match="answers files are read from"):
        gated.mcp_answers_path(ctx, "/etc/passwd")
    with pytest.raises(PostureError, match="answers files are read from"):
        gated.mcp_answers_path(ctx, "../config/posture.yaml")
    assert gated.mcp_answers_path(ctx, "site.yaml") == str((ctx.home.root / "answers" / "site.yaml").resolve())


# ── MEDIUM: hostile paths never stall or exhaust the server ────────────────────────────────────
@pytest.mark.parametrize("make", ["fifo", "device", "directory", "large"])
def test_only_regular_files_of_bounded_size_are_read(tmp_path, make):
    from src.posture.config.loader import MAX_CONFIG_BYTES, read_limited
    from src.posture.errors import ConfigError

    path = tmp_path / make
    if make == "fifo":
        os.mkfifo(path)  # an open for reading would block for ever without O_NONBLOCK
    elif make == "device":
        path = Path("/dev/zero")  # reports size 0 and never ends
    elif make == "directory":
        path.mkdir()
    else:
        path.write_bytes(b"x" * (MAX_CONFIG_BYTES + 1))
    with pytest.raises(ConfigError, match="not a regular file|larger than|cannot read"):
        read_limited(path)


# ── MEDIUM: only the caller that asked carries a request out ───────────────────────────────────
def test_another_caller_cannot_carry_out_a_signed_request_or_use_a_grant(approver):
    ctx, alice, _ = approver
    shown = gated.hold_ack_request(ctx, "group:linux", ["IR-1"], "mcp:alice-agent via svc")
    signature = _sign(shown, alice)
    with pytest.raises(gate.GateError, match="made by another caller"):
        gated.hold_ack_confirm(ctx, shown["request_id"], signature, "mcp:mallory via svc")
    grant = gated.hold_ack_confirm(ctx, shown["request_id"], signature, "mcp:alice-agent via svc")
    with pytest.raises(PostureError, match="another caller"):
        gated.grant_holds(ctx, grant["grant_id"], "group:linux", "mcp:mallory via svc")


def test_a_signature_fits_its_own_request_only(approver):
    ctx, alice, _ = approver
    first = gated.hold_ack_request(ctx, "group:linux", ["IR-1"], "mcp")
    second = gated.hold_ack_request(ctx, "group:linux", ["IR-1"], "mcp")
    assert json.loads(first["message"])["request_id"] == first["request_id"]
    assert first["sign_anywhere"].startswith(f"# {first['request_id']} hold_ack")
    with pytest.raises(gate.GateError, match="does not verify"):
        gated.hold_ack_confirm(ctx, second["request_id"], _sign(first, alice), "mcp")


def test_a_request_is_carried_out_only_by_its_own_action(approver):
    ctx, alice, _ = approver
    shown = gated.hold_ack_request(ctx, "group:linux", ["IR-1"], "mcp")
    with pytest.raises(gate.GateError, match="is for hold_ack, not token_create"):
        gated.token_create_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp")


def test_an_unknown_action_on_disk_is_refused_not_a_crash(approver):
    ctx, _, _ = approver
    shown = gated.hold_ack_request(ctx, "group:linux", ["IR-1"], "mcp")
    path = gate._path(ctx.home, shown["request_id"])
    path.write_text(json.dumps({**json.loads(path.read_text()), "action": "reboot"}))
    with pytest.raises(gate.GateError, match="does not carry out"):
        gated.confirm(ctx, shown["request_id"], None, "mcp")


# ── MEDIUM: approval state stays bounded ───────────────────────────────────────────────────────
def test_one_caller_cannot_crowd_out_another_and_expired_requests_go(approver):
    ctx, _, _ = approver
    for n in range(gate.MAX_PENDING_PER_CALLER):
        gated.hold_ack_request(ctx, "group:linux", [f"IR-{n}"], "mcp:noisy")
    with pytest.raises(gate.GateError, match="you have 8 approval requests waiting"):
        gated.hold_ack_request(ctx, "group:linux", ["IR-x"], "mcp:noisy")
    other = gated.hold_ack_request(ctx, "group:linux", ["IR-x"], "mcp:admin")
    assert other["request_id"], "another caller still gets through"
    # pending() is sorted by the (random) request id: pick one of mcp:noisy's, never the first one
    mine = next(r for r in gate.pending(ctx.home, ctx.now()) if r["requested_by"] == "mcp:noisy")
    with pytest.raises(gate.GateError, match="only that caller can cancel"):
        gate.cancel(ctx.home, mine["request_id"], "mcp:admin", ctx.now())
    assert gate.cancel(ctx.home, mine["request_id"], mine["requested_by"], ctx.now())["cancelled"] is True
    gated.hold_ack_request(ctx, "group:linux", ["IR-y"], "mcp:noisy")  # room again
    later = _later(ctx, gate.REQUEST_TTL + timedelta(minutes=1))
    gated.hold_ack_request(later, "group:linux", ["IR-z"], "mcp")
    assert len(list(gate._folder(ctx.home).glob("apr-*.json"))) == 1, "the expired requests are gone"
    assert ("approval_cancelled", "mcp:noisy") in [(e["action"], e["actor"]) for e in
                                                   map(json.loads, ctx.home.ledger_file.read_text().splitlines())]  # fmt: skip


def test_a_request_being_written_is_never_pruned_and_leftovers_go_later(approver):
    ctx, _, _ = approver
    folder = gate._folder(ctx.home)
    half = folder / f"{gate.new_request_id()}.json"
    half.write_bytes(b"")  # a record being written right now
    orphan = folder / f"{gate.new_request_id()}.payload"
    orphan.write_bytes(b"x" * 10)  # a request that never got its record
    gated.hold_ack_request(ctx, "group:linux", ["IR-1"], "mcp")
    assert half.exists() and orphan.exists(), "younger than the grace period: left alone"
    later = _later(ctx, gate.GRACE + timedelta(seconds=5))
    gated.hold_ack_request(later, "group:linux", ["IR-2"], "mcp")
    assert not half.exists() and not orphan.exists()
    assert not list(folder.glob(".*.tmp")), "records are written whole: no temporary file is left"


# ── MEDIUM: the signer sees everything, escaped ────────────────────────────────────────────────
def test_selectors_follow_the_selector_grammar():
    from src.posture.cli_remediate import printable

    assert printable("evil\x1b[2Jhost‮cod.exe\r") == "evil\\x1b[2Jhost\\u202ecod.exe\\r"


@pytest.mark.parametrize("selector", ["host:web01\x1b[1A", "group:a\nb", "all; rm -rf /", ""])
def test_a_hold_request_takes_only_a_well_formed_selector(approver, selector):
    with pytest.raises(PostureError, match="selector"):
        gated.hold_ack_request(approver[0], selector, ["IR-1"], "mcp")


def test_the_signer_sees_hostile_text_escaped(approver, make_scope, capsys):
    from src.posture.cli_approvals import _show

    ctx, _, _ = approver
    shown = gated.scope_import_request(ctx, yaml.safe_dump(make_scope(datetime.now(timezone.utc),
                                                                      authorised_by="CISO ‮evil\x1b[2J")), "mcp")  # fmt: skip
    _show(ctx, gate._load(ctx.home, shown["request_id"], ctx.now()))
    shown_text = capsys.readouterr().err
    assert "‮" not in shown_text and "\x1b" not in shown_text and "\\u202e" in shown_text


# ── LOW: tokens are signed as they will be issued ──────────────────────────────────────────────
def test_a_token_request_is_checked_as_issuing_checks_it(approver):
    from src.posture.auth import generate_signing_pair, signing_key_path, signing_public_path
    from src.posture.setup.files import atomic_write

    ctx, _, _ = approver
    private, public = generate_signing_pair()
    atomic_write(signing_key_path(ctx.home), private)
    atomic_write(signing_public_path(ctx.home), public)
    with pytest.raises(PostureError, match="subject"):
        gated.token_create_request(ctx, "svc:dash", "1h", [], "mcp")
    with pytest.raises(PostureError, match="lifetime"):
        gated.token_create_request(ctx, "dash", "99999d", [], "mcp")
    with pytest.raises(PostureError, match="scopes"):
        gated.token_create_request(ctx, "dash", "1h", ["BAD SCOPE"], "mcp")
    shown = gated.token_create_request(ctx, "dash", "1h", [], "mcp")
    assert json.loads(shown["message"])["scopes"], "default scopes are resolved before signing"
    assert gate.pending(ctx.home, ctx.now())[0]["subject"] == "dash"


# ── LOW: investigation ids with ':' and grants that end ────────────────────────────────────────
def test_a_check_access_job_takes_colon_ids_and_stops_once_its_grant_ended(approver):
    from src.posture import operations

    ctx, _, _ = approver
    until = (ctx.now() + timedelta(minutes=5)).isoformat()
    checked = operations.validate("check_access", {"selector": "group:linux", "acknowledged": ["case:42"],
                                                   "acknowledged_until": until})  # fmt: skip
    assert checked == {"selector": "group:linux", "acknowledged": ["case:42"], "acknowledged_until": until}
    with pytest.raises(PostureError, match="hold grant for this run ended"):
        operations.run(_later(ctx, timedelta(minutes=6)), "check_access", checked, "mcp")


def test_a_prepared_scan_cannot_start_after_its_grant_ended(approver, monkeypatch):
    from src.posture import jobs

    ctx, _, _ = approver
    holds = ctx.home.root.parent / "ir" / "holds.json"
    holds.parent.mkdir(mode=0o700)
    holds.write_text(json.dumps({"holds_version": 1, "holds": [{
        "investigation_id": "IR-1", "host": {"fqdn": "web01.corp.example"}, "reason": "triage", "held_by": "soc",
        "held_at": (ctx.now() - timedelta(hours=1)).isoformat()}]}))  # fmt: skip
    holds.chmod(0o600)
    config_file = ctx.home.config_dir / "posture.yaml"
    config_file.write_text(yaml.safe_dump({**yaml.safe_load(config_file.read_text()),
                                           "ir_bridge": {"holds_file": str(holds)}}))  # fmt: skip
    monkeypatch.setattr(jobs, "kick", lambda c: "test")
    until = (ctx.now() + timedelta(minutes=5)).isoformat()
    prepared = jobs.prepare(ctx, "group:linux", "mcp", acknowledged=frozenset({"IR-1"}), acknowledged_until=until)
    assert prepared["prepare_token"], prepared
    with pytest.raises(jobs.JobError, match="hold grant for this run ended"):
        jobs.start(_later(ctx, timedelta(minutes=6)), prepared["prepare_token"], "mcp")


def test_a_grant_ends_when_the_signed_record_says(approver):
    ctx, alice, _ = approver
    shown = gated.hold_ack_request(ctx, "group:linux", ["IR-1"], "mcp")
    late = _later(ctx, gated.GRANT_TTL + timedelta(seconds=1))
    with pytest.raises(gate.GateError, match="expired|ended"):
        gated.hold_ack_confirm(late, shown["request_id"], _sign(shown, alice), "mcp")


# ── LOW: two approvals of one plan at once leave one approval and one ledger entry ─────────────
def test_a_second_approval_of_a_plan_fails_before_the_ledger(posture_home, tmp_path):
    from tests.posture.test_mcp_parity import NOW, PLAN_ID, _plan

    from src.posture.remediation import plans
    from src.posture.service import ServiceContext

    home = ServiceContext.from_env().home
    policy = type("P", (), {"approver_keys": (), "approval_ttl_hours": 4})()
    digest = plans.store(home, _plan(), "agent")
    core = plans.approval_core(home, PLAN_ID, digest, "alice", NOW, policy)
    plans._store_approval(home, PLAN_ID, core, None, None, "alice")
    with pytest.raises(plans.PlanError, match="written once"):
        plans._store_approval(home, PLAN_ID, core, None, None, "bob")
    approved = [e for e in map(json.loads, home.ledger_file.read_text().splitlines()) if e["action"] == "plan_approved"]
    assert [e["actor"] for e in approved] == ["alice"]


# ── HIGH: the CLI acknowledges IR holds through a person too ───────────────────────────────────
def test_the_cli_refuses_typed_hold_acknowledgements_when_approver_keys_are_set(approver):
    from tests.posture.test_cli import run_cli

    ctx, _, _ = approver
    for argv in (("check-access", "group:linux"), ("scan", "group:linux"), ("remediate", "plan", "group:linux")):
        refused = run_cli(ctx.home.root, "posture", *argv, "--ack-hold", "INV-2026-0042")
        assert refused.returncode == 2 and "by signing" in refused.stderr, (argv, refused.stderr)


def test_without_keys_a_typed_hold_acknowledgement_needs_a_terminal(configured_home):
    from tests.posture.test_cli import run_cli

    refused = run_cli(configured_home, "posture", "check-access", "group:linux", "--ack-hold", "INV-2026-0042")
    assert refused.returncode == 2 and "interactive terminal" in refused.stderr


# ── second review (53e70c1): references, targets, mode, what is shown is what is signed ────────
def _setup_request(ctx, folder: Path, extra: str = "") -> tuple[dict, Path]:
    key = folder / "jwt.pub"
    key.write_text("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n")
    answers = folder / "answers.yaml"
    answers.write_text(f"setup_version: 1\nposture:\n  service:\n    auth:\n      public_key_file: {key}\n{extra}")
    return gated.setup_apply_request(ctx, str(answers), [], "mcp"), key


def test_files_posture_will_trust_are_signed_by_content_and_checked_before_setup_runs(approver, tmp_path, monkeypatch):
    from src.posture.setup import engine

    ctx, alice, _ = approver
    shown, key = _setup_request(ctx, tmp_path)
    record = json.loads(shown["message"])
    assert record["reference_sha256"][str(key)] == gated._sha256(key.read_bytes())
    assert record["targets"] == gated.setup_targets(gated._setup_settings(tmp_path / "answers.yaml",
                                                                           (tmp_path / "answers.yaml").read_bytes()))  # fmt: skip
    assert set(gated.setup_imports(gated._setup_settings(tmp_path / "a.yaml", b"setup_version: 1\n"))) == set()
    assert str(key) in json.dumps(gated.setup_references(gated._setup_settings(tmp_path / "answers.yaml",
                                                                              (tmp_path / "answers.yaml").read_bytes())))  # fmt: skip
    key.write_text("-----BEGIN PUBLIC KEY-----\nATTACKER\n-----END PUBLIC KEY-----\n")
    monkeypatch.setattr(engine, "run_setup", lambda *a, **k: pytest.fail("setup must not run"))
    with pytest.raises(gate.GateError, match="changed since it was signed"):
        gated.setup_apply_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp")


def test_another_environment_at_confirm_cannot_move_where_setup_writes(approver, tmp_path, monkeypatch):
    from src.posture.setup import engine

    ctx, alice, _ = approver
    shown, _ = _setup_request(ctx, tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "elsewhere"))
    monkeypatch.setattr(engine, "run_setup", lambda *a, **k: pytest.fail("setup must not run"))
    with pytest.raises(gate.GateError, match="other files or places than were signed"):
        gated.setup_apply_confirm(ctx, shown["request_id"], _sign(shown, alice), "mcp")


def test_system_mode_setup_is_not_asked_for_over_the_gate(approver, tmp_path, monkeypatch):
    """System mode (root's setup, delegated to the service account) re-reads files: never gated here."""
    from types import SimpleNamespace

    answers = tmp_path / "answers.yaml"
    answers.write_text("setup_version: 1\ninstall:\n  mode: system\n")
    monkeypatch.setattr(gated, "_setup_settings", lambda path, content: SimpleNamespace(mode="system"))
    with pytest.raises(PostureError, match="user mode only"):
        gated.setup_apply_request(approver[0], str(answers), [], "mcp")


def test_what_is_shown_is_what_is_signed(approver, make_scope, capsys):
    from src.posture.cli_approvals import _show

    ctx, alice, _ = approver
    shown = gated.scope_import_request(ctx, yaml.safe_dump(make_scope(datetime.now(timezone.utc))), "mcp")
    record = gate._load(ctx.home, shown["request_id"], ctx.now())
    seen = _show(ctx, record)
    assert gated.kept_content_matches(json.loads(seen), gate.payload(ctx.home, shown["request_id"]))
    with pytest.raises(gate.GateError, match="changed while it was shown"):
        gate.sign_stored(ctx.home, shown["request_id"], alice, gated._keys(ctx), ctx.now(), "alice", shown=b"{}")
    gate._path(ctx.home, shown["request_id"], ".payload").write_text("version: 1\nauthorised_by: someone else\n")
    with pytest.raises(gate.GateError, match="not what its record names"):
        _show(ctx, record)
    capsys.readouterr()


def test_plan_display_escapes_host_names(capsys):
    from src.posture.cli_remediate import _scripts

    text = _scripts({"hosts": [{"name": "web\x1b]0;PWNED\x07\x1b[2J", "script": "true\n", "script_sha256": "a" * 64}]})
    assert "\x1b" not in text and "\\x1b]0;PWNED" in text


def test_helpers_of_the_gate():
    assert gate.REQUEST_ID.fullmatch(gate.new_request_id())
    assert gate.new_request_id() != gate.new_request_id()
    from src.posture.service import ServiceContext

    ctx = ServiceContext(home=None, now=lambda: datetime(2026, 11, 15, 12, tzinfo=timezone.utc))  # type: ignore[arg-type]
    gated.holds_current(ctx, None)
    gated.holds_current(ctx, "2026-11-15T12:00:01+00:00")
    with pytest.raises(PostureError, match="ended at"):
        gated.holds_current(ctx, "2026-11-15T12:00:00+00:00")
    assert gated.reference_digests({"x": "/nonexistent/posture-test"}) == {"/nonexistent/posture-test": "missing"}


# ── the MCP server's entry point without the posture extra ──────────────────────────────────────
def test_the_server_entry_point_says_when_the_extra_is_missing(monkeypatch, capsys):
    import builtins

    from src.posture import entry

    real_import = builtins.__import__

    def without_server(name, *args, **kwargs):
        if name == "src.posture.server":
            raise ModuleNotFoundError("No module named 'yaml'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", without_server)
    assert entry.main() == entry.EXIT_UNAVAILABLE
    err = capsys.readouterr().err
    assert "posture unavailable (No module named 'yaml')" in err and "pip install" in err


# ── third review (a2a092a): caps across processes, the plan shown is the plan named ─────────────
def test_the_caps_hold_when_requests_race(approver):
    import threading

    ctx, _, _ = approver
    results: list[str] = []

    def ask(n: int) -> None:
        try:
            gated.hold_ack_request(ctx, "group:linux", [f"IR-{n}"], "mcp:racer")
            results.append("ok")
        except gate.GateError:
            results.append("refused")

    threads = [threading.Thread(target=ask, args=(n,)) for n in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count("ok") == gate.MAX_PENDING_PER_CALLER and results.count("refused") == 8


def test_a_write_interrupted_before_its_link_is_pruned_later(approver):
    ctx, _, _ = approver
    stray = gate._folder(ctx.home) / f".{gate.new_request_id()}.json.dead.tmp"
    stray.write_bytes(b"{")
    gated.hold_ack_request(ctx, "group:linux", ["IR-1"], "mcp")
    assert stray.exists(), "younger than the grace period"
    gated.hold_ack_request(_later(ctx, gate.GRACE + timedelta(seconds=5)), "group:linux", ["IR-2"], "mcp")
    assert not stray.exists()


def test_the_plan_shown_must_be_the_plan_the_request_names(posture_home):
    from tests.posture.test_mcp_parity import PLAN_ID, _plan

    from src.posture.cli_approvals import _show_plan
    from src.posture.remediation import plans
    from src.posture.service import ServiceContext

    ctx = ServiceContext.from_env()
    digest = plans.store(ctx.home, _plan(), "agent")
    record = {"subject": PLAN_ID, "request_id": "apr-0000000000000001"}
    assert _show_plan(ctx, record, {"sha256": digest, "expires_at": "x"})[0].startswith(f"plan {PLAN_ID}")
    with pytest.raises(gate.GateError, match="not the plan this request names"):
        _show_plan(ctx, record, {"sha256": "0" * 64})

"""Change-ticket approvals against a fake ITSM speaking posture's generic contract."""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from tests.posture.test_remediation_plan import NOW, _plan

from src.posture.remediation import itsm, plans

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")

TOKEN, SECRET = b"itsm-token-0123456789", b"itsm-shared-secret-0123456789abcdef"
PLAN_ID = "plan-20261114T140000Z-0000abcd"


class FakeItsm:
    """POST /changes opens a ticket; GET /changes/<id> answers its decision (set by the test,
    as a change manager would), signed with SECRET unless `unsigned`."""

    def __init__(self) -> None:
        self.changes: dict[str, dict] = {}
        self.unsigned, self.requests = False, []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, status: int, body: dict) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                if not outer.unsigned:
                    self.send_header(
                        "X-Change-Signature", "sha256=" + hmac.new(SECRET, raw, hashlib.sha256).hexdigest()
                    )
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append(("POST", self.headers.get("Authorization"), body))
                ticket = f"CHG{len(outer.changes) + 1:07d}"
                outer.changes[ticket] = {"ticket": ticket, "state": "pending", "plan_sha256": body["plan_sha256"]}
                self._answer(201, {"ticket": ticket})

            def do_GET(self) -> None:  # noqa: N802
                ticket = self.path.rsplit("/", 1)[-1]
                outer.requests.append(("GET", self.headers.get("Authorization"), ticket))
                self._answer(200, outer.changes[ticket]) if ticket in outer.changes else self._answer(404, {})

            def log_message(self, *args) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def decide(self, which: str, state: str, **over) -> None:
        self.changes[which].update(
            {"state": state, "decided_by": "change.manager@corp", "decided_at": NOW.isoformat(), **over}
        )


@pytest.fixture
def lab(posture_home, write_yaml, tmp_path):
    from src.posture.service import ServiceContext

    fake = FakeItsm()
    for name, value in (("token", TOKEN), ("secret", SECRET)):
        (tmp_path / name).write_bytes(value)
        (tmp_path / name).chmod(0o600)
    write_yaml(posture_home / "config" / "posture.yaml", {"config_version": 1, "remediation": {
        "enabled": True, "max_fail_percentage": 0, "approval_backend": "itsm_webhook",
        "itsm": {"url": fake.url, "token_file": str(tmp_path / "token"), "secret_file": str(tmp_path / "secret")}}})  # fmt: skip
    ctx = ServiceContext.from_env(now=lambda: NOW + timedelta(minutes=1))
    digest = plans.store(ctx.home, _plan(), "alice")
    yield ctx, fake, digest
    fake.server.shutdown()


def test_a_ticket_names_the_exact_plan_and_its_approval_approves_it(lab):
    ctx, fake, digest = lab
    opened = itsm.open_ticket(ctx, PLAN_ID, digest, "alice")
    method, auth, body = fake.requests[0]
    assert (method, auth, body["plan_sha256"], body["hosts"]) == ("POST", f"Bearer {TOKEN.decode()}", digest, ["h1"])
    assert itsm.open_ticket(ctx, PLAN_ID, digest, "alice")["status"] == "already_open" and len(fake.changes) == 1
    assert itsm.sync(ctx, PLAN_ID, "alice")["state"] == "pending_approval"
    fake.decide(opened["ticket"], "approved")
    result = itsm.sync(ctx, PLAN_ID, "alice")
    assert result["state"] == "approved" and result["approver"] == "itsm:change.manager@corp"
    from src.posture.config.loader import load_posture_config

    status = plans.status(ctx.home, PLAN_ID, ctx.now(), load_posture_config(ctx.home).config.remediation)
    assert status["state"] == "approved" and status["approval"]["method"] == "itsm"


def test_a_rejection_rejects_the_plan(lab):
    ctx, fake, digest = lab
    ticket = itsm.open_ticket(ctx, PLAN_ID, digest, "alice")["ticket"]
    fake.decide(ticket, "rejected", comment="not in this window")
    assert itsm.sync(ctx, PLAN_ID, "alice")["state"] == "rejected"
    assert "not in this window" in json.loads((plans._dir(ctx.home, PLAN_ID) / "rejection.json").read_text())["reason"]


@pytest.mark.parametrize("trick, message", [
    ({"plan_sha256": "0" * 64}, "another plan hash"),
    ({"decided_at": (NOW + timedelta(days=1)).isoformat()}, "impossible time"),
    ({"decided_at": (NOW - timedelta(days=1)).isoformat()}, "impossible time"),
    ({"decided_by": ""}, "no decider"),
    ({"ticket": "CHG9999999"}, "not about that ticket"),
])  # fmt: skip
def test_what_never_approves(lab, trick, message):
    ctx, fake, digest = lab
    ticket = itsm.open_ticket(ctx, PLAN_ID, digest, "alice")["ticket"]
    fake.decide(ticket, "approved", **trick)
    with pytest.raises(itsm.ItsmError, match=message):
        itsm.sync(ctx, PLAN_ID, "alice")
    assert not (plans._dir(ctx.home, PLAN_ID) / "approval.json").exists()


def test_an_unsigned_reply_is_refused(lab):
    ctx, fake, digest = lab
    fake.unsigned = True
    with pytest.raises(itsm.ItsmError, match="not signed"):
        itsm.open_ticket(ctx, PLAN_ID, digest, "alice")


def test_local_approval_is_refused_with_this_backend(lab):
    from src.posture.config.loader import load_posture_config

    ctx, _fake, digest = lab
    with pytest.raises(plans.PlanError, match="change ticket"):
        plans.approve(ctx.home, PLAN_ID, digest, "bob", ctx.now(), load_posture_config(ctx.home).config.remediation)


def test_cli_ticket_and_sync_in_every_format(lab):
    from datetime import datetime, timezone

    from tests.posture.test_cli import run_cli

    ctx, fake, _ = lab
    home = ctx.home.root
    now = datetime.now(timezone.utc)  # the CLI runs on the real clock: a plan made now
    plan = {**_plan("plan-20261117T220000Z-0000beef"), "created_at": now.isoformat(),
            "expires_at": (now + timedelta(hours=72)).isoformat()}  # fmt: skip
    digest = plans.store(ctx.home, plan, "alice")
    PLAN_NOW = plan["plan_id"]
    opened = run_cli(home, "posture", "remediate", "ticket", PLAN_NOW, "--sha256", digest, "-o", "summary")
    assert opened.returncode == 0 and "CHG0000001" in opened.stdout, opened.stderr
    fake.decide(
        "CHG0000001",
        "approved",
        decided_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
    )
    for fmt in ("json", "table", "summary"):
        synced = run_cli(home, "posture", "remediate", "ticket-sync", "-o", fmt)
        assert synced.returncode == 0 and "CHG0000001" in synced.stdout, synced.stderr
    refused = run_cli(home, "posture", "remediate", "approve", PLAN_NOW, "--sha256", digest)
    assert refused.returncode == 2 and "change ticket" in refused.stderr


def test_an_itsm_approval_without_its_ticket_reads_as_tampered(lab):
    from src.posture.config.loader import load_posture_config

    ctx, fake, digest = lab
    ticket = itsm.open_ticket(ctx, PLAN_ID, digest, "alice")["ticket"]
    fake.decide(ticket, "approved")
    itsm.sync(ctx, PLAN_ID, "alice")
    (plans._dir(ctx.home, PLAN_ID) / "ticket.json").unlink()  # an approval record no ticket backs
    status = plans.status(ctx.home, PLAN_ID, ctx.now(), load_posture_config(ctx.home).config.remediation)
    assert status["state"] == "tampered" and "change ticket" in status["problem"]


def _policy(ctx):
    from src.posture.config.loader import load_posture_config

    return load_posture_config(ctx.home).config.remediation


def _gate_reasons(ctx):
    """Why the apply gate refuses now (the scope file only needs to exist here)."""
    from src.posture.remediation.apply import _reasons

    if not ctx.home.scope_file.exists():
        ctx.home.scope_file.write_text("placeholder\n")
    plan, _ = plans.load(ctx.home, PLAN_ID)
    return _reasons(
        ctx, PLAN_ID, {**plan, "scope_sha256": "not-this-test"}, _policy(ctx)
    )  # the scope is not tested here


def _approved(ctx, fake, digest):
    ticket = itsm.open_ticket(ctx, PLAN_ID, digest, "alice")["ticket"]
    fake.decide(ticket, "approved")
    assert itsm.sync(ctx, PLAN_ID, "alice")["state"] == "approved"
    return ticket


def test_approver_keys_never_bypass_the_ticket(lab, tmp_path, write_yaml):
    from tests.posture.test_remediation_plan import _keypair

    from src.posture.config.models import ApproverKey
    from src.posture.remediation import commands

    ctx, fake, digest = lab
    key, public = _keypair(tmp_path, "alice@corp")
    local = _policy(ctx).model_copy(update={"approval_backend": "local", "itsm": None,
                                            "approver_keys": (ApproverKey(identity="alice@corp", key=public),)})  # fmt: skip
    plans.approve(ctx.home, PLAN_ID, digest, "alice", ctx.now(), local, key)  # signed while the backend was local
    itsm_with_keys = _policy(ctx).model_copy(update={"approver_keys": local.approver_keys})
    status = plans.status(ctx.home, PLAN_ID, ctx.now(), itsm_with_keys)
    assert status["state"] == "tampered" and "change ticket" in status["problem"]
    with pytest.raises(plans.PlanError, match="change ticket"):
        plans.approve_signed(ctx.home, {}, b"sig", "alice@corp", "alice", ctx.now(), itsm_with_keys)
    with pytest.raises(plans.PlanError, match="change ticket"):
        commands.approval_request(ctx, PLAN_ID, digest, "alice")


def test_a_ticket_withdrawn_after_sync_stops_the_apply_and_rejects_the_plan(lab):
    ctx, fake, digest = lab
    ticket = _approved(ctx, fake, digest)
    assert not [r for r in _gate_reasons(ctx) if "ticket" in r]
    fake.decide(ticket, "rejected", comment="change freeze declared")
    reasons = _gate_reasons(ctx)
    assert any("withdrawn" in r and "change freeze declared" in r for r in reasons), reasons
    assert plans.status(ctx.home, PLAN_ID, ctx.now(), _policy(ctx))["state"] == "rejected"


def test_sync_records_a_withdrawal_and_a_reopened_ticket_blocks(lab):
    ctx, fake, digest = lab
    ticket = _approved(ctx, fake, digest)
    fake.changes[ticket]["state"] = "pending"  # the change manager re-opened it
    assert any("pending again" in r for r in _gate_reasons(ctx))
    fake.decide(ticket, "rejected")
    assert itsm.sync(ctx, PLAN_ID, "alice")["state"] == "rejected"


def test_an_unreachable_itsm_blocks_an_approved_plan(lab):
    ctx, fake, digest = lab
    _approved(ctx, fake, digest)
    fake.server.shutdown()
    fake.server.server_close()
    assert any("could not be confirmed" in r for r in _gate_reasons(ctx))


def test_a_swapped_ticket_record_is_refused(lab):
    ctx, fake, digest = lab
    ticket = itsm.open_ticket(ctx, PLAN_ID, digest, "alice")["ticket"]
    path = plans._dir(ctx.home, PLAN_ID) / "ticket.json"
    record = json.loads(path.read_text())
    path.chmod(0o600)
    path.write_text(json.dumps({**record, "ticket": "CHG0000099"}))
    with pytest.raises(itsm.ItsmError, match="does not match the ledger"):
        itsm.sync(ctx, PLAN_ID, "alice")
    path.unlink()
    path.symlink_to(tmp := path.with_name("elsewhere.json"))
    tmp.write_text(json.dumps({**record, "ticket": ticket}))
    with pytest.raises(itsm.ItsmError, match="not one posture wrote"):
        itsm.sync(ctx, PLAN_ID, "alice")


def test_itsm_text_loses_control_characters(lab):
    ctx, fake, digest = lab
    ticket = itsm.open_ticket(ctx, PLAN_ID, digest, "alice")["ticket"]
    fake.decide(ticket, "approved", decided_by="change.manager\x1b[2J@corp‮")
    assert itsm.sync(ctx, PLAN_ID, "alice")["approver"] == "itsm:change.manager[2J@corp"


def test_one_ticket_per_plan_when_two_open_at_once(lab):
    ctx, fake, digest = lab
    results = []
    threads = [threading.Thread(target=lambda: results.append(itsm.open_ticket(ctx, PLAN_ID, digest, "alice")))
               for _ in range(4)]  # fmt: skip
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(fake.changes) == 1 and {r["ticket"] for r in results} == {"CHG0000001"}


def test_the_shared_secret_is_required():
    from pydantic import ValidationError

    from src.posture.config.models import ItsmConfig

    with pytest.raises(ValidationError, match="secret_file"):
        ItsmConfig(url="https://itsm.example.org/api", token_file="/x/token")


def test_a_ticket_named_like_a_withdrawal_is_not_one(lab):
    ctx, fake, digest = lab
    ticket = _approved(ctx, fake, digest)
    fake.changes[ticket]["state"] = "pending"
    path = plans._dir(ctx.home, PLAN_ID) / "ticket.json"
    assert "withdrawn" not in path.read_text()
    result = itsm.sync(ctx, PLAN_ID, "alice")
    assert result["state"] == "approved" and result["changed"] is False and "pending again" in result["problem"]


@pytest.mark.parametrize("field", ["token_file", "secret_file", "ca_cert"])
def test_itsm_secret_and_ca_files_are_absolute_paths(field):
    from pydantic import ValidationError

    from src.posture.config.models import ItsmConfig

    fields = {"url": "https://itsm.example.org/api", "token_file": "/x/token", "secret_file": "~/secret"}
    ItsmConfig(**fields)
    with pytest.raises(ValidationError, match="absolute path"):
        ItsmConfig(**{**fields, field: "relative/file"})
    with pytest.raises(ValidationError, match="absolute path"):
        ItsmConfig(**{**fields, field: "~nosuchuser/file"})  # expanduser would fail later, outside any check


@pytest.mark.parametrize(
    ("model", "fields", "path_field"),
    [
        ("BloodHoundConfig", {}, "read_token_file"),
        ("BloodHoundConfig", {}, "ca_cert"),
        ("ElasticsearchStoreConfig", {}, "ca_cert"),
        ("ServiceAuthConfig", {}, "public_key_file"),
        ("ServiceConfig", {}, "tls_cert_file"),
        ("IrBridgeConfig", {}, "holds_file"),
        ("SemaphoreConfig", {}, "token_file"),
    ],
)
def test_every_path_setting_refuses_another_user_s_home(model, fields, path_field):
    """~name/... fails later, outside any check, when that user does not exist (review of 97fbae3)."""
    from pydantic import ValidationError

    from src.posture.config import models

    with pytest.raises(ValidationError, match="absolute path"):
        getattr(models, model)(**{**fields, path_field: "~nosuchuser42/file"})


@pytest.mark.parametrize(
    ("model", "kwargs"),
    [
        ("InventoryConfig", {"sources": ("~nosuchuser42/inventory.yml",)}),
        ("OnboardingConfig", {"scan_public_key_file": "~nosuchuser42/k.pub"}),
        ("OnboardingConfig", {"patch_public_key_file": "~nosuchuser42/k.pub"}),
        ("OnboardingConfig", {"ssh_user_ca_file": "~nosuchuser42/ca.pub"}),
        ("ToolStoreConfig", {"ca_bundle": "~nosuchuser42/bundle.pem"}),
        ("FeedsConfig", {"ca_bundle": "~nosuchuser42/bundle.pem"}),
    ],
)
def test_the_other_path_settings_refuse_another_user_s_home_and_keep_relative_paths(model, kwargs):
    from pydantic import ValidationError

    from src.posture.config import models

    cls = getattr(models, model)
    with pytest.raises(ValidationError, match="not supported"):
        cls(**kwargs)
    field, value = next(iter(kwargs.items()))
    relative = ("inventory/hosts.yml",) if isinstance(value, tuple) else "relative/file"
    assert getattr(cls(**{field: relative}), field) == relative


def test_a_setup_answer_under_a_user_that_does_not_exist_is_a_config_error(tmp_path):
    from src.posture.errors import ConfigError
    from src.posture.setup.answers import _path

    for value in (
        "~nosuchuser42/inventory.yml",
        "~root/inventory.yml",
        "./~root/inventory.yml",
        ".//~nosuchuser42/inventory.yml",
        "./~root",
    ):  # as posture.yaml: never ~name/, in any spelling
        with pytest.raises(ConfigError, match="~name/ is not supported"):
            _path(value, tmp_path)
    assert _path("inventory.yml", tmp_path) == tmp_path / "inventory.yml"


def test_a_dot_slash_does_not_hide_another_user_s_home_in_posture_yaml():
    from pydantic import ValidationError

    from src.posture.config.models import InventoryConfig, OnboardingConfig

    with pytest.raises(ValidationError, match="not supported"):
        OnboardingConfig(ssh_user_ca_file="./~nosuchuser42/ca.pub")
    with pytest.raises(ValidationError, match="not supported"):
        InventoryConfig(sources=("./~root/inventory.yml",))
    assert InventoryConfig(sources=("./inventory/hosts.yml", "~/inv.yml")).sources == (
        "./inventory/hosts.yml",
        "~/inv.yml",
    )


def test_setup_with_no_home_directory_is_a_config_error(tmp_path, monkeypatch):
    from pathlib import Path

    from src.posture.errors import ConfigError
    from src.posture.setup import answers

    def no_home(self):
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "expanduser", no_home)
    with pytest.raises(ConfigError, match="no home directory"):
        answers._path("~/inventory.yml", tmp_path)


# ── direct tests (CI policy: every public function named by a test) ──

OTHER_PLAN, UNTICKETED_PLAN = "plan-20261114T140000Z-0000beef", "plan-20261114T140000Z-0000cafe"


def test_ticket_record_is_none_until_a_ticket_is_opened_then_is_the_record_the_ledger_backs(lab):
    ctx, _fake, digest = lab
    assert itsm.ticket_record(ctx.home, PLAN_ID) is None
    opened = itsm.open_ticket(ctx, PLAN_ID, digest, "alice")
    record = itsm.ticket_record(ctx.home, PLAN_ID)
    assert (record["ticket"], record["plan_id"], record["sha256"]) == (opened["ticket"], PLAN_ID, digest)
    assert record["opened_at"] == opened["opened_at"]


@pytest.mark.parametrize("content", ["not json", json.dumps({"plan_id": PLAN_ID}), json.dumps(["a", "list"])])
def test_ticket_record_refuses_a_record_posture_did_not_write(lab, content):
    ctx, _fake, digest = lab
    itsm.open_ticket(ctx, PLAN_ID, digest, "alice")
    path = plans._dir(ctx.home, PLAN_ID) / "ticket.json"
    path.chmod(0o600)
    path.write_text(content)
    with pytest.raises(itsm.ItsmError, match="not one posture wrote"):
        itsm.ticket_record(ctx.home, PLAN_ID)


def test_sync_all_reads_every_ticketed_plan_skips_the_rest_and_reports_each_failure(lab):
    ctx, fake, digest = lab
    other = plans.store(ctx.home, _plan(OTHER_PLAN), "alice")
    plans.store(ctx.home, _plan(UNTICKETED_PLAN), "alice")  # no ticket: nothing to read
    fake.decide(itsm.open_ticket(ctx, PLAN_ID, digest, "alice")["ticket"], "approved")
    fake.decide(itsm.open_ticket(ctx, OTHER_PLAN, other, "alice")["ticket"], "approved", plan_sha256="0" * 64)
    result = itsm.sync_all(ctx, "alice")
    by_plan = {row["plan_id"]: row for row in result["plans"]}
    assert set(by_plan) == {PLAN_ID, OTHER_PLAN}
    assert by_plan[PLAN_ID]["state"] == "approved" and by_plan[PLAN_ID]["changed"] is True
    assert "another plan hash" in by_plan[OTHER_PLAN]["error"]  # one bad ticket never stops the others


def test_sync_all_with_no_ticket_anywhere_reads_nothing(lab):
    ctx, fake, _digest = lab
    assert itsm.sync_all(ctx, "alice") == {"plans": []}
    assert fake.requests == []


def test_ticket_sync_reads_the_named_plan_or_else_every_ticketed_plan(lab):
    from src.posture.remediation import commands

    ctx, fake, digest = lab
    plans.store(ctx.home, _plan(UNTICKETED_PLAN), "alice")
    ticket = itsm.open_ticket(ctx, PLAN_ID, digest, "alice")["ticket"]
    pending = {"plan_id": PLAN_ID, "ticket": ticket, "state": "pending_approval", "changed": False}
    assert commands.ticket_sync(ctx, PLAN_ID, "alice") == {"plans": [pending]}
    with pytest.raises(itsm.ItsmError, match="no change ticket"):  # named: a plan without a ticket is an error
        commands.ticket_sync(ctx, UNTICKETED_PLAN, "alice")
    fake.decide(ticket, "approved")
    every = commands.ticket_sync(ctx, None, "alice")  # unnamed: the plan without a ticket is skipped
    assert [(p["plan_id"], p["state"], p["changed"]) for p in every["plans"]] == [(PLAN_ID, "approved", True)]

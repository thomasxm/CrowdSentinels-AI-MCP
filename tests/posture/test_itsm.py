"""Change-ticket approvals against a fake ITSM speaking posture's generic contract (plan §10.2)."""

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

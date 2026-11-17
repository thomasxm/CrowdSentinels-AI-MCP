"""Webhooks: ledger events POSTed to the organisation's systems (src/posture/webhooks.py)."""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from tests.posture.test_findings import SSH_CVE, XZ_CVE, _write_batch, batch, vuln

from src.posture import webhooks
from src.posture.ledger import append_entry, read_entries

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")

SECRET = b"a-shared-secret-of-32-bytes-long"


class Receiver:
    """A loopback HTTP endpoint that records each POST and answers `status`."""

    def __init__(self) -> None:
        self.received: list[dict] = []
        self.status = 200
        self.redirect_to: str | None = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.received.append({"headers": dict(self.headers), "body": body})
                if outer.redirect_to:
                    self.send_response(303)  # urllib would follow it, as a GET
                    self.send_header("Location", outer.redirect_to)
                else:
                    self.send_response(outer.status)
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802 - a followed redirect arrives as a GET
                outer.received.append({"headers": dict(self.headers), "body": b"", "method": "GET"})
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hook"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def events(self) -> list[str]:
        return [json.loads(r["body"])["event"] for r in self.received]


@pytest.fixture
def receiver():
    found = Receiver()
    yield found
    found.server.shutdown()


def _configure(home, write_yaml, inventory_file, hooks: list[dict]):
    write_yaml(home / "config" / "posture.yaml",
               {"config_version": 1, "inventory": {"sources": [str(inventory_file)]}, "webhooks": hooks})  # fmt: skip
    from src.posture.service import ServiceContext

    return ServiceContext.from_env()


def _secret(tmp_path):
    path = tmp_path / "hook.secret"
    path.write_bytes(SECRET)
    path.chmod(0o600)
    return str(path)


class TestDelivery:
    def test_a_new_webhook_gets_no_history_then_every_subscribed_event_in_order(
        self, configured_home, write_yaml, inventory_file, receiver, tmp_path
    ):
        hook = {
            "name": "soc",
            "url": receiver.url,
            "events": ["findings", "approvals", "scope"],
            "secret_file": _secret(tmp_path),
        }
        ctx = _configure(configured_home, write_yaml, inventory_file, [hook])
        assert webhooks.deliver(ctx)["sent"] == 0  # the scope import before it is history
        for action in ("plan_created", "run_started", "plan_approved"):
            append_entry(ctx.home.ledger_file, actor="t", action=action, subject="plan-1", detail={"x": 1})
        result = webhooks.deliver(ctx)
        assert result["sent"] == 2 and receiver.events() == ["plan_created", "plan_approved"]
        assert webhooks.deliver(ctx)["sent"] == 0  # nothing twice

    def test_each_post_is_signed_over_its_timestamp_and_body(
        self, configured_home, write_yaml, inventory_file, receiver, tmp_path
    ):
        ctx = _configure(configured_home, write_yaml, inventory_file,
                         [{"name": "soc", "url": receiver.url, "events": ["test"], "secret_file": _secret(tmp_path)}])  # fmt: skip
        assert webhooks.test(ctx, "soc", "tester")["sent"] == 1
        sent = receiver.received[0]
        headers = {k.lower(): v for k, v in sent["headers"].items()}
        expected = hmac.new(SECRET, headers["x-posture-timestamp"].encode() + b"." + sent["body"], hashlib.sha256)
        assert headers["x-posture-signature"] == "sha256=" + expected.hexdigest()
        entry = read_entries(ctx.home.ledger_file)[-1]
        assert headers["x-posture-delivery"] == entry["sha256"] and entry["action"] == "webhook_test"

    def test_a_failure_stops_retries_later_and_resends_the_same_delivery(
        self, configured_home, write_yaml, inventory_file, receiver
    ):
        ctx = _configure(configured_home, write_yaml, inventory_file,
                         [{"name": "soc", "url": receiver.url, "events": ["approvals"]}])  # fmt: skip
        webhooks.deliver(ctx)
        for action in ("plan_created", "plan_approved"):
            append_entry(ctx.home.ledger_file, actor="t", action=action, subject="p", detail={})
        receiver.status = 503
        failed = webhooks.deliver(ctx)
        assert failed["sent"] == 0 and "HTTP 503" in failed["webhooks"][0]["error"]
        assert webhooks.deliver(ctx)["webhooks"][0].get("retry_at")  # waiting: not hammered
        assert len(receiver.received) == 1
        receiver.status = 200
        later = ctx.now() + timedelta(minutes=5)
        ctx_later = type(ctx)(home=ctx.home, now=lambda: later, resolver=ctx.resolver)
        assert webhooks.deliver(ctx_later)["sent"] == 2
        deliveries = [r["headers"]["X-Posture-Delivery"] for r in receiver.received]
        assert deliveries[0] == deliveries[1]  # the retry is the same delivery: receivers de-duplicate

    def test_redirects_are_not_followed(self, configured_home, write_yaml, inventory_file, receiver):
        other = Receiver()
        try:
            receiver.redirect_to = other.url
            ctx = _configure(configured_home, write_yaml, inventory_file,
                             [{"name": "soc", "url": receiver.url, "events": ["test"]}])  # fmt: skip
            assert webhooks.test(ctx, "soc", "t")["webhooks"][0]["error"] == "HTTP 303"
            assert other.received == []
        finally:
            other.server.shutdown()

    def test_a_rewritten_ledger_stops_the_webhook_until_reset(
        self, configured_home, write_yaml, inventory_file, receiver
    ):
        ctx = _configure(configured_home, write_yaml, inventory_file,
                         [{"name": "soc", "url": receiver.url, "events": ["approvals"]}])  # fmt: skip
        webhooks.deliver(ctx)
        cursor = webhooks._cursor_path(ctx.home, "soc")
        cursor.write_text(json.dumps({**json.loads(cursor.read_text()), "sha256": "0" * 64}))
        assert "rewritten" in webhooks.status(ctx)["webhooks"][0]["last_error"]
        assert "rewritten" in webhooks.deliver(ctx)["webhooks"][0]["error"]
        assert webhooks.reset(ctx, "soc", "t")["skipped_entries"] == 0
        assert webhooks.status(ctx)["ok"]

    def test_a_secret_others_can_read_is_refused(self, configured_home, write_yaml, inventory_file, receiver, tmp_path):
        secret = _secret(tmp_path)
        (tmp_path / "hook.secret").chmod(0o644)
        ctx = _configure(configured_home, write_yaml, inventory_file,
                         [{"name": "soc", "url": receiver.url, "events": ["test"], "secret_file": secret}])  # fmt: skip
        assert "readable by its owner only" in webhooks.test(ctx, "soc", "t")["webhooks"][0]["error"]
        assert receiver.received == []


def test_a_findings_event_lists_the_changed_findings_at_its_severity(
    configured_home, write_yaml, inventory_file, receiver, tmp_path
):
    from src.posture.service import findings_import

    ctx = _configure(configured_home, write_yaml, inventory_file,
                     [{"name": "soc", "url": receiver.url, "events": ["findings"], "min_severity": "critical"}])  # fmt: skip
    webhooks.deliver(ctx)
    findings_import(ctx, _write_batch(tmp_path, batch("r1", [vuln(SSH_CVE), vuln(XZ_CVE, package="xz-utils")])), "t")
    webhooks.deliver(ctx)
    body = json.loads(receiver.received[-1]["body"])
    assert body["event"] == "findings_ingested" and body["detail"]["counts"]["new"] == 2
    assert [(f["issue"], f["transition"]) for f in body["findings"]] == [("CVE-2024-3094", "new")]  # high left out
    assert "changed" not in body["detail"] and "title" not in json.dumps(body["findings"])


def test_config_refuses_plain_http_off_loopback_and_duplicate_names():
    from pydantic import ValidationError

    from src.posture.config.models import PostureConfig

    with pytest.raises(ValidationError, match="plain http"):
        PostureConfig.model_validate({"webhooks": [{"name": "a", "url": "http://hooks.example/x", "events": ["test"]}]})
    with pytest.raises(ValidationError, match="unique"):
        PostureConfig.model_validate({"webhooks": [{"name": "a", "url": "https://h.example", "events": ["test"]}] * 2})


def test_cli_status_deliver_test(configured_home, write_yaml, inventory_file, receiver, tmp_path):
    from tests.posture.test_cli import run_cli

    _configure(configured_home, write_yaml, inventory_file, [{"name": "soc", "url": receiver.url, "events": ["test"]}])
    tested = run_cli(configured_home, "posture", "webhooks", "test", "soc", "-o", "summary")
    assert tested.returncode == 0 and "1 event(s) sent" in tested.stdout, tested.stderr
    for fmt in ("json", "table", "summary"):
        shown = run_cli(configured_home, "posture", "webhooks", "status", "-o", fmt)
        assert shown.returncode == 0 and "soc" in shown.stdout
    missing = run_cli(configured_home, "posture", "webhooks", "test", "nope")
    assert missing.returncode == 2 and "no webhook named" in missing.stderr

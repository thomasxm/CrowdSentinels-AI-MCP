"""posture's BloodHound CE client and check (src/posture/bloodhound.py), against a local stand-in
server that verifies each request's signature the way BloodHound does
(cmd/api/src/api/signature.go: HMAC over method + path, then the request date to the hour, then
the body) and answers /api/v2/self and /api/version for the tokens it knows."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from src.posture import bloodhound

READ = ("1b4e28ba-2fa1-11d2-883f-0016d3cca427", "read-key-made-up-for-the-test-0001")
ADMIN = ("6fa459ea-ee8a-3ca4-894e-db77e160355e", "admin-key-made-up-for-the-test-002")
UPLOAD = ("9c5b94b1-35ad-49bb-b118-8e8fc24abf80", "upload-key-made-up-for-the-test-03")
USERS = {READ[0]: (READ[1], "posture-read", ["Read-Only"]), ADMIN[0]: (ADMIN[1], "admin", ["Administrator"]),
         UPLOAD[0]: (UPLOAD[1], "posture-upload", ["Upload-Only"])}  # fmt: skip


def _expected(key: str, method: str, path: str, when: str, body: bytes) -> bytes:
    digest = hmac.new(key.encode(), (method + path).encode(), hashlib.sha256)
    digest = hmac.new(digest.digest(), when[:13].encode(), hashlib.sha256)
    return hmac.new(digest.digest(), body, hashlib.sha256).digest()


class _StandIn(BaseHTTPRequestHandler):
    redirect = False
    huge = False
    version_fails = False
    received: list = []

    def log_message(self, *args):  # quiet
        pass

    def _answer(self, status: int, body: dict | bytes) -> None:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        if _StandIn.redirect:
            self.send_response(302)
            self.send_header("Location", "http://198.51.100.1/elsewhere")
            self.end_headers()
            return None
        token_id = self.headers.get("Authorization", "").removeprefix("bhesignature ")
        known = USERS.get(token_id)
        when, given = self.headers.get("RequestDate", ""), self.headers.get("Signature", "")
        if known is None or base64.b64decode(given) != _expected(known[0], "GET", self.path, when, b""):
            return self._answer(401, {"errors": [{"message": "signature digest mismatch"}]})
        if _StandIn.huge:
            return self._answer(200, b"x" * 2048)
        if self.path == "/api/v2/self":
            return self._answer(200, {"data": {"principal_name": known[1], "roles": [{"name": r} for r in known[2]]}})
        if self.path == "/api/version":
            if _StandIn.version_fails:
                return self._answer(500, {"errors": [{"message": "boom"}]})
            return self._answer(200, {"data": {"server_version": "v9.9.2"}})
        return self._answer(404, {"errors": [{"message": "not found"}]})

    def do_POST(self):  # noqa: N802
        """BloodHound's file-upload job, for the Upload-Only token, signature checked over the body."""
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        known = USERS.get(self.headers.get("Authorization", "").removeprefix("bhesignature "))
        when, given = self.headers.get("RequestDate", ""), self.headers.get("Signature", "")
        if known is None or base64.b64decode(given) != _expected(known[0], "POST", self.path, when, body):
            return self._answer(401, {"errors": [{"message": "signature digest mismatch"}]})
        if known[2] != ["Upload-Only"]:
            return self._answer(403, {"errors": [{"message": "forbidden"}]})
        _StandIn.received.append((self.path, self.headers.get("Content-Type"), self.headers.get("X-File-Upload-Name"),
                                  body))  # fmt: skip
        if self.path == "/api/v2/file-upload/start":
            return self._answer(201, {"data": {"id": 5}})
        return self._answer(202 if not self.path.endswith("/end") else 200, b"")


@pytest.fixture
def server():
    _StandIn.redirect = _StandIn.huge = _StandIn.version_fails = False
    _StandIn.received = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _StandIn)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def _token_file(folder: Path, name: str, token: tuple[str, str], mode: int = 0o600) -> Path:
    path = folder / name
    path.write_text(f"{token[0]}:{token[1]}\n")
    path.chmod(mode)
    return path


@pytest.fixture
def bh_home(configured_home, tmp_path, server):
    """The configured home with bloodhound pointing at the stand-in: a Read-Only read token and an
    Upload-Only upload token."""
    config_file = configured_home / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["bloodhound"] = {"enabled": True, "url": server,
                              "read_token_file": str(_token_file(tmp_path, "read.token", READ)),
                              "upload_token_file": str(_token_file(tmp_path, "upload.token", UPLOAD))}  # fmt: skip
    config_file.write_text(yaml.safe_dump(document))
    return configured_home


def _set(home: Path, **values) -> None:
    config_file = home / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["bloodhound"] = {**document["bloodhound"], **values}
    config_file.write_text(yaml.safe_dump(document))


def _ctx():
    from src.posture.service import ServiceContext

    return ServiceContext.from_env()


class TestCheck:
    def test_ready_with_a_read_only_and_an_upload_only_token(self, bh_home):
        data = bloodhound.check(_ctx())
        assert data["ready"] is True and data["version"] == "v9.9.2"
        assert [(t["use"], t["status"], t["principal"], t["roles"]) for t in data["tokens"]] == [
            ("read", "ok", "posture-read", ["Read-Only"]),
            ("upload", "ok", "posture-upload", ["Upload-Only"]),
        ]

    def test_a_token_with_more_rights_is_refused(self, bh_home, tmp_path):
        _set(bh_home, read_token_file=str(_token_file(tmp_path, "admin.token", ADMIN)))
        data = bloodhound.check(_ctx())
        assert data["ready"] is False and data["tokens"][0]["status"] == "refused"
        assert "Administrator" in data["tokens"][0]["detail"] and data["version"] is None

    def test_an_upload_token_in_the_read_place_is_refused_too(self, bh_home, tmp_path):
        _set(bh_home, read_token_file=str(_token_file(tmp_path, "up.token", UPLOAD)))
        assert bloodhound.check(_ctx())["tokens"][0]["status"] == "refused"

    def test_no_upload_token_is_still_ready(self, bh_home):
        _set(bh_home, upload_token_file=None)
        data = bloodhound.check(_ctx())
        assert data["ready"] is True and data["tokens"][1]["status"] == "not_configured"

    def test_a_wrong_key_reports_bloodhound_s_answer_and_never_the_key(self, bh_home, tmp_path):
        _set(
            bh_home,
            read_token_file=str(_token_file(tmp_path, "bad.token", (READ[0], "wrong-key-made-up-for-test-0004"))),
        )
        row = bloodhound.check(_ctx())["tokens"][0]
        assert row["status"] == "error" and "HTTP 401" in row["detail"] and "signature digest mismatch" in row["detail"]
        assert "wrong-key" not in json.dumps(row)

    def test_disabled_is_an_error(self, bh_home):
        _set(bh_home, enabled=False)
        with pytest.raises(bloodhound.BloodHoundError, match="not enabled"):
            bloodhound.check(_ctx())

    def test_unreachable(self, bh_home):
        _set(bh_home, url="http://127.0.0.1:9")
        assert "unreachable" in bloodhound.check(_ctx())["tokens"][0]["detail"]


class TestClient:
    def test_a_redirect_is_never_followed(self, server):
        _StandIn.redirect = True
        with pytest.raises(bloodhound.BloodHoundError, match="HTTP 302"):
            bloodhound.Client(server, bloodhound.Token(*READ), None, 5).request("GET", "/api/v2/self")

    def test_a_reply_over_the_cap_is_refused(self, server, monkeypatch):
        _StandIn.huge = True
        monkeypatch.setattr(bloodhound, "MAX_REPLY_BYTES", 1024)
        with pytest.raises(bloodhound.BloodHoundError, match="larger than"):
            bloodhound.Client(server, bloodhound.Token(*READ), None, 5).request("GET", "/api/v2/self")

    def test_a_reply_that_is_not_json(self, server, monkeypatch):
        _StandIn.huge = True
        with pytest.raises(bloodhound.BloodHoundError, match="not JSON"):
            bloodhound.Client(server, bloodhound.Token(*READ), None, 5).request("GET", "/api/v2/self")

    def test_a_reply_that_breaks_off_is_a_bloodhound_error(self, monkeypatch):
        import http.client

        class _Reply:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, size=-1):
                raise http.client.IncompleteRead(b"{", 10)

        api = bloodhound.Client("https://bh.example", bloodhound.Token(*READ), None, 5)
        monkeypatch.setattr(api._opener, "open", lambda request, timeout: _Reply())
        with pytest.raises(bloodhound.BloodHoundError, match="broke off"):
            api.request("GET", "/api/v2/self")

    def test_an_error_reply_that_breaks_off_is_a_bloodhound_error(self, monkeypatch):
        import http.client
        import urllib.error

        class _Body:
            def read(self, size=-1):
                raise http.client.IncompleteRead(b"", 10)

            def close(self):
                pass

        def fail(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 500, "boom", {}, _Body())

        api = bloodhound.Client("https://bh.example", bloodhound.Token(*READ), None, 5)
        monkeypatch.setattr(api._opener, "open", fail)
        with pytest.raises(bloodhound.BloodHoundError, match="HTTP 500: .its reply broke off"):
            api.request("GET", "/api/v2/self")

    def test_a_reply_nested_deeper_than_the_parser_goes_is_a_bloodhound_error(self, monkeypatch):
        class _Reply:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, size=-1):
                return b"[" * 100_000

        api = bloodhound.Client("https://bh.example", bloodhound.Token(*READ), None, 5)
        monkeypatch.setattr(api._opener, "open", lambda request, timeout: _Reply())
        with pytest.raises(bloodhound.BloodHoundError, match="not JSON"):
            api.request("GET", "/api/v2/self")

    @pytest.mark.parametrize("body", [b'{"errors": 5}', b'{"errors": true}', b"[]", b"[" * 100_000, b'"x"'])
    def test_an_error_reply_of_any_shape_gives_a_message_never_a_crash(self, body):
        assert bloodhound._message(body) == "no message"

    @pytest.mark.parametrize("roles", [5, "Read-Only", {"name": "Read-Only"}])
    def test_roles_of_another_shape_name_no_role(self, roles):
        class _Api:
            def request(self, method, path, body=None, **_):
                return {"data": {"principal_name": "x", "roles": roles}}

        assert bloodhound._who(_Api())[1] == []

    def test_the_signature_follows_bloodhound_s_chain(self):
        when = "2026-11-16T12:34:56.789+00:00"
        assert base64.b64decode(bloodhound.signature("k", "POST", "/api/v2/x", when, b"{}")) == _expected(
            "k", "POST", "/api/v2/x", when, b"{}"
        )
        assert bloodhound.signature("k", "GET", "/p", when, b"") == bloodhound.signature(
            "k", "GET", "/p", "2026-11-16T12:59:00+00:00", b""
        ), "the date counts to the hour only"

    def test_the_key_never_shows_in_a_token_s_repr(self):
        assert READ[1] not in repr(bloodhound.Token(*READ))


class TestTokenFile:
    def test_a_good_file(self, tmp_path):
        assert bloodhound.read_token(str(_token_file(tmp_path, "t", READ))) == bloodhound.Token(*READ)

    @pytest.mark.parametrize(("content", "mode", "message"), [
        ("no-colon-here", 0o600, "does not hold"),
        (f"{READ[0]}:short", 0o600, "does not hold"),
        (f"{READ[0]}:{READ[1]}", 0o644, "readable by others"),
        ("x" * 2000, 0o600, "does not hold"),
    ])  # fmt: skip
    def test_a_file_posture_will_not_use(self, tmp_path, content, mode, message):
        path = tmp_path / "t"
        path.write_text(content)
        path.chmod(mode)
        with pytest.raises(bloodhound.BloodHoundError, match=message):
            bloodhound.read_token(str(path))

    def test_a_symlink_or_missing_file_is_refused(self, tmp_path):
        real = _token_file(tmp_path, "real", READ)
        os.symlink(real, tmp_path / "link")
        with pytest.raises(bloodhound.BloodHoundError):
            bloodhound.read_token(str(tmp_path / "link"))
        with pytest.raises(bloodhound.BloodHoundError, match="No such file"):
            bloodhound.read_token(str(tmp_path / "absent"))


class TestConfig:
    @pytest.mark.parametrize(("values", "message"), [
        ({"enabled": True, "read_token_file": "/x"}, "needs url"),
        ({"enabled": True, "url": "https://bh.corp.example"}, "read_token_file"),
        ({"url": "http://bh.corp.example"}, "plain http"),
        ({"url": "https://user:pw@bh.corp.example"}, "credentials"),
        ({"read_token_file": "relative/token"}, "absolute"),
    ])  # fmt: skip
    def test_what_the_config_refuses(self, values, message):
        from pydantic import ValidationError

        from src.posture.config.models import BloodHoundConfig

        with pytest.raises(ValidationError, match=message):
            BloodHoundConfig(**values)


def test_the_cli_checks_in_every_format(bh_home):
    from tests.posture.test_cli import run_cli

    for fmt in ("json", "table", "summary"):
        done = run_cli(bh_home, "posture", "bloodhound", "check", "-o", fmt)
        assert done.returncode == 0, done.stderr
        assert "posture-read" in done.stdout
    assert json.loads(run_cli(bh_home, "posture", "bloodhound", "check", "-o", "json").stdout)["ready"] is True


def test_the_cli_exits_non_zero_when_not_ready(bh_home, tmp_path):
    from tests.posture.test_cli import run_cli

    _set(bh_home, read_token_file=str(_token_file(tmp_path, "admin.token", ADMIN)))
    done = run_cli(bh_home, "posture", "bloodhound", "check", "-o", "summary")
    assert done.returncode != 0 and "refused" in done.stdout


@pytest.mark.asyncio
async def test_an_mcp_client_gets_the_same_check(bh_home):
    from fastmcp import Client

    from src.posture.server import build_server

    async with Client(build_server()) as client:
        result = await client.call_tool("posture_bloodhound_check", {})
    data = json.loads(result[0].text)
    assert data["ready"] is True and [t["status"] for t in data["tokens"]] == ["ok", "ok"]


@pytest.mark.asyncio
async def test_register_bloodhound_tools_adds_check_and_assess(bh_home):
    from fastmcp import Client, FastMCP

    from src.posture.tools.bloodhound import register_bloodhound_tools

    mcp = FastMCP("test")
    register_bloodhound_tools(mcp, _ctx())
    async with Client(mcp) as client:
        tools = {t.name: t for t in await client.list_tools()}
    assert set(tools) == {"posture_bloodhound_check", "posture_bloodhound_assess", "posture_bloodhound_query",
                          "posture_bloodhound_lookup"}  # fmt: skip
    assert tools["posture_bloodhound_check"].annotations.readOnlyHint is True
    assert tools["posture_bloodhound_assess"].annotations.readOnlyHint is False, "it files findings"


class TestTokensInUse:
    def test_a_token_with_more_rights_is_refused_before_any_use(self, bh_home, tmp_path):
        _set(bh_home, read_token_file=str(_token_file(tmp_path, "admin.token", ADMIN)))
        with pytest.raises(bloodhound.BloodHoundError, match="Read-Only user only"):
            bloodhound.client(_ctx(), "read")

    def test_an_upload_goes_through_the_signed_client(self, bh_home):
        import io
        import zipfile

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as bundle:
            bundle.writestr("20261116120000_domains.json", "{}")
        sent = bloodhound.upload(_ctx(), buffer.getvalue(), "posture-corp.example.zip")
        assert sent == {"job_id": 5, "bytes": len(buffer.getvalue())}
        paths = [r[0] for r in _StandIn.received]
        assert paths == ["/api/v2/file-upload/start", "/api/v2/file-upload/5", "/api/v2/file-upload/5/end"]
        _, content_type, name, body = _StandIn.received[1]
        assert (content_type, name, body) == ("application/zip", "posture-corp.example.zip", buffer.getvalue())

    def test_a_failing_version_call_leaves_the_check_standing(self, bh_home):
        _StandIn.version_fails = True
        data = bloodhound.check(_ctx())
        assert data["ready"] is True and data["version"] is None


def test_a_self_reply_of_another_shape_names_no_role():
    class _Api:
        def request(self, method, path, body=None, **_):
            return ["not", "a", "dict"]

    assert bloodhound._who(_Api()) == ("", [])

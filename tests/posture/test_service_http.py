"""HTTP transport with JWT auth (plan §12.1) and the `service` setup step (§17.6 step 16, §17.7).

The server tests start the real `crowdsentinel-posture-mcp-server` and talk to it over real HTTP
(and HTTPS with a generated certificate), including a full MCP client session. Only systemctl
is a stand-in in the setup-step tests; the container run covers real systemd.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
import yaml
from authlib.jose import JsonWebToken
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from src.posture.auth import (
    PostureTokenVerifier,
    generate_signing_pair,
    issue_token,
    parse_ttl,
    signing_key_path,
    signing_public_path,
)
from src.posture.config.models import ServiceAuthConfig, ServiceConfig
from src.posture.errors import ConfigError
from src.posture.home import PostureHome
from src.posture.ledger import read_entries
from src.posture.setup.answers import Answers, resolve_settings
from src.posture.setup.engine import EXIT_MANUAL, EXIT_OK, SetupContext, run_setup
from src.posture.setup.files import atomic_write
from src.posture.setup.steps import STEPS, UNINSTALL_STEPS

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER = Path(sys.executable).parent / "crowdsentinel-posture-mcp-server"
NOW = dt.datetime.now(dt.timezone.utc)
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
}
HEADERS = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _write_keys(home: PostureHome) -> bytes:
    private, public = generate_signing_pair()
    atomic_write(signing_key_path(home), private)
    atomic_write(signing_public_path(home), public)
    return private


@pytest.fixture
def keyed_home(tmp_path) -> PostureHome:
    home = PostureHome(tmp_path / "ph")
    for name in ("config", "state", "logs", "secrets"):
        (home.root / name).mkdir(parents=True, mode=0o700)
    home.root.chmod(0o700)
    _write_keys(home)
    return home


def _token(home: PostureHome, **overrides) -> str:
    auth = ServiceAuthConfig(**overrides.pop("auth", {}))
    return issue_token(
        home, auth, overrides.pop("subject", "alice"), parse_ttl("1h"), overrides.pop("scopes", ("posture:read",)), NOW
    )["token"]


BASE_CLAIMS = {"iss": "crowdsentinel-posture", "aud": "crowdsentinel-posture", "sub": "eve", "scope": "posture:read"}


def _raw(private: bytes, claims: dict, key: bytes | None = None) -> str:
    return JsonWebToken(["RS256"]).encode({"alg": "RS256"}, {**BASE_CLAIMS, **claims}, key or private).decode()


def _forged_hs256(secret: bytes, claims: dict) -> str:
    """The algorithm-confusion forgery: HS256 keyed with the server's own public key (built by
    hand, because authlib refuses to make it)."""
    import base64
    import hashlib
    import hmac

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    signing_input = f"{b64(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode())}.{b64(json.dumps({**BASE_CLAIMS, **claims}).encode())}"
    signature = hmac.new(secret, signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{b64(signature)}"


class TestConfig:
    def test_http_off_loopback_needs_tls(self):
        with pytest.raises(ValueError, match="needs tls_cert_file"):
            ServiceConfig(transport="streamable-http", host="0.0.0.0")
        assert ServiceConfig(transport="streamable-http", host="0.0.0.0", tls_cert_file="/c", tls_key_file="/k").tls
        assert ServiceConfig(transport="streamable-http", host="::1").host == "::1"

    @pytest.mark.parametrize(
        ("auth", "message"),
        [
            ({"jwks_uri": "http://idp.corp.example/jwks"}, "plain http is allowed only"),
            ({"jwks_uri": "https://idp.corp.example/jwks", "public_key_file": "/k.pem"}, "not both"),
            ({"public_key_file": "relative.pem"}, "absolute path"),
        ],
    )
    def test_auth_sources_are_validated(self, auth, message):
        with pytest.raises(ValueError, match=message):
            ServiceAuthConfig(**auth)


class TestVerifier:
    def _check(self, home: PostureHome, token: str, **auth) -> bool:
        verifier = PostureTokenVerifier(home, ServiceAuthConfig(**auth))
        return asyncio.run(verifier.load_access_token(token)) is not None

    def test_a_token_from_token_create_is_accepted(self, keyed_home):
        assert self._check(keyed_home, _token(keyed_home))

    def test_tokens_posture_must_refuse(self, keyed_home):
        private = signing_key_path(keyed_home).read_bytes()
        other, _ = generate_signing_pair()
        t = int(time.time())
        refused = {
            "no exp": _raw(private, {}),
            "expired": _raw(private, {"exp": t - 10}),
            "lives too long": _raw(private, {"exp": t + 30 * 86400}),
            "wrong issuer": _raw(private, {"exp": t + 600, "iss": "someone-else"}),
            "wrong audience": _raw(private, {"exp": t + 600, "aud": "ir-server"}),
            "not yet valid": _raw(private, {"exp": t + 600, "nbf": t + 3000}),
            "another key": _raw(private, {"exp": t + 600}, key=other),
            "HS256 keyed with the public key": _forged_hs256(
                signing_public_path(keyed_home).read_bytes(), {"exp": t + 600}
            ),
        }
        accepted = [name for name, token in refused.items() if self._check(keyed_home, token)]
        assert accepted == []

    def test_a_revoked_token_is_refused_without_a_restart(self, keyed_home):
        from src.posture.service import ServiceContext
        from src.posture.tokens import token_create, token_revoke

        ctx = ServiceContext(home=keyed_home)
        issued = token_create(ctx, "alice", "1h", (), "admin")
        verifier = PostureTokenVerifier(keyed_home, ServiceAuthConfig())
        assert asyncio.run(verifier.load_access_token(issued["token"])) is not None
        token_revoke(ctx, issued["jti"], "admin")
        assert asyncio.run(verifier.load_access_token(issued["token"])) is None


class TestTokenCommands:
    def test_create_records_who_got_a_token_never_the_token(self, keyed_home):
        from src.posture.service import ServiceContext
        from src.posture.tokens import token_create

        issued = token_create(ServiceContext(home=keyed_home), "soc-dashboard", "30m", (), "root as admin")
        entry = read_entries(keyed_home.ledger_file)[-1]
        assert entry["action"] == "token_issued" and entry["detail"]["jti"] == issued["jti"]
        assert issued["token"] not in json.dumps(entry) and entry["detail"]["scopes"] == ["posture:read"]

    @pytest.mark.parametrize(
        ("subject", "lifetime", "message"),
        [
            ("alice", "48h", "lifetime must be between"),
            ("bad subject!", "1h", "subject"),
            ("alice", "1w", "number followed"),
        ],
    )
    def test_create_refuses_bad_requests(self, keyed_home, subject, lifetime, message):
        from src.posture.service import ServiceContext
        from src.posture.tokens import token_create

        with pytest.raises(ConfigError, match=message):
            token_create(ServiceContext(home=keyed_home), subject, lifetime, (), "admin")

    def test_identity_provider_mode_issues_no_tokens(self, keyed_home):
        with pytest.raises(ConfigError, match="identity provider"):
            issue_token(
                keyed_home,
                ServiceAuthConfig(jwks_uri="https://idp.corp.example/jwks"),
                "a",
                parse_ttl("1h"),
                ("posture:read",),
                NOW,
            )

    def test_the_cli_is_for_administrators_and_prints_the_token_once(self, keyed_home):
        env = {**os.environ, "CROWDSENTINEL_POSTURE_HOME": str(keyed_home.root), "HOME": str(keyed_home.root.parent)}
        script = "import sys; sys.argv = ['crowdsentinel', *sys.argv[1:]]; from src.cli.main import main; main()"
        argv = [sys.executable, "-c", script, "posture", "token", "create", "--subject", "alice", "-o", "summary"]
        refused = subprocess.run(
            argv, capture_output=True, text=True, env={**env, "CROWDSENTINEL_POSTURE_OPERATOR": "1"}, cwd=REPO_ROOT
        )
        assert refused.returncode == 2 and "administrator" in refused.stderr
        made = subprocess.run(argv, capture_output=True, text=True, env=env, cwd=REPO_ROOT)
        assert made.returncode == 0 and made.stdout.startswith("Token for alice (posture:read)")
        token = made.stdout.splitlines()[1]
        assert token.count(".") == 2 and token not in keyed_home.ledger_file.read_text()


@pytest.fixture
def server(keyed_home):
    """Start the real server for a home; yields a function (extra posture.yaml service keys) -> base URL."""
    processes = []

    def start(**service) -> tuple[str, subprocess.Popen]:
        port = _free_port()
        config = {"config_version": 1, "service": {"transport": "streamable-http", "port": port, **service}}
        keyed_home.posture_file.write_text(yaml.safe_dump(config))
        env = {**os.environ, "CROWDSENTINEL_POSTURE_HOME": str(keyed_home.root)}
        process = subprocess.Popen(
            [str(SERVER), "--transport", "streamable-http"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        processes.append(process)
        scheme = "https" if "tls_cert_file" in service else "http"
        url = f"{scheme}://127.0.0.1:{port}/mcp/"
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                return url, process
            except OSError:
                if process.poll() is not None:
                    return url, process
                time.sleep(0.1)
        raise AssertionError("server did not start")

    yield start
    for process in processes:
        process.terminate()
        process.wait(10)


@pytest.mark.skipif(not SERVER.exists(), reason="needs the installed entry point")
class TestRealServer:
    def test_no_token_bad_token_and_missing_scope_are_refused(self, server, keyed_home):
        url, _ = server()
        assert httpx.post(url, json=INIT, headers=HEADERS).status_code == 401
        bad = httpx.post(url, json=INIT, headers={**HEADERS, "Authorization": "Bearer not.a.token"})
        assert bad.status_code == 401 and "invalid_token" in bad.headers["www-authenticate"]
        narrow = _token(keyed_home, scopes=("other:scope",))
        reply = httpx.post(url, json=INIT, headers={**HEADERS, "Authorization": f"Bearer {narrow}"})
        assert reply.status_code == 403 and "insufficient_scope" in reply.text
        for route in ("/.well-known/oauth-authorization-server", "/authorize", "/token", "/register"):
            assert httpx.get(url.replace("/mcp/", route)).status_code in (401, 404), "no OAuth server routes"

    def test_a_full_mcp_session_with_a_token(self, server, keyed_home):
        from fastmcp import Client
        from fastmcp.client.transports import StreamableHttpTransport

        url, _ = server()
        token = _token(keyed_home)

        async def session() -> tuple[list[str], dict]:
            transport = StreamableHttpTransport(url, headers={"Authorization": f"Bearer {token}"})
            async with Client(transport) as client:
                tools = [tool.name for tool in await client.list_tools()]
                result = await client.call_tool("posture_doctor", {})
                return tools, json.loads(result[0].text)

        tools, doctor = asyncio.run(session())
        assert "posture_doctor" in tools and "checks" in doctor
        check = next(c for c in doctor["checks"] if c["name"] == "service")
        assert check["status"] == "ok" and "local signing key" in check["detail"]

    def test_tls_with_a_real_certificate(self, server, keyed_home, tmp_path):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "posture-test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(minutes=5))
            .not_valid_after(NOW + dt.timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False
            )
            .sign(key, hashes.SHA256())
        )
        cert_file, key_file = tmp_path / "cert.pem", tmp_path / "key.pem"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_file.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        key_file.chmod(0o600)
        url, _ = server(tls_cert_file=str(cert_file), tls_key_file=str(key_file))
        reply = httpx.post(
            url,
            json=INIT,
            headers={**HEADERS, "Authorization": f"Bearer {_token(keyed_home)}"},
            verify=ssl.create_default_context(cafile=str(cert_file)),
        )
        assert url.startswith("https://") and reply.status_code == 200

    def test_the_server_refuses_to_start_without_keys_or_off_loopback_without_tls(self, server, keyed_home):
        signing_public_path(keyed_home).unlink()
        _, process = server()
        out, _ = process.communicate(timeout=30)
        assert process.returncode == 2 and b"refused" in out and b"signing public key" in out
        signing_key_path(keyed_home).unlink()
        _write_keys(keyed_home)
        env = {**os.environ, "CROWDSENTINEL_POSTURE_HOME": str(keyed_home.root)}
        result = subprocess.run(
            [str(SERVER), "--transport", "streamable-http", "--host", "0.0.0.0"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 2 and "needs tls_cert_file" in result.stderr


class FakeSystemctl:
    """systemctl/loginctl as the step sees them: units written to disk, state kept here."""

    def __init__(self, reachable: bool = True, linger: str = "yes") -> None:
        self.reachable, self.linger = reachable, linger
        self.home: Path | None = None  # the user manager's HOME (set to the test user's home)
        self.enabled = self.active = False
        self.calls: list[list[str]] = []

    def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002 - mirrors run_command
        args = [a for a in argv[1:] if a != "--user"]
        self.calls.append(args)
        ok = subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0].endswith("loginctl"):
            return subprocess.CompletedProcess(argv, 0, self.linger + "\n", "")
        if not self.reachable:
            return subprocess.CompletedProcess(argv, 1, "", "Failed to connect to bus")
        verb = args[0]
        if verb == "show-environment":
            return subprocess.CompletedProcess(argv, 0, f"HOME={self.home}\n" if self.home else "", "")
        if verb == "is-enabled":
            return ok if self.enabled else subprocess.CompletedProcess(argv, 1, "disabled", "")
        if verb == "is-active":
            return ok if self.active else subprocess.CompletedProcess(argv, 3, "inactive", "")
        if verb == "enable":
            self.enabled = True
        elif verb in {"start", "restart"}:
            self.active = True
        elif verb == "disable":
            self.enabled = self.active = False
        return ok

    def which(self, name: str) -> str | None:
        return f"/usr/bin/{name}" if name in {"systemctl", "loginctl"} else None


@pytest.fixture
def setup_ctx(tmp_path, write_yaml, make_scope):
    (tmp_path / "user").mkdir()

    def make(fake: FakeSystemctl, check: bool = False, **service) -> SetupContext:
        fake.home = fake.home or tmp_path / "user"
        data = {
            "setup_version": 1,
            "posture": {"mcp_clients": ["none"], "service": {"transport": "streamable-http", **service}},
        }
        env = {"HOME": str(tmp_path / "user"), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph")}
        settings = resolve_settings(Answers.model_validate(data), env=env)
        return SetupContext.create(
            settings,
            check=check,
            actor="t",
            run=fake.run,
            which=lambda n: fake.which(n) or __import__("shutil").which(n),
        )

    return make


SERVICE_STEPS = frozenset({"preflight", "dirs", "config", "service"})


def _service_step(report):
    return next(step for step in report["steps"] if step["id"] == "service")


class TestServiceStep:
    def test_stdio_needs_no_unit(self, setup_ctx):
        fake = FakeSystemctl()
        report = run_setup(setup_ctx(fake, transport="stdio"), STEPS, only=SERVICE_STEPS)
        assert _service_step(report)["status"] == "skipped" and fake.calls == []

    def test_http_makes_the_key_and_runs_the_user_unit(self, setup_ctx, tmp_path):
        fake = FakeSystemctl()
        report = run_setup(setup_ctx(fake), STEPS, only=SERVICE_STEPS)
        assert report["exit_code"] == EXIT_OK, json.dumps(report, indent=1)
        actions = [c["action"] for c in _service_step(report)["changes"]]
        assert actions == ["generate_signing_key", "create_revocation_list", "write_unit", "enable_now"]
        home = PostureHome(tmp_path / "ph")
        assert oct(signing_key_path(home).stat().st_mode & 0o777) == "0o600"
        unit = (tmp_path / "user" / ".config/systemd/user/crowdsentinel-posture.service").read_text()
        assert "--transport streamable-http" in unit and f"CROWDSENTINEL_POSTURE_HOME={home.root}" in unit
        assert ["daemon-reload"] in fake.calls and ["enable", "crowdsentinel-posture.service"] in fake.calls
        again = run_setup(setup_ctx(fake), STEPS, only=SERVICE_STEPS)
        assert again["changed"] == 0, json.dumps(again, indent=1)

    def test_a_changed_unit_restarts_the_service(self, setup_ctx):
        fake = FakeSystemctl()
        run_setup(setup_ctx(fake), STEPS, only=SERVICE_STEPS)
        fake.calls.clear()
        report = run_setup(setup_ctx(fake, port=8443), STEPS, only=SERVICE_STEPS)
        assert report["exit_code"] == EXIT_OK
        assert ["restart", "crowdsentinel-posture.service"] in fake.calls, "a new port needs a restart"
        fake.calls.clear()
        assert run_setup(setup_ctx(fake, port=8443), STEPS, only=SERVICE_STEPS)["changed"] == 0
        assert ["restart", "crowdsentinel-posture.service"] not in fake.calls

    def test_no_user_manager_and_no_lingering_are_manual(self, setup_ctx):
        report = run_setup(setup_ctx(FakeSystemctl(reachable=False)), STEPS, only=SERVICE_STEPS)
        assert report["exit_code"] == EXIT_MANUAL
        assert [c["action"] for c in _service_step(report)["changes"] if c["manual"]] == ["start_by_hand"]
        report = run_setup(setup_ctx(FakeSystemctl(linger="no")), STEPS, only=SERVICE_STEPS)
        manual = [c for c in _service_step(report)["changes"] if c["manual"]]
        assert manual[0]["action"] == "enable_linger" and "loginctl enable-linger" in manual[0]["detail"]

    def test_an_existing_key_is_never_replaced(self, setup_ctx, tmp_path):
        fake = FakeSystemctl()
        run_setup(setup_ctx(fake), STEPS, only=SERVICE_STEPS)
        home = PostureHome(tmp_path / "ph")
        before = signing_key_path(home).read_bytes()
        signing_public_path(home).unlink()
        report = run_setup(setup_ctx(fake), STEPS, only=SERVICE_STEPS)
        assert [c["action"] for c in _service_step(report)["changes"]] == ["write_public_key"]
        assert signing_key_path(home).read_bytes() == before

    def test_uninstall_stops_and_removes_the_unit(self, setup_ctx, tmp_path):
        fake = FakeSystemctl()
        run_setup(setup_ctx(fake), STEPS, only=SERVICE_STEPS)
        report = run_setup(setup_ctx(fake), UNINSTALL_STEPS, uninstall=True)
        assert next(s for s in report["steps"] if s["id"] == "remove_service")["status"] == "changed"
        assert not (tmp_path / "user" / ".config/systemd/user/crowdsentinel-posture.service").exists()
        assert ["disable", "--now", "crowdsentinel-posture.service"] in fake.calls and not fake.active

    def test_a_system_managed_home_only_gets_the_key(self, setup_ctx, monkeypatch):
        monkeypatch.setenv("CROWDSENTINEL_POSTURE_SYSTEM", "1")
        fake = FakeSystemctl()
        report = run_setup(setup_ctx(fake), STEPS, only=SERVICE_STEPS)
        assert [c["action"] for c in _service_step(report)["changes"]] == [
            "generate_signing_key",
            "create_revocation_list",
        ]
        assert fake.calls == []


class TestReviewFindings:
    def _accepts(self, home: PostureHome, token: str, **auth) -> bool:
        verifier = PostureTokenVerifier(home, ServiceAuthConfig(**auth))
        return asyncio.run(verifier.load_access_token(token)) is not None

    def test_audience_lists_none_alg_nan_exp_and_whole_lifetime(self, keyed_home):
        import base64

        private = signing_key_path(keyed_home).read_bytes()
        t = int(time.time())
        assert self._accepts(keyed_home, _raw(private, {"exp": t + 600, "aud": ["x", "crowdsentinel-posture"]}))
        header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
        body = base64.urlsafe_b64encode(json.dumps({**BASE_CLAIMS, "exp": t + 600}).encode()).rstrip(b"=").decode()
        assert not self._accepts(keyed_home, f"{header}.{body}.")
        assert not self._accepts(keyed_home, _raw(private, {"exp": float("nan")}))
        long_lived = _raw(private, {"iat": t - 29 * 86400, "exp": t + 86400})  # 30 days in all, 1 day left
        assert not self._accepts(keyed_home, long_lived)

    def test_a_vanished_or_damaged_revocation_list_refuses_every_token(self, keyed_home):
        from src.posture.auth import revocation_path

        token = _token(keyed_home)
        path = revocation_path(keyed_home)
        path.write_text("{}\n")
        verifier = PostureTokenVerifier(keyed_home, ServiceAuthConfig())
        assert asyncio.run(verifier.load_access_token(token)) is not None
        path.unlink()
        assert asyncio.run(verifier.load_access_token(token)) is None, "deleting the list must not un-revoke"
        path.write_text("not json")
        assert asyncio.run(verifier.load_access_token(token)) is None

    def test_unknown_key_ids_cannot_make_the_server_hammer_the_jwks(self, keyed_home, monkeypatch):
        from fastmcp.server.auth.providers.bearer import BearerAuthProvider

        fetches = []

        async def fake_fetch(self, kid):
            fetches.append(kid)
            raise ValueError("unknown kid")

        monkeypatch.setattr(BearerAuthProvider, "_get_jwks_key", fake_fetch)
        verifier = PostureTokenVerifier(keyed_home, ServiceAuthConfig(jwks_uri="https://idp.corp.example/jwks"))
        private = signing_key_path(keyed_home).read_bytes()
        for n in range(5):
            forged = (
                JsonWebToken(["RS256"])
                .encode({"alg": "RS256", "kid": f"k{n}"}, {**BASE_CLAIMS, "exp": int(time.time()) + 60}, private)
                .decode()
            )
            assert asyncio.run(verifier.load_access_token(forged)) is None
        assert fetches == ["k0"], "one fetch, then throttled"

    def test_revocations_keep_until_expiry_and_accept_identity_provider_ids(self, keyed_home):
        from src.posture.auth import revocation_path
        from src.posture.service import ServiceContext
        from src.posture.tokens import token_create, token_revoke

        ctx = ServiceContext(home=keyed_home)
        issued = token_create(ctx, "alice", "1h", (), "admin")
        local = token_revoke(ctx, issued["jti"], "admin")
        assert local["expires_at"] == issued["expires_at"], "expiry comes from the ledger"
        idp = token_revoke(ctx, "8f14e45f-ceea-467a-9575-0a1b2c3d4e5f", "admin")
        assert idp["expires_at"] is None
        later = ServiceContext(home=keyed_home, now=lambda: NOW + dt.timedelta(days=30))
        token_revoke(later, "another-idp-token-id", "admin", expires_at="2027-01-01T00:00:00+00:00")
        listed = json.loads(revocation_path(keyed_home).read_text())
        assert issued["jti"] not in listed, "expired tokens leave the list"
        assert "8f14e45f-ceea-467a-9575-0a1b2c3d4e5f" in listed, "unknown expiry: kept for good"
        with pytest.raises(ConfigError):
            token_revoke(ctx, "bad id with spaces", "admin")

    @pytest.mark.parametrize("scopes", [()])
    def test_scope_enforcement_cannot_be_turned_off(self, scopes):
        with pytest.raises(ValueError):
            ServiceAuthConfig(required_scopes=scopes)

    def test_unspecified_ipv6_needs_tls_and_origins_are_validated(self):
        with pytest.raises(ValueError, match="needs tls_cert_file"):
            ServiceConfig(transport="streamable-http", host="::")
        assert ServiceConfig(allowed_origins=("https://soc.corp.example",)).allowed_origins
        for bad in ("*", "https://soc.corp.example/path", "javascript:alert(1)", "https://user@soc.corp.example"):
            with pytest.raises(ValueError):
                ServiceConfig(allowed_origins=(bad,))

    def test_sandbox_hidden_files_are_named(self):
        service = ServiceConfig(
            transport="streamable-http", tls_cert_file="/home/alice/c.pem", tls_key_file="/etc/crowdsentinel/k.pem"
        )
        assert service.hidden_from_system_sandbox() == ["/home/alice/c.pem"]


@pytest.mark.skipif(not SERVER.exists(), reason="needs the installed entry point")
class TestRealServerEdges:
    def test_every_method_and_path_needs_a_token(self, server):
        url, _ = server()
        base = url.removesuffix("/mcp/")
        for method in ("GET", "DELETE", "HEAD", "OPTIONS", "PUT"):
            assert httpx.request(method, url).status_code == 401, method
        assert httpx.get(base + "/anything-else").status_code == 401

    def test_configured_origins_are_allowed_and_others_refused(self, server, keyed_home):
        url, _ = server(allowed_origins=["https://soc.corp.example"])
        auth = {**HEADERS, "Authorization": f"Bearer {_token(keyed_home)}"}
        assert httpx.post(url, json=INIT, headers={**auth, "Origin": "https://soc.corp.example"}).status_code == 200
        assert httpx.post(url, json=INIT, headers={**auth, "Origin": "https://evil.example"}).status_code == 403

    def test_a_cli_host_override_cannot_skip_tls(self, keyed_home):
        keyed_home.posture_file.write_text(yaml.safe_dump({"config_version": 1}))
        env = {**os.environ, "CROWDSENTINEL_POSTURE_HOME": str(keyed_home.root)}
        result = subprocess.run(
            [str(SERVER), "--transport", "streamable-http", "--host", "::"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 2 and "needs tls_cert_file" in result.stderr

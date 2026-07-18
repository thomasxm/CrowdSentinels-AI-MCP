"""Tests for MCP HTTP transport Origin validation (DNS-rebinding protection).

The MCP Streamable HTTP spec requires servers to validate the Origin header. The
keystone of this implementation is that a *missing* Origin is always allowed: no
real MCP client (stdio, Claude Code, Claude Desktop, curl) sends one, so
validation must never break them. Only browsers send Origin.
"""

import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from src.transport_security import (
    OriginValidationMiddleware,
    allowed_origins_from_env,
    describe_policy,
    is_origin_allowed,
    parse_allowed_origins,
)


def _build_client(allowed_origins=frozenset()):
    """Wrap a trivial app in the middleware under test."""

    async def endpoint(request):
        return PlainTextResponse("ok")

    app = Starlette(routes=[Route("/mcp/", endpoint, methods=["GET", "POST"])])
    return TestClient(OriginValidationMiddleware(app, allowed_origins=allowed_origins))


class TestNoOriginHeader:
    """The no-regression keystone: non-browser clients send no Origin."""

    def test_request_without_origin_is_allowed(self):
        response = _build_client().post("/mcp/")
        assert response.status_code == 200

    def test_get_without_origin_is_allowed(self):
        response = _build_client().get("/mcp/")
        assert response.status_code == 200


class TestLoopbackOrigins:
    @pytest.mark.parametrize(
        "origin",
        [
            "http://localhost",
            "http://localhost:3000",
            "https://localhost:8443",
            "http://127.0.0.1:8080",
            "http://127.0.0.2:9000",  # all of 127.0.0.0/8 is loopback
            "http://[::1]:9000",
        ],
    )
    def test_loopback_origin_allowed_by_default(self, origin):
        response = _build_client().post("/mcp/", headers={"Origin": origin})
        assert response.status_code == 200


class TestRejectedOrigins:
    @pytest.mark.parametrize(
        "origin",
        [
            "http://evil.example.com",
            "https://evil.example.com",
            "http://localhost.evil.com",  # suffix trick
            "http://notlocalhost",
            "null",  # sandboxed iframe / file://
            "http://169.254.169.254",  # cloud metadata, not loopback
        ],
    )
    def test_non_loopback_origin_rejected(self, origin):
        response = _build_client().post("/mcp/", headers={"Origin": origin})
        assert response.status_code == 403

    @pytest.mark.parametrize("origin", ["http://[::1", "http://[", "http://]::1["])
    def test_malformed_ipv6_origin_rejected_not_crashed(self, origin):
        """urlsplit() raises ValueError on these; an uncaught raise would 500."""
        response = _build_client().post("/mcp/", headers={"Origin": origin})
        assert response.status_code == 403

    def test_rejection_body_is_json_rpc_shaped(self):
        response = _build_client().post("/mcp/", headers={"Origin": "http://evil.example.com"})
        assert response.status_code == 403
        assert response.json()["error"]["message"]
        # must not leak the allowlist back to the caller
        assert "MCP_ALLOWED_ORIGINS" not in response.text


class TestConfiguredAllowlist:
    def test_configured_origin_is_allowed(self):
        client = _build_client(allowed_origins={"https://siem.corp"})
        response = client.post("/mcp/", headers={"Origin": "https://siem.corp"})
        assert response.status_code == 200

    def test_unconfigured_origin_still_rejected(self):
        client = _build_client(allowed_origins={"https://siem.corp"})
        response = client.post("/mcp/", headers={"Origin": "https://other.corp"})
        assert response.status_code == 403

    def test_loopback_still_allowed_alongside_allowlist(self):
        client = _build_client(allowed_origins={"https://siem.corp"})
        response = client.post("/mcp/", headers={"Origin": "http://localhost:3000"})
        assert response.status_code == 200

    def test_wildcard_disables_validation(self):
        client = _build_client(allowed_origins={"*"})
        response = client.post("/mcp/", headers={"Origin": "http://evil.example.com"})
        assert response.status_code == 200

    def test_wildcard_mixed_with_explicit_origins_does_not_disable_validation(self):
        """A stray '*' beside real origins is a typo, not a request to trust everyone."""
        client = _build_client(allowed_origins=parse_allowed_origins("https://siem.corp,*"))
        assert client.post("/mcp/", headers={"Origin": "http://evil.example.com"}).status_code == 403
        assert client.post("/mcp/", headers={"Origin": "https://siem.corp"}).status_code == 200


class TestDuplicateOriginHeaders:
    def _post_with_origins(self, *origins):
        """Send a raw scope carrying more than one Origin header."""
        received = []

        async def app(scope, receive, send):
            received.append(scope)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        middleware = OriginValidationMiddleware(app, allowed_origins=frozenset())
        client = TestClient(middleware)
        headers = [("origin", o) for o in origins]
        return client.post("/mcp/", headers=headers), received

    def test_duplicate_origins_rejected_even_if_first_is_loopback(self):
        response, received = self._post_with_origins("http://localhost", "http://evil.example.com")
        assert response.status_code == 403
        assert received == []  # never reached the app


class TestNormalisation:
    @pytest.mark.parametrize(
        "origin",
        ["HTTP://LOCALHOST:3000", "http://LocalHost:3000", "http://localhost:3000/"],
    )
    def test_loopback_normalisation(self, origin):
        response = _build_client().post("/mcp/", headers={"Origin": origin})
        assert response.status_code == 200

    def test_allowlist_matching_is_case_insensitive(self):
        client = _build_client(allowed_origins=parse_allowed_origins("HTTPS://SIEM.CORP/"))
        response = client.post("/mcp/", headers={"Origin": "https://siem.corp"})
        assert response.status_code == 200


class TestNonHttpScopesPassThrough:
    def test_lifespan_scope_is_not_intercepted(self):
        """Startup/shutdown must not be touched — a broken lifespan breaks the server."""
        started = []

        async def endpoint(request):
            return PlainTextResponse("ok")

        async def on_startup():
            started.append(True)

        app = Starlette(
            routes=[Route("/mcp/", endpoint, methods=["POST"])],
            on_startup=[on_startup],
        )
        wrapped = OriginValidationMiddleware(app, allowed_origins=frozenset())

        with TestClient(wrapped) as client:
            assert started == [True]
            assert client.post("/mcp/").status_code == 200


class TestParseAllowedOrigins:
    def test_empty_string_yields_empty_set(self):
        assert parse_allowed_origins("") == frozenset()

    def test_none_yields_empty_set(self):
        assert parse_allowed_origins(None) == frozenset()

    def test_comma_separated_are_split_and_normalised(self):
        assert parse_allowed_origins("https://A.com, http://b.com/ ") == frozenset({"https://a.com", "http://b.com"})

    def test_wildcard_sentinel(self):
        assert parse_allowed_origins("*") == frozenset({"*"})

    def test_wildcard_mixed_with_origins_is_dropped(self):
        assert parse_allowed_origins("https://a.com,*") == frozenset({"https://a.com"})

    def test_blank_entries_are_dropped(self):
        assert parse_allowed_origins("https://a.com,,  ,") == frozenset({"https://a.com"})


class TestIsOriginAllowed:
    def test_loopback_without_allowlist(self):
        assert is_origin_allowed("http://127.0.0.1:8931", frozenset()) is True

    def test_remote_without_allowlist(self):
        assert is_origin_allowed("http://evil.example.com", frozenset()) is False

    def test_malformed_origin_rejected(self):
        assert is_origin_allowed("!!not a url!!", frozenset()) is False

    def test_malformed_ipv6_does_not_raise(self):
        assert is_origin_allowed("http://[::1", frozenset()) is False

    def test_empty_origin_rejected(self):
        assert is_origin_allowed("", frozenset()) is False


class TestAllowedOriginsFromEnv:
    def test_reads_env_var(self, monkeypatch):
        monkeypatch.setenv("MCP_ALLOWED_ORIGINS", "https://siem.corp")
        assert allowed_origins_from_env() == frozenset({"https://siem.corp"})

    def test_absent_env_var_is_empty(self, monkeypatch):
        monkeypatch.delenv("MCP_ALLOWED_ORIGINS", raising=False)
        assert allowed_origins_from_env() == frozenset()


class TestDescribePolicy:
    def test_default_policy_is_loopback_only(self):
        assert describe_policy(frozenset()) == "loopback only (set MCP_ALLOWED_ORIGINS to permit others)"

    def test_wildcard_policy_reads_disabled(self):
        summary = describe_policy(frozenset({"*"}))
        assert "DISABLED" in summary

    def test_allowlist_policy_names_origins_deterministically(self):
        summary = describe_policy(frozenset({"https://b.corp", "https://a.corp"}))
        assert summary == "loopback + ['https://a.corp', 'https://b.corp']"

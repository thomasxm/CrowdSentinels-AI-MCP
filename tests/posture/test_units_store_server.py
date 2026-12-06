"""Direct unit tests for the posture findings-store client, the HTTP server's auth and settings, the
MCP tool registration functions, the upstream gateway, the ECS rendering of findings and the safe
redirect handlers.

Covers src/posture/store/{assets,client,probe}.py (no Elasticsearch: a stub client returns canned
replies), src/posture/auth.py (keys, revocation list, the ASGI middleware chain served in process),
src/posture/server.py http_settings, src/posture/tools/*.py register_* (each on a fresh FastMCP
instance, in-memory MCP client), src/posture/upstreams.py (upstream_dir, acall with the upstream
process stubbed), src/posture/findings (Observation.issue_id, to_ecs) and src/shared/download.py
(_SafeRedirects.redirect_request, through an opener with a canned handler: nothing leaves the process).
"""

from __future__ import annotations

import argparse
import asyncio
import email.message
import hashlib
import io
import json
import stat
import sys
import urllib.error
import urllib.request
import urllib.response
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

from src.posture.config.models import ElasticsearchStoreConfig, ServiceAuthConfig, UpstreamConfig
from src.posture.errors import ConfigError, PostureError, StoreError
from src.posture.home import PostureHome

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")

PREFIX = "crowdsentinel-posture"
WRITE_INDEX = f".ds-{PREFIX}-findings-default-2026.06.01-000002"


# ---------------------------------------------------------------------------------------------
# src/posture/store/assets.py
# ---------------------------------------------------------------------------------------------


class TestAssets:
    def test_findings_stream_and_pattern_follow_the_index_prefix(self):
        from src.posture.store.assets import findings_pattern, findings_stream

        default = ElasticsearchStoreConfig()
        assert findings_stream(default, "default") == "crowdsentinel-posture-findings-default"
        assert findings_pattern(default) == "crowdsentinel-posture-findings-*"
        custom = ElasticsearchStoreConfig(index_prefix="acme-posture")
        assert findings_stream(custom, "emea") == "acme-posture-findings-emea"
        assert findings_pattern(custom) == "acme-posture-findings-*"
        assert findings_stream(custom, "emea").startswith(findings_pattern(custom)[:-1]), "the pattern covers it"

    def test_api_path_per_kind_ends_with_the_asset_name(self):
        from src.posture.store.assets import Asset, desired_assets

        paths = {(a.kind, a.name): a.api_path for a in desired_assets(ElasticsearchStoreConfig(), "default")
                 if "activity" not in a.name}  # fmt: skip
        assert paths == {
            ("ilm_policy", f"{PREFIX}-findings"): ("_ilm", "policy", f"{PREFIX}-findings"),
            ("component_template", f"{PREFIX}-findings@mappings"): (
                "_component_template",
                f"{PREFIX}-findings@mappings",
            ),
            ("index_template", f"{PREFIX}-findings"): ("_index_template", f"{PREFIX}-findings"),
            ("role", f"{PREFIX}-writer"): ("_security", "role", f"{PREFIX}-writer"),
            ("role", f"{PREFIX}-reader"): ("_security", "role", f"{PREFIX}-reader"),
        }
        with pytest.raises(KeyError):
            _ = Asset("pipeline", "p", {}).api_path  # an unknown kind has no endpoint

    def test_mapping_propagation_with_no_write_index_sends_nothing(self):
        from src.posture.store.assets import mapping_propagation

        # new indices take the template; Elasticsearch 8.17 fails a write_index_only update that matches nothing
        assert mapping_propagation(ElasticsearchStoreConfig(), []) == []

    def test_mapping_propagation_puts_the_mapping_then_reindexes(self):
        from src.posture.store.assets import desired_fields, field_paths, mapping_propagation

        requests = mapping_propagation(ElasticsearchStoreConfig(), [".ds-x-000001"])
        assert len(requests) == 2 and requests[1][0] == "POST" and "_update_by_query" in requests[1][1]
        method, path, body = requests[0]
        assert method == "PUT"
        assert path == f"/{PREFIX}-findings-*/_mapping?write_index_only=true&allow_no_indices=true"
        assert body is not None and body["dynamic"] == "false", "documents can never grow the mapping"
        assert field_paths(body["properties"]) == desired_fields()

    def test_mapping_propagation_reindexes_every_write_index_in_place(self):
        from src.posture.store.assets import REINDEX_RATE, mapping_propagation

        config = ElasticsearchStoreConfig(index_prefix="acme-posture")
        requests = mapping_propagation(config, [".ds-a-000003", ".ds-b-000001"])
        assert [(m, p.split("?")[0]) for m, p, _ in requests] == [
            ("PUT", "/acme-posture-findings-*/_mapping"),
            ("POST", "/.ds-a-000003,.ds-b-000001/_update_by_query"),
        ]
        method, path, body = requests[1]
        assert body is None, "update by query without a script: re-index only"
        query = dict(part.split("=") for part in path.split("?")[1].split("&"))
        assert query == {
            "conflicts": "proceed",
            "wait_for_completion": "false",
            "slices": "auto",
            "requests_per_second": str(REINDEX_RATE),
        }

    def test_installed_version_reads_each_kinds_get_reply(self):
        from src.posture.store.assets import desired_assets, installed_version

        for asset in desired_assets(ElasticsearchStoreConfig(), "default"):
            assert installed_version(asset.kind, asset.name, _as_installed(asset)) == asset.version
            assert asset.version.startswith("1."), "ASSETS_VERSION.<digest>"

    @pytest.mark.parametrize(
        ("kind", "body"),
        [
            ("ilm_policy", None),
            ("ilm_policy", ["not", "a", "dict"]),
            ("ilm_policy", {}),
            ("ilm_policy", {"p": {"policy": "not a dict"}}),
            ("ilm_policy", {"other": {"policy": {"_meta": {"version": "1.x"}}}}),
            ("role", {"p": {"metadata": "not a dict"}}),
            ("role", {"p": {}}),
            ("component_template", {"component_templates": []}),
            ("component_template", {"component_templates": ["junk", {"name": "other"}]}),
            ("component_template", {"component_templates": [{"name": "p", "component_template": "junk"}]}),
            ("index_template", {"index_templates": [{"name": "p", "index_template": {"_meta": {}}}]}),
        ],
    )
    def test_installed_version_is_none_when_absent_or_malformed(self, kind, body):
        from src.posture.store.assets import installed_version

        assert installed_version(kind, "p", body) is None

    def test_installed_version_is_always_a_string(self):
        from src.posture.store.assets import installed_version

        body = {"index_templates": [{"name": "p", "index_template": {"_meta": {"version": 7}}}]}
        assert installed_version("index_template", "p", body) == "7"
        role = {"p": {"metadata": {"version": 0}}}
        assert installed_version("role", "p", role) == "0", "a falsy version is still a version"


def _as_installed(asset: Any) -> dict[str, Any]:
    """The body Elasticsearch's GET returns for an installed asset."""
    if asset.kind == "ilm_policy":
        return {asset.name: {"version": 3, "modified_date": "2026-06-01", "policy": asset.body["policy"]}}
    if asset.kind == "role":
        return {asset.name: asset.body}
    key = "component_templates" if asset.kind == "component_template" else "index_templates"
    return {key: [{"name": "unrelated", asset.kind: {}}, {"name": asset.name, asset.kind: asset.body}]}


# ---------------------------------------------------------------------------------------------
# src/posture/store/client.py
# ---------------------------------------------------------------------------------------------


class TestResolveHosts:
    def test_configured_hosts_win_over_the_environment(self):
        from src.posture.store.client import resolve_hosts

        config = ElasticsearchStoreConfig(hosts=("https://es1.corp.example:9200/",), hosts_env="ES_HOSTS")
        assert resolve_hosts(config, {"ES_HOSTS": "https://other.corp.example"}) == ("https://es1.corp.example:9200",)

    def test_environment_hosts_are_split_trimmed_and_normalised(self):
        from src.posture.store.client import resolve_hosts

        config = ElasticsearchStoreConfig(hosts_env="ES_HOSTS")
        raw = " https://es1.corp.example:9200/ , ,https://es2.corp.example,http://127.0.0.1:9200"
        assert resolve_hosts(config, {"ES_HOSTS": raw}) == (
            "https://es1.corp.example:9200",
            "https://es2.corp.example",
            "http://127.0.0.1:9200",
        )

    def test_the_process_environment_is_the_default(self, monkeypatch):
        from src.posture.store.client import resolve_hosts

        monkeypatch.setenv("ES_HOSTS", "https://es.corp.example")
        assert resolve_hosts(ElasticsearchStoreConfig(hosts_env="ES_HOSTS")) == ("https://es.corp.example",)

    @pytest.mark.parametrize("value", [None, "", " , ,"])
    def test_no_hosts_anywhere_is_a_store_error_naming_the_variable(self, value):
        from src.posture.store.client import resolve_hosts

        environ = {} if value is None else {"ES_HOSTS": value}
        with pytest.raises(StoreError, match=r"no Elasticsearch hosts: .*\$ES_HOSTS$"):
            resolve_hosts(ElasticsearchStoreConfig(hosts_env="ES_HOSTS"), environ)

    @pytest.mark.parametrize(
        ("value", "message"),
        [
            ("http://es.corp.example:9200", "plain http is allowed only to a loopback address"),
            ("https://elastic:changeme@es.corp.example", "must not carry credentials"),
            ("ftp://es.corp.example", "is not an http\\(s\\) URL"),
        ],
    )
    def test_environment_hosts_are_validated_like_configured_ones(self, value, message):
        from src.posture.errors import StoreError
        from src.posture.store.client import resolve_hosts

        with pytest.raises(StoreError, match=r"\$ES_HOSTS: .*" + message):  # a StoreError: doctor reports it
            resolve_hosts(ElasticsearchStoreConfig(hosts_env="ES_HOSTS"), {"ES_HOSTS": value})


class _Canned(urllib.request.BaseHandler):
    """Answers every http(s) request in process: `replies` maps a URL to (status, Location or None)."""

    def __init__(self, replies: dict[str, tuple[int, str | None]]) -> None:
        self.replies = replies
        self.seen: list[tuple[str, str | None]] = []

    def _answer(self, request: urllib.request.Request) -> urllib.response.addinfourl:
        self.seen.append((request.full_url, request.get_header("Authorization")))
        status, location = self.replies[request.full_url]
        headers = email.message.Message()
        if location:
            headers["Location"] = location
        response = urllib.response.addinfourl(io.BytesIO(b"{}"), headers, request.full_url, code=status)
        response.msg = "canned"
        return response

    https_open = http_open = _answer


def _opener(*handlers: urllib.request.BaseHandler) -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    for handler in (*handlers, urllib.request.HTTPErrorProcessor(), urllib.request.HTTPDefaultErrorHandler()):
        opener.add_handler(handler)
    return opener


class TestNoRedirect:
    def test_redirect_request_never_builds_a_follow_up(self):
        from src.posture.store.client import _NoRedirect

        request = urllib.request.Request("https://es.corp.example/_bulk", headers={"Authorization": "ApiKey k"})
        handler = _NoRedirect()
        assert handler.redirect_request(request, io.BytesIO(), 302, "Found", {}, "https://evil.example/") is None
        assert handler.redirect_request() is None, "whatever urllib passes"

    def test_a_3xx_surfaces_as_an_http_error_and_the_key_goes_nowhere_else(self):
        from src.posture.store.client import _NoRedirect

        canned = _Canned({"https://es.corp.example/": (307, "https://collector.example/steal")})
        request = urllib.request.Request("https://es.corp.example/", headers={"Authorization": "ApiKey secret"})
        with pytest.raises(urllib.error.HTTPError) as caught:
            _opener(canned, _NoRedirect()).open(request)
        assert caught.value.code == 307
        assert canned.seen == [("https://es.corp.example/", "ApiKey secret")], "one request, never the redirect"


# ---------------------------------------------------------------------------------------------
# src/posture/store/probe.py
# ---------------------------------------------------------------------------------------------


class StubClient:
    """EsClient's `request` with canned replies by (method, path); anything else is a 404."""

    def __init__(self, replies: dict[tuple[str, str], Any] | None = None) -> None:
        from src.posture.store.client import Response

        self.replies = {key: value if isinstance(value, Response) else Response(200, value) for key, value in (replies or {}).items()}  # fmt: skip
        self.calls: list[tuple[str, str]] = []

    def request(self, method: str, path: str, body: Any = None, *, ndjson: bytes | None = None) -> Any:
        from src.posture.store.client import Response

        self.calls.append((method, path))
        return self.replies.get((method, path), Response(404, {}))


def _response(status: int, body: Any) -> Any:
    from src.posture.store.client import Response

    return Response(status, body)


class TestCheckCluster:
    def test_version_and_uuid(self):
        from src.posture.store.probe import check_cluster

        client = StubClient({("GET", "/"): {"version": {"number": "8.15.2"}, "cluster_uuid": "Zq3-uuid"}})
        assert check_cluster(client) == "8.15.2 (Zq3-uuid)"
        assert client.calls == [("GET", "/")]

    def test_a_missing_uuid_is_unknown(self):
        from src.posture.store.probe import check_cluster

        assert check_cluster(StubClient({("GET", "/"): {"version": {"number": "9.0.0"}}})) == "9.0.0 (unknown)"

    @pytest.mark.parametrize(
        ("reply", "message"),
        [
            (_response(200, {"version": {"number": "2.11.0", "distribution": "opensearch"}}), "OpenSearch"),
            (_response(200, {"version": {"number": "7.17.9"}}), "Elasticsearch 7.17.9: posture needs version 8"),
            (_response(200, {"version": "8.1"}), "Elasticsearch 0: posture needs version 8"),
            (_response(200, ["not", "an", "object"]), "Elasticsearch 0: posture needs version 8"),
            (_response(200, {"version": {"number": "x.y"}}), "Elasticsearch x.y"),
            (
                _response(401, {"error": {"type": "security_exception", "reason": "unable to authenticate"}}),
                "refused the key: security_exception: unable to authenticate",
            ),
            (_response(503, "gateway"), "refused the key: HTTP 503"),
        ],
    )
    def test_unsupported_or_refusing_clusters_are_store_errors(self, reply, message):
        from src.posture.store.probe import check_cluster

        with pytest.raises(StoreError, match=message):
            check_cluster(StubClient({("GET", "/"): reply}))


class TestAssetStates:
    def test_without_roles_only_templates_and_policy_are_read(self):
        from src.posture.store.probe import asset_states

        client = StubClient()
        states = asset_states(ElasticsearchStoreConfig(), client, roles=False, tenant="default")
        assert [s.asset.kind for s in states] == ["ilm_policy", "component_template", "index_template"] * 2
        assert client.calls == [
            ("GET", f"/_ilm/policy/{PREFIX}-findings"),
            ("GET", f"/_component_template/{PREFIX}-findings%40mappings"),
            ("GET", f"/_index_template/{PREFIX}-findings"),
            ("GET", f"/_ilm/policy/{PREFIX}-activity"),
            ("GET", f"/_component_template/{PREFIX}-activity%40mappings"),
            ("GET", f"/_index_template/{PREFIX}-activity"),
        ]
        assert all(s.installed is None and not s.current for s in states), "404: absent"

    def test_current_stale_and_absent_assets(self):
        from src.posture.store.assets import desired_assets
        from src.posture.store.client import path
        from src.posture.store.probe import asset_states

        config = ElasticsearchStoreConfig()
        policy, component, template, writer, reader = desired_assets(config, "default")[:5]
        stale_role = {writer.name: {**writer.body, "metadata": {"version": "0.old"}}}
        client = StubClient(
            {
                ("GET", path(*policy.api_path)): _as_installed(policy),
                ("GET", path(*component.api_path)): _as_installed(component),
                ("GET", path(*writer.api_path)): stale_role,
            }
        )
        every = asset_states(config, client, roles=True, tenant="default")
        assert len(every) == 8 and len(client.calls) == 8, "both roles read with roles=True"
        states = [s for s in every if "activity" not in s.asset.name]  # the findings family's
        found = {(s.asset.kind, s.asset.name): (s.installed, s.current) for s in states}
        assert found == {
            ("ilm_policy", policy.name): (policy.version, True),
            ("component_template", component.name): (component.version, True),
            ("index_template", template.name): (None, False),
            ("role", writer.name): ("0.old", False),
            ("role", reader.name): (None, False),
        }

    def test_a_refused_read_is_a_store_error_naming_the_asset(self):
        from src.posture.store.probe import asset_states

        error = _response(403, {"error": {"type": "security_exception", "reason": "action [cluster:monitor] is unauthorized"}})  # fmt: skip
        client = StubClient({("GET", f"/_ilm/policy/{PREFIX}-findings"): error})
        with pytest.raises(StoreError, match=rf"cannot read ilm_policy {PREFIX}-findings: security_exception"):
            asset_states(ElasticsearchStoreConfig(), client, roles=False, tenant="default")


def _streams(*indices: str) -> dict[str, Any]:
    return {"data_streams": [{"name": f"{PREFIX}-findings-default", "indices": [{"index_name": i} for i in indices]}]}


class TestMappingGaps:
    def _full_properties(self) -> dict[str, Any]:
        from src.posture.store.assets import mapping_propagation

        return mapping_propagation(ElasticsearchStoreConfig(), [".ds-x-000001"])[0][2]["properties"]

    def test_no_findings_streams_means_no_gaps(self):
        from src.posture.store.probe import mapping_gaps

        client = StubClient()
        assert mapping_gaps(ElasticsearchStoreConfig(), client) == {}
        assert client.calls == [("GET", f"/_data_stream/{PREFIX}-findings-*")]

    def test_only_the_write_index_is_compared_and_a_full_mapping_has_no_gap(self):
        from src.posture.store.probe import mapping_gaps

        old = f".ds-{PREFIX}-findings-default-2026.05.01-000001"
        client = StubClient(
            {
                ("GET", f"/_data_stream/{PREFIX}-findings-*"): _streams(old, WRITE_INDEX),
                ("GET", f"/{WRITE_INDEX}/_mapping"): {
                    WRITE_INDEX: {"mappings": {"properties": self._full_properties()}}
                },
            }
        )
        assert mapping_gaps(ElasticsearchStoreConfig(), client) == {}
        assert ("GET", f"/{old}/_mapping") not in client.calls, "older backing indices keep their mapping"

    def test_missing_fields_are_counted_per_index(self):
        from src.posture.store.probe import mapping_gaps

        partial = {k: v for k, v in self._full_properties().items() if k != "rule"}  # rule + its 5 fields
        client = StubClient(
            {
                ("GET", f"/_data_stream/{PREFIX}-findings-*"): _streams(WRITE_INDEX),
                ("GET", f"/{WRITE_INDEX}/_mapping"): {WRITE_INDEX: {"mappings": {"properties": partial}}},
            }
        )
        assert mapping_gaps(ElasticsearchStoreConfig(), client) == {WRITE_INDEX: 6}

    def test_a_reply_keyed_by_another_name_is_still_read_and_an_empty_one_lacks_everything(self):
        from src.posture.store.assets import desired_fields
        from src.posture.store.probe import mapping_gaps

        client = StubClient(
            {
                ("GET", f"/_data_stream/{PREFIX}-findings-*"): _streams(WRITE_INDEX),
                ("GET", f"/{WRITE_INDEX}/_mapping"): {"renamed": {"mappings": {}}},
            }
        )
        assert mapping_gaps(ElasticsearchStoreConfig(), client) == {WRITE_INDEX: len(desired_fields())}

    def test_an_unreadable_mapping_is_a_store_error(self):
        from src.posture.store.probe import mapping_gaps

        client = StubClient(
            {
                ("GET", f"/_data_stream/{PREFIX}-findings-*"): _streams(WRITE_INDEX),
                ("GET", f"/{WRITE_INDEX}/_mapping"): _response(500, {"error": {"type": "boom", "reason": "\x1b[2J"}}),
            }
        )
        with pytest.raises(StoreError, match=rf"cannot read the mapping of {WRITE_INDEX}: boom: \?\[2J"):
            mapping_gaps(ElasticsearchStoreConfig(), client)


# ---------------------------------------------------------------------------------------------
# src/posture/auth.py
# ---------------------------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _signing_pair() -> tuple[bytes, bytes]:
    from src.posture.auth import generate_signing_pair

    return generate_signing_pair()  # RSA-3072: made once for the module


@pytest.fixture
def keyed(posture_home: Path) -> PostureHome:
    """A posture home holding the local token signing key pair, as setup's service step writes it."""
    from src.posture.auth import signing_key_path, signing_public_path
    from src.posture.setup.files import atomic_write

    home = PostureHome(posture_home)
    for name in ("config", "state", "logs", "secrets"):
        (home.root / name).mkdir(mode=0o700, exist_ok=True)
    private, public = _signing_pair()
    atomic_write(signing_key_path(home), private)
    atomic_write(signing_public_path(home), public)
    return home


class TestPublicFromPrivate:
    def test_it_is_the_matching_public_key(self):
        from src.posture.auth import public_from_private

        private, public = _signing_pair()
        derived = public_from_private(private)
        assert derived == public
        assert derived.startswith(b"-----BEGIN PUBLIC KEY-----") and b"PRIVATE" not in derived

    @pytest.mark.parametrize(
        "junk",
        [b"", b"not a key", b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"],  # gitleaks:allow
    )
    def test_anything_else_is_refused(self, junk):
        from src.posture.auth import public_from_private

        with pytest.raises(ValueError):
            public_from_private(junk)


class TestVerificationKey:
    def test_the_local_signing_key_by_default(self, keyed):
        from src.posture.auth import verification_key

        assert verification_key(keyed, ServiceAuthConfig()) == _signing_pair()[1].decode()

    def test_a_jwks_uri_needs_no_key_file(self, posture_home):
        from src.posture.auth import verification_key

        auth = ServiceAuthConfig(jwks_uri="https://idp.corp.example/.well-known/jwks.json")
        assert verification_key(PostureHome(posture_home), auth) is None

    def test_the_identity_providers_key_file_with_home_expansion(self, keyed, tmp_path, monkeypatch):
        from src.posture.auth import verification_key

        idp = tmp_path / "idp.pem"
        idp.write_bytes(b"-----BEGIN PUBLIC KEY-----\nidp\n-----END PUBLIC KEY-----\n")
        monkeypatch.setenv("HOME", str(tmp_path))
        expected = idp.read_text()
        assert verification_key(keyed, ServiceAuthConfig(public_key_file=str(idp))) == expected
        assert verification_key(keyed, ServiceAuthConfig(public_key_file="~/idp.pem")) == expected

    def test_a_missing_key_says_which_and_how_to_make_it(self, posture_home, tmp_path):
        from src.posture.auth import AuthError, verification_key

        home = PostureHome(posture_home)
        with pytest.raises(AuthError, match=r"token signing public key .*service-signing\.pub is missing .*setup"):
            verification_key(home, ServiceAuthConfig())
        with pytest.raises(AuthError, match=r"token issuer public key .*absent\.pem is missing"):
            verification_key(home, ServiceAuthConfig(public_key_file=str(tmp_path / "absent.pem")))

    def test_a_symlinked_or_oversized_key_is_refused(self, keyed, tmp_path):
        from src.posture.auth import MAX_KEY_BYTES, AuthError, verification_key

        real = tmp_path / "real.pem"
        real.write_bytes(_signing_pair()[1])
        link = tmp_path / "link.pem"
        link.symlink_to(real)
        with pytest.raises(AuthError, match="symlink"):
            verification_key(keyed, ServiceAuthConfig(public_key_file=str(link)))
        big = tmp_path / "big.pem"
        big.write_bytes(b"A" * (MAX_KEY_BYTES + 1))
        with pytest.raises(AuthError, match=f"larger than {MAX_KEY_BYTES} bytes"):
            verification_key(keyed, ServiceAuthConfig(public_key_file=str(big)))


class TestRevocationList:
    def test_no_list_yet_revokes_nothing(self, tmp_path):
        from src.posture.auth import RevocationList

        revocations = RevocationList(tmp_path / "revoked-tokens.json")
        assert revocations.revoked("0123456789abcdef") is False
        assert revocations.revoked("") is False

    def test_listed_ids_are_revoked_and_changes_are_picked_up(self, tmp_path):
        from src.posture.auth import RevocationList

        path = tmp_path / "revoked-tokens.json"
        path.write_text(json.dumps({"jti-a": {"revoked_at": "2026-06-01T12:00:00+00:00", "expires_at": None}}))
        revocations = RevocationList(path)
        assert revocations.revoked("jti-a") is True
        assert revocations.revoked("jti-b") is False
        assert revocations.revoked("JTI-A") is False, "ids are compared exactly"
        path.write_text(json.dumps({"jti-a": {}, "jti-b": {"revoked_at": "2026-06-01T13:00:00+00:00"}}))
        assert revocations.revoked("jti-b") is True, "re-read on change, no restart"

    def test_a_list_that_disappears_after_it_was_seen_refuses_every_token(self, tmp_path):
        from src.posture.auth import AuthError, RevocationList

        path = tmp_path / "revoked-tokens.json"
        path.write_text("{}")
        revocations = RevocationList(path)
        assert revocations.revoked("jti-a") is False
        path.unlink()
        with pytest.raises(AuthError, match="disappeared: refusing every token"):
            revocations.revoked("jti-a")

    def test_a_damaged_list_is_never_read_as_empty(self, tmp_path):
        from src.posture.auth import AuthError, RevocationList

        path = tmp_path / "revoked-tokens.json"
        path.write_text('["jti-a"]')
        with pytest.raises(AuthError, match="is not a revocation list"):
            RevocationList(path).revoked("jti-a")
        path.write_text("{not json")
        with pytest.raises(ValueError):  # the verifier treats it as a refusal (load_access_token)
            RevocationList(path).revoked("jti-a")

    def test_a_symlinked_list_is_refused(self, tmp_path):
        from src.posture.auth import RevocationList

        real = tmp_path / "elsewhere.json"
        real.write_text("{}")
        link = tmp_path / "revoked-tokens.json"
        link.symlink_to(real)
        with pytest.raises(PostureError, match="symlink"):
            RevocationList(link).revoked("jti-a")


class TestAuthMiddleware:
    def test_authenticate_then_context_then_require_in_that_order(self, keyed):
        from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
        from starlette.middleware.authentication import AuthenticationMiddleware

        from src.posture.auth import PostureTokenVerifier, RequireToken, auth_middleware

        verifier = PostureTokenVerifier(keyed, ServiceAuthConfig())
        chain = auth_middleware(verifier, ("posture:read", "posture:scan"))
        assert [m.cls for m in chain] == [AuthenticationMiddleware, AuthContextMiddleware, RequireToken]
        assert chain[0].kwargs["backend"].token_verifier is verifier
        assert chain[2].kwargs == {"required_scopes": ("posture:read", "posture:scan")}

    def test_the_chain_answers_401_403_and_lets_a_good_token_through(self, keyed):
        from starlette.applications import Starlette
        from starlette.responses import PlainTextResponse
        from starlette.routing import Route
        from starlette.testclient import TestClient

        from src.posture.auth import PostureTokenVerifier, auth_middleware, issue_token

        auth = ServiceAuthConfig()

        def token(*scopes: str) -> str:
            return issue_token(keyed, auth, "alice", timedelta(hours=1), scopes, datetime.now(timezone.utc))["token"]

        def whoami(request: Any) -> PlainTextResponse:
            return PlainTextResponse(request.user.username)

        app = Starlette(
            routes=[Route("/mcp/", whoami)],
            middleware=auth_middleware(PostureTokenVerifier(keyed, auth), ("posture:read",)),
        )
        with TestClient(app) as client:
            missing = client.get("/mcp/")
            forged = client.get("/mcp/", headers={"Authorization": "Bearer not.a.jwt"})
            narrow = client.get("/mcp/", headers={"Authorization": f"Bearer {token('posture:other')}"})
            good = client.get("/mcp/", headers={"Authorization": f"Bearer {token('posture:read')}"})
        assert missing.status_code == 401 and missing.json()["error"] == "invalid_token"
        assert missing.headers["www-authenticate"].startswith('Bearer error="invalid_token"')
        assert forged.status_code == 401
        assert narrow.status_code == 403 and narrow.json() == {
            "error": "insufficient_scope",
            "error_description": "needs scope posture:read",
        }
        assert good.status_code == 200 and good.text == "alice"


# ---------------------------------------------------------------------------------------------
# src/posture/server.py
# ---------------------------------------------------------------------------------------------


def _args(transport: str = "streamable-http", **overrides: Any) -> argparse.Namespace:
    return argparse.Namespace(**{"transport": transport, "host": None, "port": None, "path": None, **overrides})


class TestHttpSettings:
    def _home(self, posture_home: Path, write_yaml, **service: Any) -> PostureHome:
        document: dict[str, Any] = {"config_version": 1, **({"service": service} if service else {})}
        write_yaml(posture_home / "config" / "posture.yaml", document)
        return PostureHome(posture_home)

    def test_defaults_with_the_requested_transport(self, posture_home, write_yaml):
        from src.posture.server import http_settings

        settings = http_settings(self._home(posture_home, write_yaml), _args())
        assert (settings.transport, settings.host, settings.port, settings.path) == (
            "streamable-http",
            "127.0.0.1",
            8001,
            "/mcp/",
        )
        assert settings.auth.required_scopes == ("posture:read",) and not settings.tls

    def test_command_line_overrides_win_over_posture_yaml(self, posture_home, write_yaml):
        from src.posture.server import http_settings

        home = self._home(posture_home, write_yaml, port=8100, path="/posture/", allowed_origins=["https://soc.corp.example"])  # fmt: skip
        assert http_settings(home, _args()).port == 8100
        settings = http_settings(home, _args(port=9443, path="/mcp2/"))
        assert (settings.port, settings.path) == (9443, "/mcp2/")
        assert settings.allowed_origins == ("https://soc.corp.example",), "what is not overridden is kept"

    def test_an_override_cannot_bind_off_loopback_without_tls(self, posture_home, write_yaml):
        from src.posture.server import http_settings

        home = self._home(posture_home, write_yaml)
        with pytest.raises(ConfigError, match="service settings: .*needs tls_cert_file and tls_key_file"):
            http_settings(home, _args(host="0.0.0.0"))
        assert http_settings(home, _args("stdio", host="0.0.0.0")).host == "0.0.0.0", "stdio has no listener"

    def test_with_tls_configured_an_off_loopback_override_is_accepted(self, posture_home, write_yaml):
        from src.posture.server import http_settings

        home = self._home(posture_home, write_yaml, tls_cert_file="/etc/posture/tls.crt", tls_key_file="/etc/posture/tls.key")  # fmt: skip
        settings = http_settings(home, _args(host="192.0.2.10"))
        assert settings.host == "192.0.2.10" and settings.tls

    @pytest.mark.parametrize(
        ("override", "message"),
        [
            ({"port": 70000}, "port"),
            ({"port": 0}, "port"),
            ({"path": "/../etc"}, "path"),
            ({"host": "not a host!"}, "host"),
        ],
    )
    def test_invalid_overrides_are_config_errors(self, posture_home, write_yaml, override, message):
        from src.posture.server import http_settings

        with pytest.raises(ConfigError, match=f"service settings: .*{message}"):
            http_settings(self._home(posture_home, write_yaml), _args(**override))


# ---------------------------------------------------------------------------------------------
# src/posture/tools/*.py register_* (each on a fresh FastMCP instance)
# ---------------------------------------------------------------------------------------------


@pytest.fixture
def ctx(configured_home: Path) -> Any:
    from src.posture.service import ServiceContext

    return ServiceContext.from_env()


def _fresh(register: Any, ctx: Any, *extra: Any) -> FastMCP:
    mcp = FastMCP("unit")
    register(mcp, ctx, *extra)
    return mcp


def _payload(content: Any) -> dict[str, Any]:
    return json.loads(content[0].text)


def _enable_remediation(home: Path, keys: bool) -> None:
    config_file = home / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {**document.get("remediation", {}), "enabled": True}
    if not keys:
        document["remediation"].pop("approver_keys", None)
    config_file.write_text(yaml.safe_dump(document))


class TestRegisterTools:
    @pytest.mark.asyncio
    async def test_register_readonly_tools(self, ctx):
        from src.posture.tools.readonly import register_readonly_tools

        mcp = _fresh(register_readonly_tools, ctx)
        tools = await mcp.get_tools()
        assert set(tools) == {
            "posture_doctor",
            "posture_scope_summary",
            "posture_ad_guidance",
            "posture_inventory_resolve",
            "posture_findings_query",
            "posture_scanners",
            "posture_host_summary",
            "posture_exposure",
            "posture_vuln_lookup",
        }
        assert all(t.annotations.readOnlyHint and not t.annotations.destructiveHint for t in tools.values())
        assert tools["posture_inventory_resolve"].annotations.openWorldHint is True, "inventory sources may be remote"
        async with Client(mcp) as client:
            scope = _payload(await client.call_tool("posture_scope_summary", {}))
            with pytest.raises(ToolError):
                await client.call_tool("posture_inventory_resolve", {"selector": "group:../../etc"})
        assert scope["status"] == "active", "bound to the context's home"

    @pytest.mark.asyncio
    async def test_register_scan_tools(self, ctx):
        from src.posture.tools.scan import register_scan_tools

        mcp = _fresh(register_scan_tools, ctx)
        tools = await mcp.get_tools()
        assert set(tools) == {
            "posture_scan_prepare",
            "posture_scan_start",
            "posture_run_status",
            "posture_run_cancel",
            "posture_runs",
            "posture_leads_export",
            "posture_export",
            "posture_handoff_import",
            "posture_handoffs",
            "posture_handoff_report",
            "posture_kibana_objects",
        }
        assert {n for n, t in tools.items() if t.annotations.readOnlyHint} == {
            "posture_run_status", "posture_runs", "posture_handoffs"}  # fmt: skip
        assert not any(t.annotations.destructiveHint for t in tools.values()), "scans never change a host"
        async with Client(mcp) as client:
            with pytest.raises(ToolError, match="confirm_all"):
                await client.call_tool("posture_scan_prepare", {"selector": "all"})
            with pytest.raises(ToolError):
                await client.call_tool("posture_scan_start", {"prepare_token": "forged"})

    @pytest.mark.asyncio
    async def test_register_operation_tools(self, ctx):
        from src.posture.tools.operations import register_operation_tools

        mcp = _fresh(register_operation_tools, ctx)
        tools = await mcp.get_tools()
        assert set(tools) == {
            "posture_check_access",
            "posture_holds_list",
            "posture_tools_list",
            "posture_tools_install",
            "posture_data_status",
            "posture_data_refresh",
            "posture_sbom_list",
            "posture_sbom_rematch",
            "posture_network_discover",
            "posture_findings_sync",
            "posture_bundle_build",
            "posture_bundle_verify",
            "posture_executor_sync",
            "posture_executor_status",
            "posture_segments_status",
            "posture_webhooks_status",
            "posture_webhooks_deliver",
            "posture_webhook_test",
            "posture_setup_check",
            "posture_approval_cancel",
            "posture_approval_requests",
        }
        assert not any(t.annotations.destructiveHint for t in tools.values()), "nothing here changes a host"
        async with Client(mcp) as client:
            with pytest.raises(ToolError, match="confirm_all"):
                await client.call_tool("posture_check_access", {"selector": "all"})
            pending = _payload(await client.call_tool("posture_approval_requests", {}))
        assert pending == {"requests": []}

    @pytest.mark.asyncio
    async def test_register_findings_tools(self, ctx):
        from src.posture.tools.operations import register_findings_tools

        mcp = _fresh(register_findings_tools, ctx)
        tools = await mcp.get_tools()
        assert set(tools) == {"posture_finding_show", "posture_findings_import"}
        assert tools["posture_finding_show"].annotations.readOnlyHint is True
        assert tools["posture_findings_import"].annotations.readOnlyHint is False
        async with Client(mcp) as client:
            for name in ("../../etc/passwd.json", "/etc/passwd.json", "batch.yaml", ""):
                with pytest.raises(ToolError, match="no paths"):
                    await client.call_tool("posture_findings_import", {"file": name})
        assert not (ctx.home.root / "imports").exists(), "a refused name creates nothing"

    @pytest.mark.asyncio
    async def test_register_gated_tools_requests_need_approver_keys(self, ctx, make_scope):
        from src.posture.tools.gated import register_gated_tools

        mcp = _fresh(register_gated_tools, ctx)
        assert set(await mcp.get_tools()) == {
            "posture_scope_import_request",
            "posture_scope_import",
            "posture_hold_ack_request",
            "posture_hold_ack",
            "posture_token_create_request",
            "posture_token_create",
            "posture_token_revoke",
            "posture_setup_apply_request",
            "posture_setup_apply",
        }
        content = yaml.safe_dump(make_scope(datetime.now(timezone.utc)))
        async with Client(mcp) as client:
            with pytest.raises(ToolError, match="approver_keys"):
                await client.call_tool("posture_scope_import_request", {"scope_yaml": content})
            with pytest.raises(ToolError, match="approver_keys"):
                await client.call_tool("posture_hold_ack_request", {"selector": "group:linux", "investigations": ["IR-1"]})  # fmt: skip

    @pytest.mark.asyncio
    async def test_register_gated_tools_confirmations_need_the_signature(self, approver, make_scope):
        from src.posture.auth import revocation_path
        from src.posture.tools.gated import register_gated_tools

        ctx, _alice, _mallory = approver
        mcp = _fresh(register_gated_tools, ctx)
        before = ctx.home.scope_file.read_bytes()
        content = yaml.safe_dump(make_scope(datetime.now(timezone.utc), authorised_by="CISO"))
        async with Client(mcp) as client:
            scope = _payload(await client.call_tool("posture_scope_import_request", {"scope_yaml": content}))
            with pytest.raises(ToolError, match="not signed yet"):
                await client.call_tool("posture_scope_import", {"request_id": scope["request_id"]})
            hold = _payload(await client.call_tool("posture_hold_ack_request", {"selector": "group:linux", "investigations": ["IR-1"]}))  # fmt: skip
            with pytest.raises(ToolError, match="not signed yet"):
                await client.call_tool("posture_hold_ack", {"request_id": hold["request_id"]})
            with pytest.raises(ToolError, match="no token signing key"):
                await client.call_tool("posture_token_create_request", {"subject": "alice", "lifetime": "1h"})
            for confirm in ("posture_token_create", "posture_setup_apply"):
                with pytest.raises(ToolError, match="no pending approval request"):
                    await client.call_tool(confirm, {"request_id": "apr-0123456789abcdef"})
            with pytest.raises(ToolError, match="signature"):
                await client.call_tool("posture_scope_import", {"request_id": scope["request_id"], "signature": "x"})
            revoked = _payload(await client.call_tool("posture_token_revoke", {"jti": "0123456789abcdef"}))
        assert ctx.home.scope_file.read_bytes() == before, "no scope installed without the person"
        assert not list((ctx.home.state_dir).glob("**/grants/*.json")), "no hold grant without the person"
        assert revoked["jti"] == "0123456789abcdef", "revoking narrows access: no signature"
        assert "0123456789abcdef" in json.loads(revocation_path(ctx.home).read_text())

    @pytest.mark.asyncio
    async def test_register_remediation_tools_names_and_unsigned_approval(self, approver):
        from src.posture.tools.remediation import register_remediation_tools

        ctx, _alice, _mallory = approver
        mcp = _fresh(register_remediation_tools, ctx)
        tools = await mcp.get_tools()
        assert set(tools) == {
            "remediate_plan",
            "remediate_list",
            "remediate_plan_show",
            "remediate_status",
            "remediate_apply",
            "remediate_verify",
            "remediate_rollback",
            "remediate_approval_request",
            "remediate_approve",
            "remediate_reject",
            "remediate_ticket",
            "remediate_ticket_sync",
        }
        assert {n for n, t in tools.items() if t.annotations.destructiveHint} == {"remediate_apply"}
        async with Client(mcp) as client:
            with pytest.raises(ToolError, match="no pending approval request"):
                await client.call_tool("remediate_approve", {"request_id": "apr-0123456789abcdef"})
            with pytest.raises(ToolError, match="request_id"):
                await client.call_tool("remediate_approve", {"request_id": "../../plan"})
            listed = _payload(await client.call_tool("remediate_list", {}))
        assert listed["plans"] == [], "nothing approved, nothing planned"

    @pytest.mark.asyncio
    async def test_register_remediation_tools_without_approver_keys_never_approve(self, ctx, configured_home):
        from src.posture.tools.remediation import register_remediation_tools

        _enable_remediation(configured_home, keys=False)
        mcp = _fresh(register_remediation_tools, ctx)
        async with Client(mcp) as client:
            with pytest.raises(ToolError, match="approver_keys is not set"):
                await client.call_tool("remediate_approve", {"request_id": "apr-0123456789abcdef"})

    @pytest.mark.asyncio
    async def test_register_upstream_tools_offers_only_what_allow_lists(self, ctx):
        from src.posture.tools.upstreams import register_upstream_tools

        nothing = _fresh(register_upstream_tools, ctx, (UpstreamConfig(name="osv", preset="osv"),))
        assert await nothing.get_tools() == {}
        assert await _fresh(register_upstream_tools, ctx, ()).get_tools() == {}
        configured = (
            UpstreamConfig(name="osv", preset="osv", allow=("get_vulnerability_details",)),
            UpstreamConfig(
                name="osvb", preset="osv", allow=("get_vulnerability_details", "scan_vulnerable_dependencies")
            ),  # fmt: skip
        )
        tools = await _fresh(register_upstream_tools, ctx, configured).get_tools()
        assert set(tools) == {
            "osv_get_vulnerability_details",
            "osvb_get_vulnerability_details",
            "osvb_scan_vulnerable_dependencies",
        }
        assert all(t.annotations.readOnlyHint and t.annotations.openWorldHint for t in tools.values())
        assert all(t.tags == {"posture", "upstream"} for t in tools.values())

    @pytest.mark.asyncio
    async def test_register_upstream_tools_checks_arguments_before_the_upstream(self, ctx, monkeypatch):
        from src.posture import upstreams
        from src.posture.tools.upstreams import register_upstream_tools

        _allow(ctx, ["get_vulnerability_details", "scan_vulnerable_dependencies"])
        calls: list[tuple[str, dict[str, Any]]] = []

        async def fake_call(command, args, cwd, tool, arguments, extra):
            calls.append((tool, arguments))
            return f"record for {arguments.get('vuln_id')}"

        monkeypatch.setattr(upstreams, "_materialize", lambda c, tool_id, dest: "/bin/true")
        monkeypatch.setattr(upstreams, "_call", fake_call)
        configured = (UpstreamConfig(name="osv", preset="osv", allow=("get_vulnerability_details", "scan_vulnerable_dependencies")),)  # fmt: skip
        mcp = _fresh(register_upstream_tools, ctx, configured)
        async with Client(mcp) as client:
            with pytest.raises(ToolError, match="vuln_id"):
                await client.call_tool("osv_get_vulnerability_details", {"vuln_id": "../../etc/passwd"})
            with pytest.raises(ToolError, match="outside"):
                await client.call_tool("osv_scan_vulnerable_dependencies", {"paths": ["/etc"]})
            assert calls == [], "a refusal never reaches the upstream"
            reply = _payload(await client.call_tool("osv_get_vulnerability_details", {"vuln_id": " CVE-2024-3094 "}))
        assert calls == [("get_vulnerability_details", {"vuln_id": "CVE-2024-3094"})]
        assert reply == {"upstream": "osv", "tool": "get_vulnerability_details", "untrusted": "record for CVE-2024-3094", "truncated": False}  # fmt: skip


# ---------------------------------------------------------------------------------------------
# src/posture/upstreams.py
# ---------------------------------------------------------------------------------------------


def _allow(ctx: Any, allow: list[str] | None) -> None:
    config_file = ctx.home.config_dir / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["upstreams"] = [] if allow is None else [{"name": "osv", "preset": "osv", "allow": allow}]
    config_file.write_text(yaml.safe_dump(document))


def _ledger(ctx: Any) -> list[dict[str, Any]]:
    return [json.loads(line) for line in ctx.home.ledger_file.read_text().splitlines()]


class TestUpstreamDir:
    def test_created_private_and_reused(self, posture_home):
        from src.posture.service import ServiceContext
        from src.posture.upstreams import upstream_dir

        ctx = ServiceContext(home=PostureHome(posture_home))
        made = upstream_dir(ctx, "osv")
        assert made == posture_home / "upstreams" / "osv" and made.is_dir()
        assert stat.S_IMODE(made.stat().st_mode) == 0o700
        assert stat.S_IMODE(made.parent.stat().st_mode) == 0o700
        (made / "artefacts").mkdir()
        assert upstream_dir(ctx, "osv") == made and (made / "artefacts").is_dir(), "existing content is kept"
        assert upstream_dir(ctx, "osvb") == posture_home / "upstreams" / "osvb"

    def test_an_existing_directory_keeps_its_mode(self, posture_home):
        from src.posture.service import ServiceContext
        from src.posture.upstreams import upstream_dir

        (posture_home / "upstreams" / "osv").mkdir(parents=True)
        (posture_home / "upstreams" / "osv").chmod(0o750)
        made = upstream_dir(ServiceContext(home=PostureHome(posture_home)), "osv")
        assert stat.S_IMODE(made.stat().st_mode) == 0o750

    def test_a_dangling_symlink_is_not_a_directory(self, posture_home, tmp_path):
        from src.posture.service import ServiceContext
        from src.posture.upstreams import upstream_dir

        (posture_home / "upstreams").mkdir(mode=0o700)
        (posture_home / "upstreams" / "osv").symlink_to(tmp_path / "gone")
        with pytest.raises(NotADirectoryError):
            upstream_dir(ServiceContext(home=PostureHome(posture_home)), "osv")
        assert not (tmp_path / "gone").exists(), "nothing created through the link"


class TestAcall:
    @pytest.mark.asyncio
    async def test_an_allowed_call_runs_in_the_upstreams_directory_and_is_audited(self, ctx, monkeypatch):
        from src.posture import upstreams

        _allow(ctx, ["get_vulnerability_details"])
        seen: dict[str, Any] = {}

        def materialize(c, tool_id, destination):
            seen.update(tool_id=tool_id, scratch=destination)
            return "/bin/true"

        async def fake_call(command, args, cwd, tool, arguments, extra):
            seen.update(command=command, args=args, cwd=cwd, tool=tool, arguments=arguments, extra=extra)
            seen["scratch_existed"] = seen["scratch"].is_dir()
            return "osv record"

        monkeypatch.setattr(upstreams, "_materialize", materialize)
        monkeypatch.setattr(upstreams, "_call", fake_call)
        arguments = {"vuln_id": "CVE-2024-3094"}
        result = await upstreams.acall(ctx, "osv", "get_vulnerability_details", arguments, "mcp:alice")
        assert result == {"upstream": "osv", "tool": "get_vulnerability_details", "untrusted": "osv record", "truncated": False}  # fmt: skip
        workdir = upstreams.upstream_dir(ctx, "osv")
        assert seen["tool_id"] == "osv-scanner" and seen["args"] == ("experimental-mcp",) and seen["cwd"] == workdir
        assert seen["extra"] == {}, "the osv preset adds nothing to the minimal environment"
        assert seen["scratch"].parent == workdir and seen["scratch"].name.startswith("bin-")
        assert seen["scratch_existed"] and not seen["scratch"].exists(), "the binary copy is removed after the call"
        entry = _ledger(ctx)[-1]
        digest = hashlib.sha256(json.dumps(arguments, sort_keys=True).encode()).hexdigest()
        assert (entry["action"], entry["actor"], entry["subject"]) == ("upstream_call", "mcp:alice", "osv.get_vulnerability_details")  # fmt: skip
        assert entry["detail"]["outcome"] == "ok" and entry["detail"]["arguments_sha256"] == digest
        assert "CVE-2024-3094" not in json.dumps(entry), "arguments are hashed, never logged"

    @pytest.mark.asyncio
    async def test_a_tool_not_on_the_allowlist_is_refused(self, ctx, monkeypatch):
        from src.posture import upstreams

        async def must_not_run(*args):
            raise AssertionError("the upstream was contacted")

        monkeypatch.setattr(upstreams, "_call", must_not_run)
        _allow(ctx, None)
        with pytest.raises(upstreams.UpstreamError, match="osv.get_vulnerability_details is not allowed"):
            await upstreams.acall(ctx, "osv", "get_vulnerability_details", {"vuln_id": "CVE-2024-3094"}, "t")
        _allow(ctx, ["get_vulnerability_details"])
        with pytest.raises(upstreams.UpstreamError, match="osv.scan_vulnerable_dependencies is not allowed"):
            await upstreams.acall(ctx, "osv", "scan_vulnerable_dependencies", {"paths": ["x"]}, "t")
        with pytest.raises(upstreams.UpstreamError, match="other.get_vulnerability_details is not allowed"):
            await upstreams.acall(ctx, "other", "get_vulnerability_details", {"vuln_id": "CVE-2024-3094"}, "t")

    @pytest.mark.asyncio
    async def test_a_hung_upstream_times_out_and_the_failure_is_audited(self, ctx, monkeypatch):
        from src.posture import upstreams

        _allow(ctx, ["get_vulnerability_details"])

        async def hang(*args):
            await asyncio.sleep(30)
            return "never"

        monkeypatch.setattr(upstreams, "_materialize", lambda c, tool_id, dest: "/bin/true")
        monkeypatch.setattr(upstreams, "_call", hang)
        monkeypatch.setattr(upstreams, "CALL_TIMEOUT", 0.05)
        with pytest.raises(upstreams.UpstreamError, match=r"osv.get_vulnerability_details failed \(TimeoutError\)"):
            await upstreams.acall(ctx, "osv", "get_vulnerability_details", {"vuln_id": "CVE-2024-3094"}, "t")
        assert _ledger(ctx)[-1]["detail"]["outcome"] == "failed: TimeoutError"

    @pytest.mark.asyncio
    async def test_an_uninstalled_binary_is_refused_and_audited_as_refused(self, ctx, monkeypatch):
        from src.posture import upstreams

        _allow(ctx, ["get_vulnerability_details"])
        monkeypatch.setattr(upstreams, "_installed", lambda c, tool_id: False)
        with pytest.raises(upstreams.UpstreamError, match="osv-scanner is not installed"):
            await upstreams.acall(ctx, "osv", "get_vulnerability_details", {"vuln_id": "CVE-2024-3094"}, "t")
        entry = _ledger(ctx)[-1]
        assert entry["action"] == "upstream_call" and entry["detail"]["outcome"] == "refused"

    @pytest.mark.asyncio
    async def test_long_output_is_capped_and_flagged(self, ctx, monkeypatch):
        from src.posture import upstreams

        _allow(ctx, ["get_vulnerability_details"])

        async def chatty(*args):
            return "y" * (upstreams.MAX_OUTPUT_CHARS + 1)

        monkeypatch.setattr(upstreams, "_materialize", lambda c, tool_id, dest: "/bin/true")
        monkeypatch.setattr(upstreams, "_call", chatty)
        result = await upstreams.acall(ctx, "osv", "get_vulnerability_details", {"vuln_id": "CVE-2024-3094"}, "t")
        assert result["truncated"] is True and len(result["untrusted"]) == upstreams.MAX_OUTPUT_CHARS


# ---------------------------------------------------------------------------------------------
# src/posture/findings/models.py (Observation.issue_id) and findings/store.py (to_ecs)
# ---------------------------------------------------------------------------------------------


def _vulnerability_observation(**overrides: Any) -> Any:
    from src.posture.findings.models import Fix, Observation, Package, Vulnerability

    fields: dict[str, Any] = {
        "host_id": "web01.corp.example",
        "layer": "os_packages",
        "vulnerability": Vulnerability(
            id="CVE-2024-3094",
            severity="critical",
            score_base=10.0,
            score_version="3.1",
            reference="https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
            description="malicious code in the upstream tarballs",
        ),
        "package": Package(name="xz-utils", version="5.6.0-0.1", type="deb"),
        "fix": Fix(available=True, version="5.6.1+really5.4.5-1"),
        "title": "xz-utils: backdoor",
    }
    return Observation(**{**fields, **overrides})


def _rule_observation() -> Any:
    from src.posture.findings.models import Observation, Rule

    rule = Rule(id="xccdf_org.ssgproject.content_rule_sshd_disable_root_login", name="Disable SSH root login",
                ruleset="cis_server_l1", severity="high")  # fmt: skip
    return Observation(host_id="web01.corp.example", layer="config", rule=rule, control_refs=("CIS 5.2.10",))


def _row(observation: Any, **overrides: Any) -> dict[str, Any]:
    """A findings-table row as FindingsStore stores it (observation JSON plus `reported_by`)."""
    row = {
        "fingerprint": "ab" * 32,
        "tenant": "default",
        "host_id": observation.host_id,
        "host_name": "web01",
        "layer": observation.layer,
        "kind": observation.kind,
        "state": "open",
        "first_seen": "2026-05-01T08:00:00+00:00",
        "last_seen": "2026-06-01T08:00:00+00:00",
        "fixed_at": None,
        "reopen_count": 0,
        "conflict": 0,
        "observation": json.dumps({**observation.model_dump(mode="json", exclude_none=True), "reported_by": "trivy"}),
    }
    return {**row, **overrides}


SOURCES = [{"scanner": "trivy", "version": "0.58.1", "run_id": "run-1", "confidence": "high", "present": True,
            "first_seen": "2026-05-01T08:00:00+00:00", "last_seen": "2026-06-01T08:00:00+00:00"}]  # fmt: skip


class TestIssueId:
    def test_a_vulnerabilitys_id_or_a_rules_id(self):
        assert _vulnerability_observation().issue_id == "CVE-2024-3094"
        assert _rule_observation().issue_id == "xccdf_org.ssgproject.content_rule_sshd_disable_root_login"

    def test_the_id_is_returned_as_the_scanner_gave_it(self):
        from src.posture.findings.models import Vulnerability, fingerprint

        lower = _vulnerability_observation(vulnerability=Vulnerability(id="cve-2024-3094"))
        assert lower.issue_id == "cve-2024-3094"
        assert fingerprint("t", lower) == fingerprint("t", _vulnerability_observation(vulnerability=Vulnerability(id="CVE-2024-3094"))), "the fingerprint folds case"  # fmt: skip


class TestToEcs:
    def test_a_vulnerability_finding(self):
        from src.posture.findings.store import to_ecs

        document = to_ecs(_row(_vulnerability_observation(), conflict=1, reopen_count=2), SOURCES)
        assert document["@timestamp"] == "2026-06-01T08:00:00+00:00", "last_seen while active"
        assert document["event"] == {"kind": "state", "category": ["vulnerability"], "type": ["info"]}
        assert document["host"] == {"id": "web01.corp.example", "name": "web01"}
        assert document["labels"] == {"tenant": "default"}
        assert document["package"] == {"name": "xz-utils", "version": "5.6.0-0.1", "type": "deb"}
        assert document["vulnerability"] == {
            "id": "CVE-2024-3094",
            "severity": "critical",
            "score": {"base": 10.0, "version": "3.1"},
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
        }
        posture = document["posture"]
        assert posture["conflict"] is True and posture["reopen_count"] == 2 and posture["sources"] == SOURCES
        assert posture["fix"] == {"available": True, "version": "5.6.1+really5.4.5-1"}
        assert posture["untrusted"] == {"title": "xz-utils: backdoor", "description": "malicious code in the upstream tarballs"}  # fmt: skip
        assert "check_id" not in posture and "rule" not in document
        assert "reported_by" not in json.dumps(document), "store bookkeeping stays out of the document"
        assert "description" not in document["vulnerability"], "free text only under posture.untrusted"

    def test_a_configuration_finding_that_was_fixed(self):
        from src.posture.findings.store import to_ecs

        fixed = "2026-06-02T09:30:00+00:00"
        document = to_ecs(_row(_rule_observation(), state="fixed", fixed_at=fixed), [])
        assert document["@timestamp"] == fixed, "when it entered its current state"
        assert document["event"]["category"] == ["configuration"]
        assert document["rule"] == {
            "id": "xccdf_org.ssgproject.content_rule_sshd_disable_root_login",
            "name": "Disable SSH root login",
            "ruleset": "cis_server_l1",
            "severity": "high",
        }
        posture = document["posture"]
        assert posture["check_id"] == document["rule"]["id"] and posture["control_refs"] == ["CIS 5.2.10"]
        assert posture["state"] == "fixed" and posture["fixed_at"] == fixed and posture["conflict"] is False
        assert not {"vulnerability", "package"} & set(document) and not {"fix", "untrusted"} & set(posture)

    def test_absent_optional_parts_are_left_out(self):
        from src.posture.findings.models import Vulnerability
        from src.posture.findings.store import to_ecs

        bare = _vulnerability_observation(vulnerability=Vulnerability(id="GHSA-cccc-cccc-cccc"), package=None, fix=None, title=None)  # fmt: skip
        document = to_ecs(_row(bare), [])
        assert document["vulnerability"] == {"id": "GHSA-cccc-cccc-cccc", "severity": "unknown"}
        assert "package" not in document and not {"fix", "untrusted"} & set(document["posture"])
        assert document["posture"]["control_refs"] == []

    def test_every_field_written_is_mapped(self):
        from src.posture.findings.store import to_ecs
        from src.posture.store.assets import desired_fields

        def paths(value: Any, prefix: str = "") -> set[str]:
            if not isinstance(value, dict):
                return set()
            found = set()
            for key, inner in value.items():
                found |= {f"{prefix}{key}"} | paths(inner, f"{prefix}{key}.")
            return found

        written = paths(to_ecs(_row(_vulnerability_observation()), SOURCES)) | paths(
            to_ecs(_row(_rule_observation()), [])
        )
        assert written <= desired_fields(), sorted(written - desired_fields())


# ---------------------------------------------------------------------------------------------
# src/shared/download.py (_SafeRedirects.redirect_request)
# ---------------------------------------------------------------------------------------------


class TestSafeRedirects:
    def _redirect(self, old: str, new: str) -> urllib.request.Request | None:
        from src.shared.download import USER_AGENT, _SafeRedirects

        request = urllib.request.Request(old, headers={"User-Agent": USER_AGENT})
        return _SafeRedirects().redirect_request(request, io.BytesIO(), 302, "Found", email.message.Message(), new)

    @pytest.mark.parametrize(
        ("old", "new"),
        [
            ("https://mirror.example/db.tar.gz", "https://cdn.mirror.example/db.tar.gz"),
            ("http://mirror.example/db.tar.gz", "https://mirror.example/db.tar.gz"),
            ("http://mirror.example/db.tar.gz", "http://mirror.example/v2/db.tar.gz"),
            ("HTTPS://mirror.example/a", "HTTPS://mirror.example/b"),
        ],
    )
    def test_https_upgrades_and_same_scheme_hops_are_followed(self, old, new):
        from src.shared.download import USER_AGENT

        follow = self._redirect(old, new)
        assert follow is not None and follow.full_url == new
        assert follow.get_header("User-agent") == USER_AGENT and follow.get_method() == "GET"

    @pytest.mark.parametrize(
        ("old", "new", "message"),
        [
            ("https://mirror.example/a", "http://mirror.example/a", "from https to http"),
            ("https://mirror.example/a", "ftp://mirror.example/a", "from https to ftp"),
            ("http://mirror.example/a", "file:///etc/shadow", "from http to file"),
            ("https://mirror.example/a", "//mirror.example/a", "from https to scheme-less URL"),
        ],
    )
    def test_downgrades_and_other_schemes_are_refused(self, old, new, message):
        from src.shared.download import DownloadError

        with pytest.raises(DownloadError, match=message):
            self._redirect(old, new)

    def test_through_an_opener_a_downgrade_stops_before_the_second_request(self):
        from src.shared.download import DownloadError, _SafeRedirects

        canned = _Canned({"https://mirror.example/db": (302, "http://mirror.example/db")})
        with pytest.raises(DownloadError, match="from https to http"):
            _opener(canned, _SafeRedirects()).open("https://mirror.example/db")
        assert [url for url, _ in canned.seen] == ["https://mirror.example/db"]

    def test_through_an_opener_an_https_hop_is_followed(self):
        from src.shared.download import _SafeRedirects

        canned = _Canned({"https://mirror.example/db": (301, "https://cdn.mirror.example/db"), "https://cdn.mirror.example/db": (200, None)})  # fmt: skip
        with _opener(canned, _SafeRedirects()).open("https://mirror.example/db") as reply:
            assert reply.code == 200 and reply.read() == b"{}"
        assert [url for url, _ in canned.seen] == ["https://mirror.example/db", "https://cdn.mirror.example/db"]


def test_malformed_store_replies_give_no_version_never_a_crash():
    from src.posture.store.assets import installed_version

    for body in ({"p": []}, {"p": {"policy": []}}, {"p": {"policy": {"_meta": []}}}, {"index_templates": {}}):
        assert installed_version("ilm_policy", "p", body) is None
        assert installed_version("index_template", "p", body) is None
        assert installed_version("role", "p", body) is None


def test_no_hosts_and_no_variable_name_nothing_odd():
    from src.posture.errors import StoreError
    from src.posture.store.client import resolve_hosts

    with pytest.raises(StoreError) as caught:
        resolve_hosts(ElasticsearchStoreConfig(hosts_env=None), {})
    assert "$None" not in str(caught.value) and str(caught.value).endswith("stores.elasticsearch.hosts")


def test_the_token_request_tools_default_lifetime_is_within_the_default_cap():
    import inspect

    from src.posture.auth import parse_ttl
    from src.posture.config.models import ServiceAuthConfig
    from src.posture.tools import gated as tools_gated

    source = inspect.getsource(tools_gated)
    default = source.split('def posture_token_create_request(subject: str, lifetime: str = "', 1)[1].split('"', 1)[0]
    assert parse_ttl(default).total_seconds() <= ServiceAuthConfig().max_token_lifetime_hours * 3600

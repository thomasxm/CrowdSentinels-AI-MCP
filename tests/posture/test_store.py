"""Elasticsearch store: config, the client, the setup step, the findings
sync and doctor.

The cluster is a local HTTP server that answers like Elasticsearch 9.2 did when this was built
against a real cluster: response shapes of the template, ILM, role, _has_privileges and _bulk
APIs; a writer key with `monitor`/`read_ilm` that can read templates and ILM but not roles or
write templates; 409 for a document ID already present. Plain http is allowed only to loopback.
"""

from __future__ import annotations

import base64
import http.server
import json
import os
import threading
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from tests.posture.test_findings import SSH_CVE, XZ_CVE, batch, vuln

from src.posture.config.models import ElasticsearchStoreConfig
from src.posture.errors import StoreError
from src.posture.home import PostureHome
from src.posture.setup.answers import Answers, delegated_answers, resolve_settings
from src.posture.setup.engine import EXIT_MANUAL, EXIT_OK, SetupContext, run_setup
from src.posture.setup.steps import STEPS
from src.posture.store.client import read_api_key

ADMIN = base64.b64encode(b"admin-id:admin-secret-0123").decode()
WRITER = base64.b64encode(b"writer-id:writer-secret-0123").decode()
WEAK = base64.b64encode(b"weak-id:weak-secret-01234").decode()
STORE_STEPS = frozenset({"preflight", "dirs", "config", "store"})


class FakeElasticsearch:
    def __init__(self) -> None:
        self.assets: dict[str, dict] = {}
        self.docs: dict[str, dict[str, dict]] = {}
        self.distribution: str | None = None
        self.down = False
        self.redirect_to: str | None = None  # answer every request with a 302 there
        self.garbage = False  # answer with bytes that are not HTTP
        self.bulk_items: list | None = None  # override the items of a _bulk reply
        self.requests: list[tuple[str, str, str]] = []
        self.stream_mappings: dict[str, dict] = {}  # a stream's mapping is fixed when it is created
        self.reindexed: list[str] = []

    def role_of(self, header: str | None) -> str | None:
        return {f"ApiKey {ADMIN}": "admin", f"ApiKey {WRITER}": "writer", f"ApiKey {WEAK}": "weak"}.get(header or "")

    def handle(self, method: str, path: str, role: str | None, body: bytes) -> tuple[int, dict]:
        self.requests.append((method, path, role or "anonymous"))
        if role is None:
            return 401, {"error": {"type": "security_exception", "reason": "missing authentication credentials"}}
        if path == "/":
            version = {"number": "9.2.2", **({"distribution": self.distribution} if self.distribution else {})}
            return 200, {"cluster_uuid": "fake-uuid", "version": version}
        if path == "/_security/user/_has_privileges":
            wanted = json.loads(body)["index"][0]
            granted = role in {"admin", "writer"}
            return 200, {"index": {wanted["names"][0]: dict.fromkeys(wanted["privileges"], granted)}}
        if path == "/_bulk":
            return self._bulk(role, body)
        bare = path.split("?")[0]
        if bare.startswith("/_data_stream/"):
            streams = [
                {"name": n, "indices": [{"index_name": f".ds-{n}-000001"}]} for n in sorted(self.stream_mappings)
            ]
            return 200, {"data_streams": streams}
        if bare.endswith("/_mapping"):
            return self._mapping(method, bare, role, body)
        if bare.endswith("/_update_by_query"):
            if role != "admin":
                return 403, {"error": {"type": "security_exception", "reason": "update by query unauthorized"}}
            self.reindexed.append(bare)
            return 200, {"task": "fake-node:42"}
        return self._asset(method, path, role, body)

    def _template_properties(self) -> dict:
        template = next((v for k, v in self.assets.items() if k.startswith("/_component_template/")), {})
        return json.loads(json.dumps(template.get("template", {}).get("mappings", {}).get("properties", {})))

    def _mapping(self, method: str, bare: str, role: str, body: bytes) -> tuple[int, dict]:
        if method == "GET":
            index = bare.split("/")[1]
            name = index.removeprefix(".ds-").removesuffix("-000001")
            if name not in self.stream_mappings:
                return 404, {"error": {"type": "index_not_found_exception", "reason": index}}
            return 200, {index: {"mappings": {"properties": self.stream_mappings[name]}}}
        if role != "admin":
            return 403, {"error": {"type": "security_exception", "reason": "put mapping unauthorized"}}
        added = json.loads(body).get("properties", {})
        for props in self.stream_mappings.values():
            props.update(json.loads(json.dumps(added)))
        return 200, {"acknowledged": True}

    def _asset(self, method: str, path: str, role: str, body: bytes) -> tuple[int, dict]:
        kind = path.split("/")[1] + ("/role" if "/_security/role/" in path else "")
        name = path.rsplit("/", 1)[1]
        readable = role == "admin" or (role in {"writer", "weak"} and kind != "_security/role")
        if method == "PUT":
            if role != "admin":
                return 403, {"error": {"type": "security_exception", "reason": f"action unauthorized for {role}"}}
            self.assets[path] = json.loads(body)
            return 200, {"acknowledged": True}
        if not readable:
            return 403, {
                "error": {
                    "type": "security_exception",
                    "reason": "action [cluster:admin/xpack/security/role/get] is unauthorized",
                }
            }
        if path not in self.assets:
            return 404, {"error": {"type": "resource_not_found_exception", "reason": name}}
        stored = self.assets[path]
        if kind == "_index_template":
            return 200, {"index_templates": [{"name": name, "index_template": stored}]}
        if kind == "_component_template":
            return 200, {"component_templates": [{"name": name, "component_template": stored}]}
        return 200, {name: stored}

    def _bulk(self, role: str, body: bytes) -> tuple[int, dict]:
        lines = body.decode().splitlines()
        items = []
        for action, document in zip(lines[::2], lines[1::2], strict=True):
            meta = json.loads(action)["create"]
            if meta["_index"] not in self.docs:
                self.stream_mappings[meta["_index"]] = self._template_properties()
            stream = self.docs.setdefault(meta["_index"], {})
            if role not in {"admin", "writer"}:
                items.append({"create": {"status": 403, "error": {"type": "security_exception", "reason": "no"}}})
            elif meta["_id"] in stream:
                items.append({"create": {"status": 409, "error": {"type": "version_conflict_engine_exception"}}})
            else:
                stream[meta["_id"]] = json.loads(document)
                items.append({"create": {"status": 201, "result": "created"}})
        if self.bulk_items is not None:
            return 200, {"errors": True, "items": self.bulk_items}
        return 200, {"errors": any(i["create"]["status"] >= 300 for i in items), "items": items}


@pytest.fixture
def es():
    fake = FakeElasticsearch()

    class Handler(http.server.BaseHTTPRequestHandler):
        def _serve(self) -> None:
            if fake.down:
                self.connection.close()
                return
            if fake.garbage:
                self.wfile.write(b"HELLO NOT HTTP\r\n\r\n")
                self.connection.close()
                return
            if fake.redirect_to:
                self.send_response(302)
                self.send_header("Location", fake.redirect_to + self.path)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            path = urllib.parse.unquote(self.path)  # as Elasticsearch decodes it
            status, reply = fake.handle(self.command, path, fake.role_of(self.headers.get("Authorization")), body)
            data = json.dumps(reply).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_PUT = do_POST = _serve  # noqa: N815 - http.server API

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    fake.url = f"http://127.0.0.1:{server.server_address[1]}"  # type: ignore[attr-defined]
    yield fake
    server.shutdown()


def _key(path: Path, value: str, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(value + "\n")
    path.chmod(mode)
    return path


@pytest.fixture
def store_env(tmp_path, es, write_yaml, make_scope):
    (tmp_path / "user").mkdir()
    home = tmp_path / "ph"
    scope = write_yaml(tmp_path / "op" / "scope.yaml", make_scope(datetime.now(timezone.utc)))

    class Env:
        writer_file = home / "secrets" / "es-writer.key"
        admin_file = tmp_path / "op" / "admin.key"

        def ctx(self, admin: bool = True, check: bool = False, **store) -> SetupContext:
            data = {
                "setup_version": 1,
                "posture": {
                    "scope_file": str(scope),
                    "mcp_clients": ["none"],
                    "store": {
                        "enabled": True,
                        "hosts": [es.url],
                        "writer_api_key_file": str(self.writer_file),
                        **({"admin_api_key_file": str(self.admin_file)} if admin else {}),
                        **store,
                    },
                },
            }
            answers = Answers.model_validate(data)
            env = {"HOME": str(tmp_path / "user"), "CROWDSENTINEL_POSTURE_HOME": str(home)}
            return SetupContext.create(resolve_settings(answers, env=env), check=check, actor="tester@controller")

        def run(self, **kwargs):
            return run_setup(self.ctx(**kwargs), STEPS, only=STORE_STEPS)

    env = Env()
    _key(env.admin_file, ADMIN)
    return env


def _store_step(report):
    return next(step for step in report["steps"] if step["id"] == "store")


class TestConfig:
    @pytest.mark.parametrize(
        ("hosts", "message"),
        [
            (["http://es.corp.example:9200"], "plain http is allowed only to a loopback"),
            (["https://user:pw@es.corp.example:9200"], "must not carry credentials"),
            (["ftp://es.corp.example"], r"not an http\(s\) URL"),
        ],
    )
    def test_unsafe_urls_are_rejected(self, hosts, message):
        with pytest.raises(ValueError, match=message):
            ElasticsearchStoreConfig(enabled=True, hosts=tuple(hosts), api_key_file="/k")

    def test_an_enabled_store_needs_hosts_and_a_key(self):
        with pytest.raises(ValueError, match="hosts or hosts_env"):
            ElasticsearchStoreConfig(enabled=True, api_key_file="/k")
        with pytest.raises(ValueError, match="api_key_file"):
            ElasticsearchStoreConfig(enabled=True, hosts=("https://es.corp.example",))
        assert ElasticsearchStoreConfig(enabled=True, hosts=("http://127.0.0.1:9200",), api_key_file="/k").enabled


class TestApiKeyFile:
    def test_an_id_colon_key_file_is_encoded(self, tmp_path):
        assert (
            read_api_key(_key(tmp_path / "k", "the-id:the-key-value"))
            == base64.b64encode(b"the-id:the-key-value").decode()
        )
        assert read_api_key(_key(tmp_path / "e", WRITER)) == WRITER

    @pytest.mark.parametrize(
        ("content", "mode", "message"),
        [
            (WRITER, 0o644, "readable by others"),
            ("not a key at all", 0o600, "does not hold an encoded API key"),
            (base64.b64encode(b"no-colon-in-here-x").decode(), 0o600, "does not hold an encoded API key"),
        ],
    )
    def test_unsafe_or_malformed_key_files_are_refused(self, tmp_path, content, mode, message):
        with pytest.raises(StoreError, match=message):
            read_api_key(_key(tmp_path / "k", content, mode))

    def test_a_symlinked_key_file_is_refused_and_errors_never_show_the_key(self, tmp_path):
        real = _key(tmp_path / "real", WRITER)
        (tmp_path / "link").symlink_to(real)
        with pytest.raises(StoreError) as caught:
            read_api_key(tmp_path / "link")
        assert WRITER not in str(caught.value)


class TestSetupStep:
    def test_disabled_by_default(self, tmp_path):
        env = {"HOME": str(tmp_path), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph")}
        ctx = SetupContext.create(resolve_settings(None, env=env), check=False, actor="t")
        report = run_setup(ctx, STEPS, only=STORE_STEPS)
        assert _store_step(report)["status"] == "skipped" and "disabled" in _store_step(report)["detail"]

    def test_the_admin_key_installs_everything_then_the_writer_key_is_manual(self, store_env, es):
        report = store_env.run()
        assert report["exit_code"] == EXIT_MANUAL, json.dumps(report, indent=1)
        actions = [c["action"] for c in _store_step(report)["changes"]]
        assert actions.count("put") == 8 and "create_writer_key" in actions  # findings 5 + activity 3
        assert {path.split("/")[1] for path in es.assets} == {
            "_ilm",
            "_component_template",
            "_index_template",
            "_security",
        }
        manual = json.loads((store_env_home(store_env) / "state/manual/elasticsearch-assets.json").read_text())
        assert manual["requests"] == [] and manual["writer_api_key"]["body"]["role_descriptors"]["writer"][
            "cluster"
        ] == ["monitor", "read_ilm"]
        assert "as an Elasticsearch user" in _store_step(report)["changes"][-1]["detail"]

    def test_converged_with_both_keys_then_without_the_admin_key(self, store_env, es):
        store_env.run()
        _key(store_env.writer_file, WRITER)
        assert store_env.run()["exit_code"] == EXIT_OK
        es.requests.clear()
        report = store_env.run(admin=False)
        assert report["exit_code"] == EXIT_OK and report["changed"] == 0
        assert {role for *_, role in es.requests} == {"writer"}, "probes use the writer key alone"
        assert not [r for r in es.requests if r[0] == "PUT"]

    def test_without_an_admin_key_stale_assets_become_exact_manual_requests(self, store_env, es):
        store_env.run()
        _key(store_env.writer_file, WRITER)
        store_env.run()
        report = store_env.run(admin=False, retention_findings_days=90)
        assert report["exit_code"] == EXIT_MANUAL
        changes = _store_step(report)["changes"]
        assert [c["action"] for c in changes] == ["write_manual", "apply_manual"]
        manual = json.loads((store_env_home(store_env) / "state/manual/elasticsearch-assets.json").read_text())
        (request,) = manual["requests"]
        assert request["path"] == "/_ilm/policy/crowdsentinel-posture-findings"
        assert request["body"]["policy"]["phases"]["delete"]["min_age"] == "90d"
        again = store_env.run(admin=False, retention_findings_days=90)
        assert [c["action"] for c in _store_step(again)["changes"]] == ["apply_manual"], "the file is not rewritten"
        assert store_env.run(retention_findings_days=90)["exit_code"] == EXIT_OK  # the admin key applies it

    def test_a_writer_key_without_privileges_is_reported(self, store_env, es):
        store_env.run()
        _key(store_env.writer_file, WEAK)
        report = store_env.run()
        assert report["exit_code"] == EXIT_MANUAL
        change = _store_step(report)["changes"][-1]
        assert change["action"] == "writer_privileges" and "create_doc" in change["detail"]

    def test_check_mode_changes_nothing(self, store_env, es):
        report = store_env.run(check=True)
        assert _store_step(report)["status"] == "pending" and es.assets == {}
        assert not (store_env_home(store_env) / "state" / "manual").exists()

    def test_opensearch_and_unreachable_clusters_fail_clearly(self, store_env, es):
        es.distribution = "opensearch"
        step = _store_step(store_env.run())
        assert step["status"] == "failed" and "OpenSearch is not supported" in step["detail"]
        es.distribution, es.down = None, True
        step = _store_step(store_env.run())
        assert step["status"] == "failed" and "unreachable" in step["detail"]

    def test_the_admin_key_never_reaches_config_logs_or_the_report(self, store_env, es):
        report = store_env.run()
        home = store_env_home(store_env)
        texts = [json.dumps(report), (home / "config" / "posture.yaml").read_text(), Path(report["log"]).read_text()]
        assert not [t for t in texts if ADMIN in t or "admin-secret" in t]
        assert "admin.key" not in (home / "config" / "posture.yaml").read_text()


def store_env_home(store_env) -> Path:
    return store_env.writer_file.parent.parent


class TestAnswers:
    def test_store_answers_become_config_and_the_admin_key_stays_out(self, tmp_path):
        answers = Answers.model_validate(
            {
                "setup_version": 1,
                "posture": {
                    "store": {
                        "enabled": True,
                        "hosts": ["https://es.corp.example:9200"],
                        "ca_cert": "ca.pem",
                        "writer_api_key_file": "/var/lib/k/writer.key",
                        "admin_api_key_file": "admin.key",
                    }
                },
            }
        )
        settings = resolve_settings(answers, answers_dir=tmp_path, env={"HOME": str(tmp_path)})
        overrides = dict(settings.config_overrides)
        assert overrides[("stores", "elasticsearch", "ca_cert")] == str(tmp_path / "ca.pem")
        assert not [key for key in overrides if "admin" in "".join(key)]
        assert settings.store_admin_key_file == tmp_path / "admin.key"
        delegated = yaml.safe_load(delegated_answers(settings))["posture"]["store"]
        assert delegated["admin_api_key_file"] == str(tmp_path / "admin.key") and delegated["enabled"] is True


@pytest.fixture
def synced_home(store_env, es):
    store_env.run()
    _key(store_env.writer_file, WRITER)
    assert store_env.run()["exit_code"] == EXIT_OK
    return store_env_home(store_env)


def _import(home: Path, tmp_path: Path, data: dict, name: str):
    from src.posture.service import ServiceContext, findings_import

    path = tmp_path / name
    path.write_text(json.dumps(data))
    ctx = ServiceContext(home=PostureHome(home), now=lambda: datetime(2026, 12, 2, tzinfo=timezone.utc))
    return findings_import(ctx, path, "tester")


class TestSync:
    def test_findings_reach_the_data_stream_once_and_changes_are_new_documents(self, synced_home, es, tmp_path):
        first = _import(
            synced_home, tmp_path, batch("r1", [vuln(SSH_CVE), vuln(XZ_CVE, package="xz-utils")]), "b1.json"
        )
        assert first["store"]["status"] == "synced" and first["store"]["sent"] == 2
        stream = es.docs["crowdsentinel-posture-findings-default"]
        assert len(stream) == 2
        again = _import(
            synced_home, tmp_path, batch("r1", [vuln(SSH_CVE), vuln(XZ_CVE, package="xz-utils")]), "b1.json"
        )
        assert again["store"]["sent"] == 0 and again["store"]["unchanged"] == 2
        later = batch("r2", [vuln(SSH_CVE)], at=datetime(2026, 11, 2, 9, tzinfo=timezone.utc))
        result = _import(synced_home, tmp_path, later, "b2.json")
        assert result["store"]["sent"] == 2 and len(stream) == 4  # ssh now open, xz now fixed
        fixed = [d for d in stream.values() if d["posture"]["state"] == "fixed"]
        assert fixed and fixed[0]["@timestamp"] == fixed[0]["posture"]["fixed_at"]

    def test_a_lost_sent_record_is_harmless_conflicts_count_as_sent(self, synced_home, es, tmp_path):
        _import(synced_home, tmp_path, batch("r1", [vuln(SSH_CVE)]), "b1.json")
        (synced_home / "state" / "store-sync.db").unlink()
        from src.posture.service import ServiceContext, findings_sync

        result = findings_sync(ServiceContext(home=PostureHome(synced_home)), "tester")
        assert result["status"] == "synced" and result["sent"] == 1
        assert len(es.docs["crowdsentinel-posture-findings-default"]) == 1

    def test_a_cluster_outage_keeps_findings_local_and_the_next_sync_catches_up(self, synced_home, es, tmp_path):
        es.down = True
        result = _import(synced_home, tmp_path, batch("r1", [vuln(SSH_CVE)]), "b1.json")
        assert result["status"] == "ingested" and result["store"]["status"] == "failed"
        assert "findings sync" in result["store"]["hint"]
        es.down = False
        from src.posture.service import ServiceContext, findings_sync

        caught_up = findings_sync(ServiceContext(home=PostureHome(synced_home)), "tester")
        assert caught_up["sent"] == 1
        from src.posture.ledger import read_entries

        exported = [
            e for e in read_entries(synced_home / "state" / "ledger.jsonl") if e["action"] == "findings_exported"
        ]
        assert exported[-1]["detail"]["sent"] == 1

    def test_the_sent_state_is_private(self, synced_home, es, tmp_path):
        _import(synced_home, tmp_path, batch("r1", [vuln(SSH_CVE)]), "b1.json")
        assert oct(os.stat(synced_home / "state" / "store-sync.db").st_mode & 0o777) == "0o600"


class TestDoctor:
    def test_doctor_reports_disabled_current_and_stale(self, synced_home, es):
        from src.posture.doctor import run_doctor
        from src.posture.service import ServiceContext

        def check() -> dict:
            report = run_doctor(ServiceContext(home=PostureHome(synced_home)))
            return next(c for c in report["checks"] if c["name"] == "elasticsearch")

        assert check()["status"] == "ok" and "9.2.2" in check()["detail"]
        es.assets.pop("/_index_template/crowdsentinel-posture-findings")
        assert check()["status"] == "fail" and "crowdsentinel-posture-findings" in check()["detail"]


class TestCli:
    def _cli(self, home: Path, *args: str, operator: bool = False):
        import subprocess
        import sys

        script = f"import sys; sys.argv = ['crowdsentinel'] + {list(args)!r}; from src.cli.main import main; main()"
        env = {**os.environ, "HOME": str(home.parent / "user"), "CROWDSENTINEL_POSTURE_HOME": str(home)}
        if operator:
            env["CROWDSENTINEL_POSTURE_OPERATOR"] = "1"
        root = Path(__file__).resolve().parents[2]
        return subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, env=env, cwd=root, timeout=120
        )

    def test_sync_while_disabled_is_a_usage_error(self, tmp_path):
        result = self._cli(tmp_path / "ph", "posture", "findings", "sync")
        assert result.returncode == 2 and "store is disabled" in result.stderr

    def test_sync_is_for_administrators(self, tmp_path):
        result = self._cli(tmp_path / "ph", "posture", "findings", "sync", operator=True)
        assert result.returncode == 2 and "administrator" in result.stderr

    def test_import_reports_the_store_in_every_format_and_fails_when_the_sync_does(self, synced_home, es, tmp_path):
        path = tmp_path / "b.json"
        path.write_text(json.dumps(batch("r1", [vuln(SSH_CVE)])))
        summary = self._cli(synced_home, "posture", "findings", "import", str(path), "-o", "summary")
        assert summary.returncode == 0 and "Elasticsearch: synced: 1 sent" in summary.stdout
        table = self._cli(synced_home, "posture", "findings", "import", str(path), "-o", "table")
        assert table.returncode == 0 and "elasticsearch" in table.stdout and "1 unchanged" in table.stdout
        as_json = json.loads(self._cli(synced_home, "posture", "findings", "import", str(path), "-o", "json").stdout)
        assert as_json["store"]["status"] == "synced"
        es.down = True
        path.write_text(
            json.dumps(batch("r2", [vuln(XZ_CVE, package="xz-utils")], at=datetime(2026, 11, 3, tzinfo=timezone.utc)))
        )
        failed = self._cli(synced_home, "posture", "findings", "import", str(path), "-o", "summary")
        assert failed.returncode == 1 and "Elasticsearch: failed" in failed.stdout and "findings sync" in failed.stdout
        es.down = False
        retry = self._cli(synced_home, "posture", "findings", "sync", "-o", "table")
        assert retry.returncode == 0 and "synced" in retry.stdout


class TestMappingPropagation:
    """A data stream's backing indices keep the mapping they were created with: new fields must be
    added to them and stored documents re-indexed, and an interrupted propagation is repaired on
    the next run because setup probes the streams themselves, not only the template version."""

    def test_streams_created_before_a_mapping_change_are_brought_up_to_date(self, synced_home, store_env, es, tmp_path):
        _import(synced_home, tmp_path, batch("r1", [vuln(SSH_CVE)]), "b1.json")
        (stream,) = es.stream_mappings
        del es.stream_mappings[stream]["posture"]["properties"]["fix"]  # an older mapping
        es.reindexed.clear()
        report = store_env.run()
        changes = _store_step(report)["changes"]
        assert [c["action"] for c in changes] == ["propagate_mapping"] and report["exit_code"] == EXIT_OK
        assert "fix" in es.stream_mappings[stream]["posture"]["properties"]
        assert es.reindexed == [f"/.ds-{stream}-000001/_update_by_query"], "the write index only"
        ledger = [json.loads(line) for line in (synced_home / "state" / "ledger.jsonl").read_text().splitlines()]
        propagated = [e for e in ledger if e.get("action") == "es_mapping_propagated"][-1]
        assert propagated["detail"] == {"write_indices": [f".ds-{stream}-000001"], "reindex_task": "fake-node:42"}
        assert _store_step(store_env.run())["changes"] == [], "converged"

    def test_without_the_admin_key_the_propagation_is_a_manual_request(self, synced_home, store_env, es, tmp_path):
        _import(synced_home, tmp_path, batch("r1", [vuln(SSH_CVE)]), "b1.json")
        (stream,) = es.stream_mappings
        del es.stream_mappings[stream]["posture"]["properties"]["fix"]
        report = store_env.run(admin=False)
        assert report["exit_code"] == EXIT_MANUAL
        manual = json.loads((synced_home / "state/manual/elasticsearch-assets.json").read_text())
        assert [r["path"].split("?")[0] for r in manual["requests"]] == [
            "/crowdsentinel-posture-findings-*/_mapping",
            f"/.ds-{stream}-000001/_update_by_query",
        ]
        assert "write_index_only=true" in manual["requests"][0]["path"] and "manage (mappings)" in manual["about"]


class TestReviewFindings:
    def test_a_redirect_is_refused_and_the_key_never_follows_it(self, store_env, es):
        seen: list[str | None] = []

        class Catcher(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - http.server API
                seen.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *_args):
                pass

        catcher = http.server.HTTPServer(("127.0.0.2", 0), Catcher)
        threading.Thread(target=catcher.serve_forever, daemon=True).start()
        es.redirect_to = f"http://127.0.0.2:{catcher.server_address[1]}"
        try:
            step = _store_step(store_env.run())
        finally:
            catcher.shutdown()
        assert step["status"] == "failed" and "redirect" in step["detail"]
        assert seen == [], "nothing reached the redirect target"

    def test_a_reply_that_is_not_http_never_breaks_an_import(self, synced_home, es, tmp_path):
        es.garbage = True
        result = _import(synced_home, tmp_path, batch("r1", [vuln(SSH_CVE)]), "b1.json")
        assert result["status"] == "ingested" and result["store"]["status"] == "failed"
        assert "unreachable" in result["store"]["errors"][0]

    def test_malformed_bulk_items_are_failures_with_printable_reasons(self, synced_home, es, tmp_path):
        es.bulk_items = ["not a dict"]
        assert _import(synced_home, tmp_path, batch("r1", [vuln(SSH_CVE)]), "b1.json")["store"]["errors"] == [
            "malformed bulk item"
        ]
        es.bulk_items = [
            {"create": {"status": 400, "error": {"type": "mapper_parsing_exception", "reason": "bad \x1b[31mred"}}}
        ]
        result = _import(
            synced_home,
            tmp_path,
            batch("r2", [vuln(SSH_CVE)], at=datetime(2026, 11, 2, tzinfo=timezone.utc)),
            "b2.json",
        )
        assert result["store"]["status"] == "failed" and "\x1b" not in result["store"]["errors"][0]
        es.bulk_items = [{"create": {"status": 201, "_id": "someone-else"}}]
        result = _import(
            synced_home,
            tmp_path,
            batch("r3", [vuln(SSH_CVE)], at=datetime(2026, 11, 3, tzinfo=timezone.utc)),
            "b3.json",
        )
        assert result["store"]["errors"] == ["bulk item does not match the request"]

    def test_full_sync_resends_after_the_cluster_lost_the_stream(self, synced_home, es, tmp_path):
        from src.posture.service import ServiceContext, findings_sync

        _import(synced_home, tmp_path, batch("r1", [vuln(SSH_CVE), vuln(XZ_CVE, package="xz-utils")]), "b1.json")
        es.docs.clear()  # e.g. restored from an older snapshot
        ctx = ServiceContext(home=PostureHome(synced_home))
        assert findings_sync(ctx, "t")["sent"] == 0, "the sent record alone cannot see the loss"
        assert findings_sync(ctx, "t", full=True)["sent"] == 2
        assert len(es.docs["crowdsentinel-posture-findings-default"]) == 2

    def test_roles_cover_only_the_findings_family_and_other_products_prefixes_are_refused(self):
        from src.posture.store.assets import desired_assets, writer_role

        config = ElasticsearchStoreConfig(enabled=True, hosts=("https://es.corp.example",), api_key_file="/k")
        # the writer: its own tenant's streams only (one team's key cannot write another's findings)
        assert writer_role(config, "default")["indices"][0]["names"] == [
            "crowdsentinel-posture-findings-default",
            "crowdsentinel-posture-activity-default",
        ]
        assert writer_role(config, "blue1")["indices"][0]["names"] == [
            "crowdsentinel-posture-findings-blue1",
            "crowdsentinel-posture-activity-blue1",
        ]
        roles = {a.name: a for a in desired_assets(config, "blue1") if a.kind == "role"}
        assert set(roles) == {"crowdsentinel-posture-writer-blue1", "crowdsentinel-posture-reader"}
        names = {n for r in roles.values() for i in r.body["indices"] for n in i["names"]}
        assert names == {"crowdsentinel-posture-findings-blue1", "crowdsentinel-posture-activity-blue1",
                         "crowdsentinel-posture-findings-*", "crowdsentinel-posture-activity-*"}  # fmt: skip
        for prefix in ("logs", "metrics-posture", "winlogbeat", "security"):
            with pytest.raises(ValueError, match="overlap another product"):
                ElasticsearchStoreConfig(index_prefix=prefix)

    @pytest.mark.parametrize(
        "url", ["https://es.corp.example:9200/ ", "https://es.corp.example:99999", "https://es.corp\n.example"]
    )
    def test_urls_with_whitespace_or_bad_ports_are_refused(self, url):
        with pytest.raises(ValueError):
            ElasticsearchStoreConfig(enabled=True, hosts=(url,), api_key_file="/k")

    def test_an_unreadable_writer_key_is_an_error_not_a_missing_key(self, store_env, es):
        store_env.run()
        _key(store_env.writer_file, WRITER, mode=0o640)
        step = _store_step(store_env.run())
        assert step["status"] == "failed" and "readable by others" in step["detail"]

    def test_mappings_never_grow_from_documents(self):
        from src.posture.store.assets import desired_assets

        config = ElasticsearchStoreConfig()
        component = next(a for a in desired_assets(config, "default") if a.kind == "component_template")
        assert component.body["template"]["mappings"]["dynamic"] == "false"


# ── direct tests (CI policy: every public function named by a test) ──


def test_activity_stream_and_pattern_are_under_the_index_prefix():
    from fnmatch import fnmatchcase

    from src.posture.store.assets import activity_pattern, activity_stream, findings_pattern

    config = ElasticsearchStoreConfig(index_prefix="corp-posture")
    assert activity_stream(config, "default") == "corp-posture-activity-default"
    assert activity_stream(config, "blue1") == "corp-posture-activity-blue1"
    assert activity_pattern(config) == "corp-posture-activity-*"
    assert fnmatchcase(activity_stream(config, "blue1"), activity_pattern(config))
    assert not fnmatchcase(activity_stream(config, "blue1"), findings_pattern(config)), "the families stay apart"


def test_writer_role_name_is_the_documented_name_per_tenant():
    """docs/POSTURE.md: the default home's writer is `<prefix>-writer`, team blue1's `<prefix>-writer-blue1`."""
    from src.posture.store.assets import DEFAULT_TENANT, writer_role_name

    config = ElasticsearchStoreConfig()
    assert writer_role_name(config, DEFAULT_TENANT) == "crowdsentinel-posture-writer"
    assert writer_role_name(config, "blue1") == "crowdsentinel-posture-writer-blue1"
    assert writer_role_name(ElasticsearchStoreConfig(index_prefix="corp-posture"), "red") == "corp-posture-writer-red"

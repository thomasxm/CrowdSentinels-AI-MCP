"""The `bloodhound` scan layer (src/posture/bloodhound_collect.py) and the upload it ends with
(src/posture/bloodhound.py upload): a fake run puts the fetched zip where collect_bloodhound.yml
would, and BloodHound and the tool store are stand-ins, so every decision the layer makes is
checked without a Windows host (the live check is the lab DC)."""

from __future__ import annotations

import io
import json
import zipfile

import pytest

from src.posture import bloodhound, bloodhound_collect
from src.posture.errors import PostureError


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        for name, data in members.items():
            bundle.writestr(name, data)
    return buffer.getvalue()


SID = "S-1-5-21-1-2-3"


def _file(kind: str, items: list) -> bytes:
    return json.dumps({"data": items, "meta": {"type": kind, "count": len(items), "version": 6}}).encode()


def _collection(*domains: str, users=None, extra=None) -> bytes:
    """A SharpHound-shaped zip: <timestamp>_<type>.json files, objects named by SID or GUID."""
    found = [{"ObjectIdentifier": SID if n == 0 else f"S-1-5-21-9-9-{n}", "Properties": {"name": d.upper(),
              "domain": d.upper(), "domainsid": SID if n == 0 else f"S-1-5-21-9-9-{n}"}} for n, d in enumerate(domains)]  # fmt: skip
    domain = (domains[0] if domains else "corp.example").upper()
    users = users if users is not None else [{"ObjectIdentifier": f"{SID}-1105", "Properties": {"domain": domain}}]
    groups = [
        {"ObjectIdentifier": f"{domain}-S-1-5-32-544", "Properties": {"domain": domain}},
        {"ObjectIdentifier": f"{SID}-513", "Properties": {"domain": domain, "domainsid": SID}},
    ]
    gpos = [{"ObjectIdentifier": "31B2F340-016D-11D2-945F-00C04FB984F9", "Properties": {"domain": domain}}]
    members = {
        "20261116120000_domains.json": _file("domains", found),
        "20261116120000_users.json": _file("users", users),
        "20261116120000_groups.json": _file("groups", groups),
        "20261116120000_gpos.json": _file("gpos", gpos),
    }
    return _zip({**members, **(extra or {})})  # fmt: skip


PACK = _zip({"SharpHound.exe": b"MZ-stand-in", "SharpHound.exe.config": b"<configuration/>", "SharpHound.ps1": b"x"})


def _hosts(*names: str, domain: str | None = "corp.example"):
    from src.posture.inventory.models import Host

    return tuple(Host(name=n, host_id=n, fqdn=None, addresses=("192.0.2.9",), groups=(), asset_class="unknown",
                      connection="psrp", ad_domain=domain) for n in names)  # fmt: skip


class _Store:
    def __init__(self, archive=PACK):
        self.archive = archive
        self.lock = type("L", (), {"content": {"sharphound": type("P", (), {"version": "2.17.1"})()}})()

    def archive_bytes(self, content_id):
        assert content_id == "sharphound"
        return self.archive


class _EmptyGraph:
    """The Read-Only client for the graph checks: BloodHound holds nothing yet (its 404)."""

    def request(self, method, path, body=None, **_):
        raise bloodhound.BloodHoundError("HTTP 404: resource not found", 404)


@pytest.fixture
def layer(configured_home, monkeypatch):
    """Stand-ins for the tool store and BloodHound; `run(collections, ...)` fakes one playbook run."""
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.service import ServiceContext

    sent, runs = [], []
    monkeypatch.setattr(bloodhound_collect, "content_store", lambda ctx: _Store())
    monkeypatch.setattr(bloodhound, "client", lambda ctx, use, **_: _EmptyGraph())
    monkeypatch.setattr(bloodhound, "upload", lambda ctx, data, name: sent.append((data, name)) or
                        {"job_id": 7, "bytes": len(data)})  # fmt: skip
    ctx = ServiceContext.from_env()

    def run(collections: dict[str, bytes | None], *, status="successful", unexpected=(), said=None):
        def recorded(c, selection, playbook, hosts, actor, extra, inputs=None):
            runs.append({"playbook": playbook, "hosts": [h.name for h in hosts], "extra": extra, "inputs": inputs})
            run_id = f"20261116T00000{len(runs)}Z-0000abcd"
            outputs = {}
            asked = {h.name for h in hosts}
            for name, data in ((n, d) for n, d in collections.items() if n in asked):
                answer = {"exit_code": 0, "zips": 1 if data else 0, "zip_bytes": len(data or b""), "said": said or []}
                outputs[name] = {"run": {"stdout": json.dumps(answer)}, "fetch": {"failed": data is None}}
                if data is not None:
                    folder = c.home.runs_dir / run_id / "collected" / name
                    folder.mkdir(parents=True, exist_ok=True)
                    (folder / "collection.zip").write_bytes(data)
            results = tuple(HostResult(n, "ok") for n in collections if n in asked)
            return RunOutcome(run_id, playbook, status, 0, results, tuple(unexpected), outputs), None

        monkeypatch.setattr(bloodhound_collect, "_recorded_run", recorded)
        summary, warning, rows, ingested = bloodhound_collect.scan_bloodhound(ctx, None, _hosts(*collections), "tester")
        return {r["host"]: r for r in rows}, warning, ingested

    return run, sent, runs, ctx


class TestLayer:
    def test_a_domain_is_collected_once_through_one_host_chosen_before_the_run(self, layer):
        run, sent, runs, ctx = layer
        rows, warning, ingested = run({"dc1": _collection("corp.example"), "dc2": _collection("corp.example")})
        assert rows["dc1"]["status"] == "scanned" and "upload job 7" in rows["dc1"]["detail"]
        assert "5 objects" in rows["dc1"]["detail"]
        assert rows["dc2"]["status"] == "not_run" and "collected through another host" in rows["dc2"]["detail"]
        assert [r["hosts"] for r in runs] == [["dc1"]], "only one host per domain runs SharpHound"
        uploaded = zipfile.ZipFile(io.BytesIO(sent[0][0]))
        assert "posture_users.json" in uploaded.namelist(), "BloodHound gets the rebuilt zip, not the host's"
        assert [name for _, name in sent] == ["posture-corp.example.zip"] and ingested == {} and warning is None
        assert runs[0]["playbook"] == "collect_bloodhound.yml"
        assert runs[0]["inputs"] == {"SharpHound.exe": b"MZ-stand-in", "SharpHound.exe.config": b"<configuration/>"}
        assert not (ctx.home.runs_dir / "20261116T000001Z-0000abcd" / "collected").exists(), "collections are removed"

    def test_a_collection_bloodhound_holds_under_another_sid_is_not_uploaded(self, layer, monkeypatch):
        run, sent, _, _ = layer

        class _Held(_EmptyGraph):
            def request(self, method, path, body=None, **_):
                if body["query"].startswith("MATCH (d:Domain)"):
                    held = {"objectId": "S-1-5-21-7-7-7", "properties": {"name": "CORP.EXAMPLE"}}
                    return {"data": {"nodes": {"1": held}, "edges": []}}
                return super().request(method, path, body)

        monkeypatch.setattr(bloodhound, "client", lambda ctx, use, **_: _Held())
        rows, _, _ = run({"dc1": _collection("corp.example")})
        assert rows["dc1"]["status"] == "failed" and "not the one BloodHound holds" in rows["dc1"]["detail"]
        assert sent == []

    def test_when_the_chosen_host_gives_nothing_the_next_one_tries(self, layer):
        run, sent, runs, _ = layer
        rows, _, _ = run({"app01": None, "dc01": _collection("corp.example")})
        assert [r["hosts"] for r in runs] == [["app01"], ["dc01"]]
        assert rows["app01"]["status"] == "failed" and rows["dc01"]["status"] == "scanned" and len(sent) == 1

    def test_at_most_three_hosts_try(self, layer):
        run, sent, runs, _ = layer
        rows, _, _ = run({f"h{n}": None for n in range(5)})
        assert len(runs) == 3 and sent == []
        assert rows["h3"]["status"] == "not_run" and "no further host is tried after 3 attempts" in rows["h3"]["detail"]

    @pytest.mark.parametrize("collection", [
        _collection("other.example"),
        _collection("corp.example", "x.example"),
        _collection("corp.example", users=[{"ObjectIdentifier": "S-1-5-21-9-9-9-1105", "Properties": {}}]),
        _zip({"users.json": b"{}"}),
        b"PK\x03\x04 broken",
    ])  # fmt: skip
    def test_a_collection_that_is_not_exactly_the_host_s_domain_is_not_uploaded(self, layer, collection):
        run, sent, _, _ = layer
        rows, _, _ = run({"dc1": collection})
        assert rows["dc1"]["status"] == "failed" and "not uploaded" in rows["dc1"]["detail"] and sent == []

    def test_no_collection_says_why(self, layer):
        run, sent, _, _ = layer
        rows, _, _ = run({"dc1": None}, said=["Error: unable to connect to LDAP"])
        assert rows["dc1"]["status"] == "failed" and "unable to connect to LDAP" in rows["dc1"]["detail"] and sent == []

    def test_a_collector_endpoint_protection_blocks_is_named_with_the_way_out(self, layer, monkeypatch):
        run, sent, _, _ = layer
        rows, _, _ = run({"dc1": None})
        outputs = {"run": {"stdout": json.dumps({"blocked": "Program 'SharpHound.exe' failed to run: Operation did not "
                                                            "complete successfully because the file contains a virus or "
                                                            "potentially unwanted software", "zips": 0})}}  # fmt: skip
        reason = bloodhound_collect._why_not(outputs)
        assert reason.startswith("SharpHound could not start") and "bloodhound.collection_dir" in reason

    def test_the_collection_folder_reaches_the_playbook(self, layer, configured_home):
        import yaml

        config_file = configured_home / "config" / "posture.yaml"
        document = yaml.safe_load(config_file.read_text())
        document["bloodhound"] = {"collection_dir": "C:\\ProgramData\\posture-bh"}
        config_file.write_text(yaml.safe_dump(document))
        run, _, runs, _ = layer
        run({"dc1": _collection("corp.example")})
        assert runs[-1]["extra"]["posture_collection_dir"] == "C:\\ProgramData\\posture-bh"

    def test_a_later_round_that_fails_keeps_the_earlier_rounds_rows(self, layer, monkeypatch):
        run, _, _, _ = layer
        original, calls = bloodhound_collect._round, []

        def second_fails(*args, **kwargs):
            calls.append(1)
            if len(calls) == 2:
                raise OSError("the ledger could not be written")
            return original(*args, **kwargs)

        monkeypatch.setattr(bloodhound_collect, "_round", second_fails)
        rows, warning, _ = run({"h1": None, "h2": _collection("corp.example"), "h3": _collection("corp.example")})
        assert rows["h1"]["status"] == "failed" and "no collection" in rows["h1"]["detail"]
        assert rows["h3"]["status"] == "not_run" and "a later collection round failed" in rows["h3"]["detail"]
        assert rows["h2"]["status"] == "failed" and "run failed: OSError" in rows["h2"]["detail"]
        assert "later BloodHound round failed" in warning

    def test_a_run_outside_the_selection_uses_nothing(self, layer):
        run, sent, _, _ = layer
        rows, warning, _ = run({"dc1": _collection("corp.example")}, status="scope_violation", unexpected=("evil",))
        assert "outside the selection" in warning and sent == []

    def test_hosts_left_after_a_run_outside_the_selection_say_why_they_were_not_tried(self, layer):
        run, _, runs, _ = layer
        rows, _, _ = run({"dc1": None, "dc2": _collection("corp.example")}, status="scope_violation",
                         unexpected=("evil",))  # fmt: skip
        assert len(runs) == 1 and rows["dc2"]["status"] == "not_run"
        assert "stopped after the previous run's warning" in rows["dc2"]["detail"]

    def test_an_upload_failure_is_reported_on_the_host(self, layer, monkeypatch):
        run, _, _, _ = layer

        def refuse(ctx, data, name):
            raise bloodhound.BloodHoundError("BloodHound POST /api/v2/file-upload/start: HTTP 403: forbidden")

        monkeypatch.setattr(bloodhound, "upload", refuse)
        rows, _, _ = run({"dc1": _collection("corp.example")})
        assert rows["dc1"]["status"] == "failed" and "collected, not uploaded" in rows["dc1"]["detail"]


class TestNothingIsRun:
    def _forbid_runs(self, monkeypatch):
        monkeypatch.setattr(bloodhound_collect, "_recorded_run", lambda *a, **k: pytest.fail("no host is contacted"))

    def test_without_posture_ad_domain(self, configured_home, monkeypatch):
        from src.posture.service import ServiceContext

        self._forbid_runs(monkeypatch)
        _, _, rows, _ = bloodhound_collect.scan_bloodhound(
            ServiceContext.from_env(), None, _hosts("ws1", domain=None), "t"
        )
        assert rows[0]["status"] == "not_run" and "posture_ad_domain" in rows[0]["detail"]

    def test_without_an_upload_token_nothing_is_collected(self, configured_home, monkeypatch):
        from src.posture.service import ServiceContext

        self._forbid_runs(monkeypatch)

        def no_token(ctx, use):
            raise bloodhound.BloodHoundError("no upload token configured (posture.yaml bloodhound.upload_token_file)")

        monkeypatch.setattr(bloodhound, "client", no_token)
        _, _, rows, _ = bloodhound_collect.scan_bloodhound(ServiceContext.from_env(), None, _hosts("dc1"), "t")
        assert rows[0]["status"] == "not_run" and "no upload token" in rows[0]["detail"]

    def test_a_read_token_of_the_wrong_role_is_found_before_any_host_is_contacted(self, configured_home,
                                                                                  monkeypatch):  # fmt: skip
        from src.posture.service import ServiceContext

        self._forbid_runs(monkeypatch)
        asked = []

        def tokens(ctx, use):
            asked.append(use)
            if use == "read":
                raise bloodhound.BloodHoundError("the read token's user has Administrator: posture uses a "
                                                 "Read-Only user only (not used)")  # fmt: skip
            return object()

        monkeypatch.setattr(bloodhound, "client", tokens)
        _, _, rows, _ = bloodhound_collect.scan_bloodhound(ServiceContext.from_env(), None, _hosts("dc1"), "t")
        assert asked == ["upload", "read"]
        assert rows[0]["status"] == "not_run" and "read token" in rows[0]["detail"]

    def test_a_pack_without_the_collector_runs_nothing(self, configured_home, monkeypatch):
        from src.posture.service import ServiceContext

        self._forbid_runs(monkeypatch)
        monkeypatch.setattr(bloodhound_collect, "content_store", lambda ctx: _Store(_zip({"other.exe": b"x"})))
        monkeypatch.setattr(bloodhound, "client", lambda ctx, use: object())
        _, _, rows, _ = bloodhound_collect.scan_bloodhound(ServiceContext.from_env(), None, _hosts("dc1"), "t")
        assert rows[0]["status"] == "not_run"


def test_collector_files_refuses_an_oversized_member(monkeypatch):
    monkeypatch.setattr(bloodhound_collect, "MAX_COLLECTOR_BYTES", 4)
    with pytest.raises(PostureError, match="larger than posture pushes"):
        bloodhound_collect.collector_files(PACK)


# ── the upload itself (BloodHound's file-upload job: start, post, end) ─────────────────────────
class _Api:
    def __init__(self, job=3, fail_post=False):
        self.calls, self.job, self.fail_post = [], job, fail_post

    def request(self, method, path, body=None, *, raw=None, content_type="application/json", headers=None):
        self.calls.append((method, path, content_type, (headers or {}).get("X-File-Upload-Name")))
        if path.endswith("/start"):
            return {"data": {"id": self.job}}
        if self.fail_post and not path.endswith("/end"):
            raise bloodhound.BloodHoundError("HTTP 400: bad file")
        return None


def test_upload_starts_posts_and_ends_a_job(monkeypatch):
    api = _Api()
    monkeypatch.setattr(bloodhound, "client", lambda ctx, use: api)
    assert bloodhound.upload(None, _collection("corp.example"), "posture-corp.example.zip")["job_id"] == 3
    assert [c[1] for c in api.calls] == [
        "/api/v2/file-upload/start",
        "/api/v2/file-upload/3",
        "/api/v2/file-upload/3/end",
    ]
    assert api.calls[1][2:] == ("application/zip", "posture-corp.example.zip")


def test_a_failed_post_still_ends_the_job(monkeypatch):
    api = _Api(fail_post=True)
    monkeypatch.setattr(bloodhound, "client", lambda ctx, use: api)
    with pytest.raises(bloodhound.BloodHoundError, match="bad file"):
        bloodhound.upload(None, _collection("corp.example"), "x.zip")
    assert api.calls[-1][1] == "/api/v2/file-upload/3/end"


@pytest.mark.parametrize(("data", "job", "message"), [
    (b"not a zip", 3, "not a zip"), (None, None, "no upload job"),
])  # fmt: skip
def test_what_upload_refuses(monkeypatch, data, job, message):
    monkeypatch.setattr(bloodhound, "client", lambda ctx, use: _Api(job=job))
    with pytest.raises(bloodhound.BloodHoundError, match=message):
        bloodhound.upload(None, data if data is not None else _collection("corp.example"), "x.zip")


def test_an_oversized_collection_is_not_sent(monkeypatch):
    monkeypatch.setattr(bloodhound, "MAX_UPLOAD_BYTES", 8)
    monkeypatch.setattr(bloodhound, "client", lambda ctx, use: pytest.fail("nothing is sent"))
    with pytest.raises(bloodhound.BloodHoundError, match="larger than"):
        bloodhound.upload(None, _collection("corp.example"), "x.zip")


def test_a_broken_connection_during_the_post_still_ends_the_job(monkeypatch):
    import http.client

    class _Broken(_Api):
        def request(self, method, path, body=None, **kwargs):
            if path == "/api/v2/file-upload/3":
                self.calls.append((method, path, None, None))
                raise http.client.IncompleteRead(b"")
            return super().request(method, path, body, **kwargs)

    api = _Broken()
    monkeypatch.setattr(bloodhound, "client", lambda ctx, use: api)
    with pytest.raises(http.client.IncompleteRead):
        bloodhound.upload(None, _collection("corp.example"), "x.zip")
    assert api.calls[-1][1] == "/api/v2/file-upload/3/end"


@pytest.mark.parametrize("answer", [[], {"data": []}, {"data": "x"}, "x", None])
def test_an_upload_start_answer_of_another_shape_is_an_error_not_a_crash(monkeypatch, answer):
    class _Odd(_Api):
        def request(self, method, path, body=None, **_):
            return answer

    monkeypatch.setattr(bloodhound, "client", lambda ctx, use: _Odd())
    with pytest.raises(bloodhound.BloodHoundError, match="no upload job"):
        bloodhound.upload(None, _collection("corp.example"), "x.zip")


def test_anything_unexpected_while_checking_is_that_host_s_failed_row(monkeypatch):
    def boom(data, domain):
        raise RecursionError("deep")

    monkeypatch.setattr(bloodhound_collect, "check_isolated", boom)
    host = _hosts("dc1")[0]
    row = bloodhound_collect._upload_one(None, host, b"PK", "2.6.0")
    assert row["status"] == "failed" and "unexpected RecursionError" in row["detail"]


@pytest.mark.parametrize("said", [5, True, {"x": 1}, "text"])
def test_whatever_a_host_says_is_read_as_text_never_a_crash(said):
    outputs = {"run": {"stdout": json.dumps({"said": said, "zips": 0, "exit_code": 1})}, "fetch": {"failed": True}}
    assert "SharpHound wrote 0 zips" in bloodhound_collect._why_not(outputs)


def test_host_output_nested_deeper_than_the_parser_goes_is_no_answer():
    outputs = {"run": {"stdout": "[" * 40_000, "stderr": "no collector"}}
    assert bloodhound_collect._why_not(outputs) == "no collector"


def test_anything_unexpected_in_a_host_s_output_is_that_host_s_row(monkeypatch, tmp_path):
    def boom(outputs):
        raise KeyError("x")

    monkeypatch.setattr(bloodhound_collect, "_why_not", boom)
    host = _hosts("dc1")[0]
    row = bloodhound_collect._host_row(None, host, {"fetch": {"failed": True}}, tmp_path, "2.17.1")
    assert row["status"] == "failed" and "unexpected KeyError" in row["detail"]

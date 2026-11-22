"""P3: the `config` layer, OpenSCAP benchmark verdicts (src/posture/benchmark.py,
src/posture/scanners/benchmark.py, collect_openscap.yml). Progress lines and rule metadata
below follow the shape `oscap` 1.3 and SCAP Security Guide content for Rocky 9 produced live
(2026-11-14): 295 selected rules, 6 failing as root, 8 without root."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
import yaml

from src.posture import benchmark as layer
from src.posture.scanners import benchmark

PROFILE = "xccdf_org.ssgproject.content_profile_cis_server_l1"
DS_PATH = "/usr/share/xml/scap/ssg/content/ssg-rl9-ds.xml"
RULE = benchmark.RULE_PREFIX
DATASTREAM = f"""<?xml version="1.0" encoding="UTF-8"?>
<ds:data-stream-collection xmlns:ds="http://scap.nist.gov/schema/scap/source/1.2">
 <ds:component id="c">
  <x:Benchmark xmlns:x="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.ssgproject.content_benchmark_RHEL-9">
   <x:Rule id="{RULE}package_telnet-server_removed" severity="high">
    <x:title>Uninstall telnet-server Package</x:title>
    <x:reference href="https://www.cisecurity.org/benchmark/red_hat_linux/">2.1.15, enable_authselect</x:reference>
    <x:reference href="http://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r4.pdf">CM-7(a), AC-7 (a),
     CM-6.1(iv), ignore me please</x:reference>
    <x:reference href="https://www.iso.org/standard/54534.html">A.12.1.2</x:reference>
   </x:Rule>
   <x:Rule id="{RULE}accounts_umask_etc_bashrc" severity="medium">
    <x:title>Ensure the Default Bash Umask is Set Correctly</x:title>
   </x:Rule>
   <x:Rule id="{RULE}root_path_all_dirs" severity="bogus"><x:title>All Root PATH Entries Are Directories</x:title></x:Rule>
   <x:Rule id="not_an_ssg_rule"><x:title>ignored</x:title></x:Rule>
  </x:Benchmark>
 </ds:component>
</ds:data-stream-collection>
"""
SHA = hashlib.sha256(DATASTREAM.encode()).hexdigest()
PROGRESS = "\n".join(
    [
        f"{RULE}package_telnet-server_removed:fail",
        f"{RULE}accounts_umask_etc_bashrc:fail",
        f"{RULE}root_path_all_dirs:pass",
        f"{RULE}package_aide_installed:notapplicable",
    ]
)


class TestParse:
    def test_progress_lines(self):
        verdicts, other = benchmark.parse_progress(PROGRESS + f"\nnoise\n{RULE}x:bogusresult\n{RULE}Bad:fail\n\n")
        assert verdicts["package_telnet-server_removed"] == "fail" and len(verdicts) == 4
        assert other == 3, "anything that is not a known verdict is counted, never taken"

    def test_a_rule_listed_twice_keeps_the_worse_result_and_counts_as_stray(self):
        verdicts, other = benchmark.parse_progress(f"{RULE}a_rule:fail\n{RULE}a_rule:pass\n{RULE}b_rule:pass")
        assert verdicts == {"a_rule": "fail", "b_rule": "pass"} and other == 1

    def test_datastream_index(self, tmp_path):
        path = tmp_path / "ds.xml"
        path.write_text(DATASTREAM)
        index = benchmark.index_datastream(path)
        assert sorted(index) == ["accounts_umask_etc_bashrc", "package_telnet-server_removed", "root_path_all_dirs"]
        telnet = index["package_telnet-server_removed"]
        assert telnet["severity"] == "high" and telnet["title"] == "Uninstall telnet-server Package"
        assert telnet["refs"] == ["CIS 2.1.15", "NIST 800-53 CM-7(a)", "NIST 800-53 AC-7(a)", "NIST 800-53 CM-6.1(iv)"]
        assert index["root_path_all_dirs"]["severity"] == "unknown", "only known severities"

    @pytest.mark.parametrize(
        ("content", "message"),
        [
            ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>', "DTD"),
            ("<not xml", "not XML"),
            ('<x xmlns="http://checklists.nist.gov/xccdf/1.2"><Rule id="nope"/></x>', "no SCAP Security Guide rules"),
        ],
    )
    def test_unusable_datastreams_are_refused(self, tmp_path, content, message):
        path = tmp_path / "ds.xml"
        path.write_text(content)
        with pytest.raises(benchmark.BenchmarkError, match=message):
            benchmark.index_datastream(path)

    @pytest.mark.parametrize("encoding", ["utf-16", "utf-32"])
    def test_a_dtd_hidden_by_another_encoding_is_refused(self, tmp_path, encoding):
        hidden = f'<?xml version="1.0" encoding="{encoding}"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>'
        path = tmp_path / "ds.xml"
        path.write_bytes(hidden.encode(encoding))
        with pytest.raises(benchmark.BenchmarkError, match="not UTF-8"):
            benchmark.index_datastream(path)

    def test_a_declared_single_byte_encoding_is_refused(self, tmp_path):
        path = tmp_path / "ds.xml"
        path.write_bytes(b'<?xml version="1.0" encoding="cp037"?>' + "<x/>".encode("cp037"))
        with pytest.raises(benchmark.BenchmarkError, match="not UTF-8"):
            benchmark.index_datastream(path)

    def test_oversized_datastream_is_refused_before_reading(self, tmp_path, monkeypatch):
        path = tmp_path / "ds.xml"
        path.write_text(DATASTREAM)
        monkeypatch.setattr(benchmark, "MAX_DATASTREAM_BYTES", 100)
        with pytest.raises(benchmark.BenchmarkError, match="larger than"):
            benchmark.index_datastream(path)

    def test_findings_only_for_failures_with_fallback_metadata(self):
        found = benchmark.findings({"a_rule": "fail", "b_rule": "pass"}, {}, "h1", "cis_server_l1", "low")
        assert [(f["rule"]["id"], f["rule"]["severity"], f["confidence"]) for f in found] == [
            ("a_rule", "unknown", "low")
        ]
        assert found[0]["rule"]["name"] == "a_rule", "the free-text title stays in `title` (untrusted)"


def _out(stdout: str = "", rc: int | None = 0, msg: str = "", stderr: str = "", truncated: bool = False) -> dict:
    return {"stdout": stdout, "stderr": stderr, "msg": msg, "rc": rc, "truncated": truncated}


def _outputs(uid: str = "uid=1001", sudo_rc: int | None = 1, **override) -> dict:
    found = {
        "datastream": _out(msg=f"{DS_PATH} {SHA} {len(DATASTREAM)}"),
        "uid": _out(msg=uid),
        "profiles": _out(f"{PROFILE}:CIS Level 1 - Server"),
        "profile": _out(msg=PROFILE),
        "evaluate": _out(PROGRESS, rc=2),
    }
    if sudo_rc is not None:
        found["sudo"] = _out(rc=sudo_rc)
    return {**found, **override}


class TestOrchestrator:
    """scan_benchmark with a stand-in run (outputs and fetched files as the runner leaves them)."""

    def _hosts(self, *names):
        from src.posture.inventory.models import Host

        return tuple(
            Host(
                name=n,
                host_id=n,
                fqdn=None,
                addresses=("192.0.2.1",),
                groups=(),
                asset_class="unknown",
                connection=None,
            )
            for n in names
        )

    def _run(self, monkeypatch, outputs: dict, fetched: tuple[str, ...] = (), unexpected=(), run: int = 1):
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        run_id = f"20261114T00000{run}Z-0000abcd"
        seen = {}

        def fake_run(context, selection, playbook, hosts, actor, extravars, inputs=None):
            assert playbook == "collect_openscap.yml" and not inputs, "content is sent only to hosts without it"
            seen.update(extravars)
            for name in fetched:
                folder = context.home.runs_dir / run_id / "collected" / name
                folder.mkdir(parents=True, exist_ok=True)
                (folder / "datastream.xml").write_text(DATASTREAM)
            results = tuple(HostResult(n, "ok") for n in outputs)
            return RunOutcome(run_id, playbook, "successful", 0, results, unexpected, outputs), None

        monkeypatch.setattr(layer, "_recorded_run", fake_run)
        summary, warning, rows, ingested = layer.scan_benchmark(ctx, None, self._hosts(*outputs), "tester")
        assert not (ctx.home.runs_dir / run_id / "collected").exists(), "fetched content is removed"
        return ctx, {r["host"]: r for r in rows}, ingested, warning, seen

    def test_unprivileged_verdicts_are_low_confidence_and_partial(self, configured_home, monkeypatch):
        ctx, rows, ingested, _, seen = self._run(monkeypatch, {"h1": _outputs()}, fetched=("h1",))
        assert all(k.startswith("posture_collect") for k in seen), "the runner passes only posture_collect* inputs"
        assert (
            seen["posture_collect_oscap_known"] == []
            and seen["posture_collect_oscap_profiles"][0] == "cis_level2_server"
        )
        row = rows["h1"]
        assert row["status"] == "partial" and row["findings"] == {"config": 2}
        assert f"NOPASSWD: /usr/bin/oscap xccdf eval --progress --profile {PROFILE} {DS_PATH}" in row["detail"]
        assert ingested["openscap"]["counts"]["new"] == 2
        assert (layer.index_dir(ctx) / f"{SHA}-v{layer.INDEX_VERSION}.json").is_file(), "indexed once, by checksum"

    def test_root_via_exact_sudo_rule_is_complete_and_retires(self, configured_home, monkeypatch):
        from src.posture.findings.store import Filters, FindingsStore

        ctx, rows, _, _, _ = self._run(monkeypatch, {"h1": _outputs(sudo_rc=0)}, fetched=("h1",))
        assert rows["h1"]["status"] == "scanned" and "NOPASSWD" not in rows["h1"]["detail"]
        progress = PROGRESS.replace("accounts_umask_etc_bashrc:fail", "accounts_umask_etc_bashrc:pass")
        _, rows, ingested, _, seen = self._run(
            monkeypatch, {"h1": _outputs(uid="uid=0", sudo_rc=None, evaluate=_out(progress, rc=2))}, run=2
        )
        assert seen["posture_collect_oscap_known"] == [SHA], "known content is not fetched again"
        assert rows["h1"]["status"] == "scanned" and ingested["openscap"]["counts"]["fixed"] == 1
        open_ = FindingsStore(ctx.home.findings_db).query("default", Filters(hosts=("h1",), layers=("config",)))
        (finding,) = open_["findings"]
        assert finding["rule"]["severity"] == "high" and "CIS 2.1.15" in finding["posture"]["control_refs"]

    def test_unjudged_rules_or_truncated_output_make_it_partial(self, configured_home, monkeypatch):
        progress = PROGRESS.replace("root_path_all_dirs:pass", "root_path_all_dirs:error")
        _, rows, _, _, _ = self._run(
            monkeypatch,
            {
                "unjudged": _outputs(sudo_rc=0, evaluate=_out(progress, rc=2)),
                "truncated": _outputs(sudo_rc=0, evaluate=_out(PROGRESS, rc=2, truncated=True)),
            },
            fetched=("unjudged",),
        )
        assert (
            rows["unjudged"]["status"] == "partial" and "not judged: root_path_all_dirs" in rows["unjudged"]["detail"]
        )
        assert rows["truncated"]["status"] == "partial"

    @pytest.mark.parametrize(
        ("override", "status", "detail"),
        [
            ({"datastream": _out(msg=" - 0")}, "not_run", "no SCAP Security Guide content"),
            ({"datastream": _out(msg="/etc/shadow abc 1")}, "not_run", "no SCAP Security Guide content"),
            ({"profile": None}, "not_run", "no OpenSCAP scanner"),
            ({"profile": _out(msg="")}, "not_run", "offers none of benchmarks.profiles"),
            ({"evaluate": _out("", rc=1, stderr="x\nroot ALL=(ALL) ALL")}, "failed", "oscap exited 1: an error"),
            ({"evaluate": _out("", rc=124)}, "failed", "oscap exited 124: timed out"),
            ({"datastream": _out(msg=f"{DS_PATH}/../../../etc/x {SHA} 1")}, "not_run", "no SCAP Security Guide"),
            ({"datastream": _out(msg=f"{DS_PATH}\nscan\tALL=(ALL)\tALL {SHA} 1")}, "not_run", "no SCAP Security"),
            ({"evaluate": _out("garbage\n", rc=0)}, "failed", "no verdicts"),
        ],
    )
    def test_hosts_that_cannot_be_evaluated_claim_nothing(self, configured_home, monkeypatch, override, status, detail):
        outputs = {k: v for k, v in {**_outputs(sudo_rc=0), **override}.items() if v is not None}
        _, rows, ingested, _, _ = self._run(monkeypatch, {"h1": outputs})
        assert rows["h1"]["status"] == status and detail in rows["h1"]["detail"] and ingested == {}
        assert "ALL=(ALL)" not in rows["h1"]["detail"], "host output is never echoed"

    def test_content_that_does_not_match_its_checksum_is_not_indexed(self, configured_home, monkeypatch):
        bad = _outputs(sudo_rc=0, datastream=_out(msg=f"{DS_PATH} {'0' * 64} 10"))
        ctx, rows, ingested, _, _ = self._run(monkeypatch, {"h1": bad}, fetched=("h1",))
        assert "does not match the checksum" in rows["h1"]["detail"] and not list(layer.index_dir(ctx).glob("*"))
        assert ingested["openscap"]["counts"]["new"] == 2, "verdicts stand; titles unknown"

    def test_sudo_that_wants_a_password_falls_back_to_unprivileged(self, configured_home, monkeypatch):
        outputs = _outputs(
            sudo_rc=0,
            evaluate=_out("", rc=1, stderr="sudo: a password is required"),
            evaluate_unprivileged=_out(PROGRESS, rc=2),
        )
        _, rows, ingested, _, _ = self._run(monkeypatch, {"h1": outputs})
        assert rows["h1"]["status"] == "partial" and "run without root" in rows["h1"]["detail"]
        assert ingested["openscap"]["counts"]["new"] == 2

    def test_a_complete_run_under_another_profile_retires_what_it_does_not_evaluate(self, configured_home, monkeypatch):
        from src.posture.findings.store import Filters, FindingsStore

        ctx, *_ = self._run(monkeypatch, {"h1": _outputs(sudo_rc=0)}, fetched=("h1",))
        other = "xccdf_org.ssgproject.content_profile_standard"
        progress = f"{RULE}package_telnet-server_removed:fail"
        _, _, ingested, _, _ = self._run(
            monkeypatch, {"h1": _outputs(sudo_rc=0, profile=_out(msg=other), evaluate=_out(progress, rc=2))}, run=2
        )
        assert ingested["openscap"]["counts"]["fixed"] == 1
        (finding,) = FindingsStore(ctx.home.findings_db).query("default", Filters(hosts=("h1",)))["findings"]
        assert finding["rule"]["ruleset"] == "standard" and finding["posture"]["conflict"] is False

    def test_an_index_that_cannot_be_cached_is_still_used(self, configured_home, monkeypatch):
        def broken(*_a, **_k):
            raise OSError("disk full")

        monkeypatch.setattr(layer, "atomic_write", broken)
        _, rows, ingested, _, _ = self._run(monkeypatch, {"h1": _outputs(sudo_rc=0)}, fetched=("h1",))
        assert "not cached (OSError)" in rows["h1"]["detail"] and ingested["openscap"]["counts"]["new"] == 2

    def test_a_run_that_left_its_selection_is_not_used(self, configured_home, monkeypatch):
        _, rows, ingested, warning, _ = self._run(monkeypatch, {"h1": _outputs()}, unexpected=("intruder",))
        assert "outside the selection" in warning and ingested == {} and rows == {}


def _flat(tasks: list) -> list:
    """Every task of a play, the ones inside blocks (and their `always`) included."""
    out = []
    for task in tasks:
        out.append(task)
        out += _flat(task.get("block", [])) + _flat(task.get("always", []))
    return out


def test_the_playbook_writes_only_a_copy_it_removes_and_uses_only_the_exact_sudo_command():
    from src.posture.executors.runner import BUILTIN_PLAYBOOKS, PLAYBOOK_DIR

    text = (PLAYBOOK_DIR / "collect_openscap.yml").read_text()
    play = yaml.safe_load(text)[0]
    tasks = {t["name"]: t for t in _flat(play["tasks"])}
    modules = {key for task in tasks.values() for key in task if key.startswith("ansible.")}
    assert "collect_openscap.yml" in BUILTIN_PLAYBOOKS and "import_tasks: scope_pin.yml" in text
    assert modules == {
        "ansible.builtin.setup", "ansible.builtin.set_fact", "ansible.builtin.stat", "ansible.builtin.debug",
        "ansible.builtin.command", "ansible.builtin.fetch", "ansible.builtin.tempfile", "ansible.builtin.copy",
        "ansible.builtin.file", "ansible.builtin.find",
    }  # fmt: skip
    assert "become" not in yaml.safe_dump(play).replace("never privilege", "") and "--results" not in text
    # the one thing written: posture's copy, in a private temporary folder, removed whatever happens
    outer = tasks["Evaluate, with posture's content sent when the host has none"]
    (cleanup,) = outer["always"]
    assert cleanup["ansible.builtin.file"] == {"path": "{{ posture_sent_dir.path }}", "state": "absent"}
    assert tasks["Private temporary directory"]["ansible.builtin.tempfile"]["prefix"] == "posture-benchmark."
    assert tasks["Copy posture's datastream"]["ansible.builtin.copy"]["src"].startswith("{{ posture_run_dir }}/inputs/")
    assert "posture_on_host | length) == 0" in outer["vars"]["posture_send"], "sent only when the host has none"
    evaluate = tasks["Evaluate"]
    argv = {n: t["ansible.builtin.command"]["argv"] for n, t in tasks.items() if "ansible.builtin.command" in t}
    oscap = evaluate["vars"]["posture_oscap_argv"]
    assert oscap[:5] == ["/usr/bin/oscap", "xccdf", "eval", "--progress", "--profile"] and len(oscap) == 7
    # the command sudo is asked about is exactly the one run under sudo
    assert argv["collect: sudo"] == "{{ ['sudo', '-n', '-l'] + posture_oscap_argv }}"
    assert argv["collect: evaluate"].endswith(
        "(['sudo', '-n'] if (posture_sudo.rc | default(1)) == 0 else []) + posture_oscap_argv }}"
    )
    assert "sudo" not in argv["collect: evaluate_unprivileged"]
    # the datastream path is checked before anything uses it, by the controller's own pattern
    import re

    pattern = evaluate["vars"]["posture_ds_pattern"].strip()
    assert evaluate["when"][0] == "posture_datastream.msg.split(' ')[0] is match(posture_ds_pattern)"
    for path in (DS_PATH, "/var/lib/crowdsentinel-ssg/ssg-ubuntu2404-ds.xml",
                 "/tmp/posture-benchmark.k2j_9x/ssg-ubuntu2404-ds.xml", "/tmp/../etc/posture-benchmark.x/ssg-a-ds.xml",
                 "/etc/ssg-a-ds.xml", f"{DS_PATH}/../x-ds.xml"):  # fmt: skip
        assert bool(re.fullmatch(pattern.strip("^$"), path)) == bool(layer.DATASTREAM_PATH.fullmatch(path)), path
    assert not layer.DATASTREAM_PATH.fullmatch("/tmp/../etc/posture-benchmark.x/ssg-a-ds.xml")
    # YAML block and plain scalars keep a backslash literally, so a regex escape there never matches (seen live)
    assert chr(92) not in text


def test_runner_keeps_falsy_native_values():
    from src.posture.executors.runner import _output

    assert _output({"msg": 0})["msg"] == "0" and _output({})["msg"] == ""


def test_profiles_config_is_validated():
    from pydantic import ValidationError

    from src.posture.config.models import BenchmarkConfig

    assert BenchmarkConfig().profiles[:2] == ("cis_level2_server", "cis"), "CIS Level 2 Server in both spellings"
    for bad in (("CIS",), ("x" * 51,), ("a b",), ()):
        with pytest.raises(ValidationError):
            BenchmarkConfig(profiles=bad)


def test_scan_dispatches_the_config_layer(configured_home, monkeypatch):
    from src.posture import scanning
    from src.posture.service import ServiceContext

    called = {}

    def fake(context, selection, hosts, actor):
        called["hosts"] = [h.name for h in hosts]
        return {"run_id": "r"}, None, [{"host": "web01.corp.example", "layer": "config", "status": "scanned"}], {}

    monkeypatch.setattr(layer, "scan_benchmark", fake)
    monkeypatch.setattr(scanning, "_vulndb", lambda c: pytest.fail("the config layer needs no vulnerability data"))
    result = scanning.scan(ServiceContext.from_env(), "group:linux", "t", layers=("config",))
    assert result["layers"] == ["config"] and called["hosts"] == ["web01.corp.example"]


class TestContentSent:
    """A host without content is run once more with posture's pinned copy for exactly its platform."""

    SENT_PATH = "/tmp/posture-benchmark.ab12_cd/ssg-ubuntu2404-ds.xml"

    def _store(self, monkeypatch, members: dict[str, bytes] | None, error: str | None = None):
        from src.posture.errors import ToolStoreError

        class Store:
            def member_names(self, pack):
                if error:
                    raise ToolStoreError(error)
                return sorted(members or {})

            def member(self, pack, name):
                return members[name]

            def version(self, pack):
                return "0.1.82"

        monkeypatch.setattr(layer, "content_store", lambda ctx: Store())

    def _run(self, monkeypatch, first: dict, second: dict | None = None):
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.service import ServiceContext

        ctx, calls = ServiceContext.from_env(), []

        def fake_run(context, selection, playbook, hosts, actor, extravars, inputs=None):
            calls.append({"hosts": [h.name for h in hosts], "sent": extravars["posture_collect_oscap_sent"],
                          "known": list(extravars["posture_collect_oscap_known"]),
                          "inputs": {n: Path(f).read_bytes() for n, f in (inputs or {}).items()}})  # fmt: skip
            outputs = first if len(calls) == 1 else (second or {})
            results = tuple(HostResult(n, "ok") for n in outputs)
            return RunOutcome(
                f"20261122T00000{len(calls)}Z-0000abcd", playbook, "successful", 0, results, (), outputs
            ), None

        monkeypatch.setattr(layer, "_recorded_run", fake_run)
        hosts = TestOrchestrator()._hosts(*first)
        summary, warning, rows, ingested = layer.scan_benchmark(ctx, None, hosts, "tester")
        return ctx, calls, {r["host"]: r for r in rows}, ingested

    def _lacking(self, platform="Ubuntu|24|24.04"):
        return _outputs(uid="uid=0", sudo_rc=None, datastream=_out(msg=" - 0"), platform=_out(msg=platform))

    def test_the_exact_datastream_is_sent_indexed_from_its_bytes_and_evaluated(self, configured_home, monkeypatch):
        self._store(monkeypatch, {"ssg-ubuntu2404-ds.xml": DATASTREAM.encode(), "ssg-debian12-ds.xml": b"<other/>"})
        sent = _outputs(uid="uid=0", sudo_rc=None, datastream=_out(msg=f"{self.SENT_PATH} {SHA} {len(DATASTREAM)}"))
        ctx, calls, rows, ingested = self._run(monkeypatch, {"h1": self._lacking(), "h2": _outputs(uid="uid=0")},
                                               {"h1": sent})  # fmt: skip
        assert [c["hosts"] for c in calls] == [["h1", "h2"], ["h1"]], "only the host without content runs again"
        assert calls[0]["sent"] == [] and calls[1]["sent"] == ["ssg-ubuntu2404-ds.xml"]
        assert calls[1]["inputs"] == {"ssg-ubuntu2404-ds.xml": DATASTREAM.encode()} and SHA in calls[1]["known"]
        assert rows["h1"]["status"] == "scanned" and "sent for this scan and removed after" in rows["h1"]["detail"]
        assert ingested["openscap"]["counts"]["new"] == 4, "both hosts' failures, with titles from the index"

    def test_a_copy_that_is_not_the_one_sent_is_not_used(self, configured_home, monkeypatch):
        self._store(monkeypatch, {"ssg-ubuntu2404-ds.xml": DATASTREAM.encode()})
        changed = _outputs(uid="uid=0", sudo_rc=None, datastream=_out(msg=f"{self.SENT_PATH} {'0' * 64} 10"))
        _, _, rows, ingested = self._run(monkeypatch, {"h1": self._lacking()}, {"h1": changed})
        assert rows["h1"]["status"] == "failed" and "not the one posture sent" in rows["h1"]["detail"]
        assert ingested == {}

    @pytest.mark.parametrize(("members", "error", "why"), [
        ({"ssg-debian12-ds.xml": b"<x/>"}, None, "has no ssg-ubuntu2404-ds.xml"),
        (None, "ssg-content 0.1.82 is not installed (`posture tools install ssg-content`)", "posture tools install"),
    ])  # fmt: skip
    def test_without_a_matching_pinned_datastream_the_host_says_why_and_is_not_run_again(
        self, configured_home, monkeypatch, members, error, why
    ):
        self._store(monkeypatch, members, error)
        _, calls, rows, ingested = self._run(monkeypatch, {"h1": self._lacking()})
        assert len(calls) == 1 and rows["h1"]["status"] == "not_run" and why in rows["h1"]["detail"]

    def test_a_host_without_the_scanner_says_so_and_is_sent_nothing(self, configured_home, monkeypatch):
        self._store(monkeypatch, {"ssg-ubuntu2404-ds.xml": DATASTREAM.encode()})
        lacking = {**self._lacking(), "scanner": _out(msg="missing")}
        _, calls, rows, _ = self._run(monkeypatch, {"h1": lacking})
        assert len(calls) == 1 and rows["h1"]["status"] == "not_run" and "no OpenSCAP scanner" in rows["h1"]["detail"]

    def test_a_platform_posture_has_no_mapping_for_is_not_run_again(self, configured_home, monkeypatch):
        self._store(monkeypatch, {"ssg-ubuntu2404-ds.xml": DATASTREAM.encode()})
        _, calls, rows, _ = self._run(monkeypatch, {"h1": self._lacking("Gentoo|2|2.17")})
        assert len(calls) == 1 and rows["h1"]["status"] == "not_run"

    def test_the_names_follow_the_playbook_mapping_and_take_only_digits_from_the_host(self):
        assert layer.names("Ubuntu|24|24.04") == ["ssg-ubuntu2404-ds.xml"]
        assert layer.names("RedHat|9|9.4") == ["ssg-rhel9-ds.xml"] and layer.names("Debian|12|12.7") == [
            "ssg-debian12-ds.xml"
        ]
        assert layer.names("Ubuntu|24|24.04/../../x") == ["ssg-ubuntu2404-ds.xml"] and layer.names("") == []
        assert "posture onboard plan" in layer._sudoers(PROFILE, self.SENT_PATH)


def test_only_posture_own_stale_copies_are_removed():
    from src.posture.executors.runner import PLAYBOOK_DIR

    tasks = {
        t["name"]: t for t in _flat(yaml.safe_load((PLAYBOOK_DIR / "collect_openscap.yml").read_text())[0]["tasks"])
    }
    found = tasks["Copies of posture's content an earlier run could not remove (stopped by its time limit)"]
    assert (
        found["ansible.builtin.find"]["patterns"] == ["posture-benchmark.*"]
        and found["ansible.builtin.find"]["age"] == "2h"
    )
    removed = tasks["Remove them (only posture's own temporary folders, by name and age)"]
    assert "selectattr('uid', 'equalto'" in removed["loop"], "only the scan identity's own folders"


class TestSecondRunNotes:
    def test_a_host_whose_datastream_cannot_be_sent_says_why_even_when_others_were_sent(
        self, configured_home, monkeypatch
    ):
        sent = TestContentSent()
        sent._store(monkeypatch, {"ssg-ubuntu2404-ds.xml": DATASTREAM.encode()})
        ok = _outputs(uid="uid=0", sudo_rc=None, datastream=_out(msg=f"{sent.SENT_PATH} {SHA} {len(DATASTREAM)}"))
        _, calls, rows, _ = sent._run(
            monkeypatch, {"h1": sent._lacking(), "h2": sent._lacking("Debian|12|12.7")}, {"h1": ok}
        )
        assert [c["hosts"] for c in calls][1] == ["h1"] and "has no ssg-debian12-ds.xml" in rows["h2"]["detail"]
        assert "content sent in run" in rows["h1"]["detail"]

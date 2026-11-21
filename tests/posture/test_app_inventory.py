"""The full software inventory step of `posture scan --layer os_packages`: collection with the
pinned Syft, analysis per host (complete only as root), storage with the host's SBOMs and the
re-match. Synthetic inventories only."""

import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from src.posture import app_inventory, sboms
from src.posture.home import PostureHome
from src.posture.inventory.models import Host
from src.posture.scanners import applications
from src.posture.toolstore.store import ToolStoreError

PLAYBOOK = Path(__file__).resolve().parents[2] / "src" / "posture" / "ansible" / "playbooks" / "collect_inventory.yml"


def _host(name: str = "web1") -> Host:
    return Host(
        name=name, host_id=name, fqdn=None, addresses=("192.0.2.10",), groups=(), asset_class="unknown", connection=None
    )


def _inventory() -> bytes:
    def component(purl: str, path: str | None) -> dict:
        props = [{"name": "syft:location:0:path", "value": path}] if path else []
        return {"type": "library", "name": purl.split("/")[-1].split("@")[0], "purl": purl, "properties": props}

    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "operating-system", "name": "debian", "version": "12"},
        component("pkg:deb/debian/libdemo@1.0-1", "/var/lib/dpkg/status"),
        component("pkg:npm/demo-widgets@2.3.4", "/srv/app/package-lock.json"),
    ]}).encode()  # fmt: skip


def _collected(tmp_path: Path, status: str, inventory: bytes | None = _inventory()) -> app_inventory.Collected:
    folder = tmp_path / "collected" / "web1"
    folder.mkdir(parents=True)
    (folder / applications.STATUS_FILE).write_text(status)
    if inventory is not None:
        (folder / applications.INVENTORY_FILE).write_bytes(inventory)
    return app_inventory.Collected(tmp_path / "collected")


@pytest.fixture
def fake_match(monkeypatch):
    seen = {}

    def match(binaries, scanners, found, sbom, host_id, home):
        seen["sbom"] = json.loads(sbom.read_text())
        obs = {"host_id": host_id, "layer": applications.LAYER, "package": {"name": "demo-widgets", "version": "2.3.4",
               "path": found.paths("pkg:npm/demo-widgets@2.3.4")[0]}}  # fmt: skip
        return {tool: [obs] for tool in scanners}, []

    monkeypatch.setattr(app_inventory, "match", match)
    return seen


class TestAnalyseHost:
    def test_a_root_inventory_is_complete_and_only_non_os_components_are_matched(self, tmp_path, fake_match):
        result = app_inventory.analyse_host(_collected(tmp_path, "rc=0 uid=0 arch=x86_64"), {}, ("trivy", "grype"),
                                            _host(), tmp_path, PostureHome(tmp_path / "ph"))  # fmt: skip
        assert result.complete and result.components == 1
        assert [c.get("purl", c["type"]) for c in fake_match["sbom"]["components"]] == [
            "operating-system",
            "pkg:npm/demo-widgets@2.3.4",
        ], "OS packages stay with the OS scan"
        assert result.observations["grype"][0]["package"]["path"] == "/srv/app/package-lock.json"
        assert result.sbom and "applications: 1 components (npm 1)" in result.notes

    @pytest.mark.parametrize(
        ("status", "why"),
        [("rc=0 uid=1001 arch=x86_64", "not root"), ("rc=2 uid=0 arch=x86_64", "exit 2"),
         ("skipped arch=riscv64", "riscv64"), ("garbage", "unreadable")],
    )  # fmt: skip
    def test_anything_but_a_clean_root_run_is_partial(self, tmp_path, fake_match, status, why):
        result = app_inventory.analyse_host(_collected(tmp_path, status), {}, ("trivy",), _host(), tmp_path,
                                            PostureHome(tmp_path / "ph"))  # fmt: skip
        assert not result.complete and any(why in n for n in result.notes)

    def test_a_missing_or_broken_inventory_matches_nothing_and_says_why(self, tmp_path, fake_match):
        missing = app_inventory.analyse_host(_collected(tmp_path / "a", "rc=0 uid=0 arch=x86_64", None), {}, ("trivy",),
                                             _host(), tmp_path, PostureHome(tmp_path / "ph"))  # fmt: skip
        broken = app_inventory.analyse_host(_collected(tmp_path / "b", "rc=0 uid=0 arch=x86_64", b"[]"), {}, ("trivy",),
                                            _host(), tmp_path, PostureHome(tmp_path / "ph"))  # fmt: skip
        assert not missing.observations and "no inventory came back" in " ".join(missing.notes)
        assert not broken.observations and "component list" in " ".join(broken.notes)

    def test_a_host_the_collection_could_not_reach_keeps_its_note(self, tmp_path):
        collected = app_inventory.Collected(None, {"web1": "inventory: unreachable (timeout)"})
        result = app_inventory.analyse_host(collected, {}, ("trivy",), _host(), tmp_path, PostureHome(tmp_path / "ph"))
        assert result.notes == ["inventory: unreachable (timeout)"] and not result.observations


def _config(**inventory):
    from src.posture.config.models import SoftwareInventoryConfig

    config = SimpleNamespace(tool_store=None, software_inventory=SoftwareInventoryConfig(**inventory), segments=(),
                             executor=SimpleNamespace(ansible_runner=SimpleNamespace(forks=10)))  # fmt: skip
    return lambda home: SimpleNamespace(config=config)


def _outcome(*hosts: str, fetch: dict | None = None, status: str = "successful"):
    from src.posture.executors.runner import HostResult, RunOutcome

    fetched = {"failed": False} if fetch is None else fetch
    return RunOutcome("r1", "collect_inventory.yml", status, 0, tuple(HostResult(h, "ok") for h in hosts),
                      outputs={h: {"fetch": fetched} for h in hosts})  # fmt: skip


class TestCollect:
    def _ctx(self, tmp_path, monkeypatch, **inventory):
        home = PostureHome(tmp_path / "ph")
        home.runs_dir.mkdir(parents=True)
        monkeypatch.setattr(app_inventory, "load_posture_config", _config(**inventory))

        def materialize(tool, into, platform):
            if platform != "linux-x86_64":
                raise ToolStoreError("not installed for this platform")
            (into / "syft").write_text("x")
            return into / "syft"

        monkeypatch.setattr(app_inventory, "ToolStore", lambda *a: SimpleNamespace(materialize=materialize))
        return SimpleNamespace(home=home)

    def test_without_syft_every_host_gets_its_os_scan_and_a_note(self, tmp_path, monkeypatch):
        ctx = self._ctx(tmp_path, monkeypatch)
        monkeypatch.setattr(app_inventory, "ToolStore", lambda *a: SimpleNamespace(materialize=lambda *a: (_ for _ in ()).throw(ToolStoreError("x"))))  # fmt: skip
        ran = []
        collected = app_inventory.collect(ctx, None, [_host()], "op", lambda *a, **k: ran.append(a), lambda c: None)
        assert not ran and collected.folder is None and not collected.notes
        assert "tools install syft" in collected.warning, "said once for the scan, not on every host"

    def test_each_installed_build_is_offered_with_a_budget_and_timeouts(self, tmp_path, monkeypatch):
        from src.posture.executors.runner import BUDGET_SLACK, INPUT_PREFIXES, RunRequest, collect_budget

        ctx, calls = self._ctx(tmp_path, monkeypatch, timeout_seconds=600), []

        def recorded_run(ctx, selection, playbook, hosts, actor, extravars, inputs, timeouts):
            calls.append((playbook, extravars, sorted(inputs), timeouts))
            return _outcome("web1"), None

        collected = app_inventory.collect(ctx, None, [_host()], "op", recorded_run, lambda c: None)
        ((playbook, extravars, inputs, timeouts),) = calls
        assert playbook == "collect_inventory.yml" and inputs == ["syft-owned.tmpl", "syft-x86_64"]
        assert extravars["posture_collect_inventory_arches"] == ["x86_64"]
        assert all(k.startswith(INPUT_PREFIXES) for k in extravars), "the runner drops any other extra variable"
        assert {"./proc/**", "./sys/**", "./var/lib/docker/**"} <= set(extravars["posture_collect_inventory_exclude"])
        request = RunRequest("r1", playbook, ("web1",), (), 60, 60, extravars=extravars)
        assert collect_budget(request) == app_inventory.BUDGET_BYTES + BUDGET_SLACK, "the runner stops it beyond"
        assert timeouts[1] > 600 and timeouts[0] >= 2 * timeouts[1], "beyond Syft's own limit, per round of hosts"
        assert collected.folder == ctx.home.runs_dir / "r1" / "collected" and not collected.notes

    def test_a_run_that_touched_other_hosts_is_not_used(self, tmp_path, monkeypatch):
        ctx = self._ctx(tmp_path, monkeypatch)
        outcome = _outcome(status="scope_violation")
        collected = app_inventory.collect(ctx, None, [_host()], "op", lambda *a, **k: (outcome, None), lambda c: None)
        assert collected.folder is None and "outside the selection" in collected.notes["web1"]

    def test_a_host_under_an_ir_hold_is_not_inventoried(self, tmp_path, monkeypatch):
        ctx, ran = self._ctx(tmp_path, monkeypatch), []
        collected = app_inventory.collect(ctx, None, [_host()], "op", lambda *a, **k: ran.append(a), lambda c: None,
                                          held=frozenset({"web1"}))  # fmt: skip
        assert not ran and "IR hold" in collected.notes["web1"]

    def test_turned_off_it_contacts_no_host(self, tmp_path, monkeypatch):
        ctx, ran = self._ctx(tmp_path, monkeypatch, enabled=False), []
        collected = app_inventory.collect(ctx, None, [_host()], "op", lambda *a, **k: ran.append(a), lambda c: None)
        assert not ran and collected.folder is None and collected.warning is None

    def test_a_failed_fetch_is_never_used(self, tmp_path, monkeypatch):
        ctx = self._ctx(tmp_path, monkeypatch)
        outcome = _outcome("web1", fetch={"failed": True})
        collected = app_inventory.collect(ctx, None, [_host()], "op", lambda *a, **k: (outcome, None), lambda c: None)
        assert "did not come back intact" in collected.notes["web1"]

    def test_a_run_that_fails_leaves_the_os_scan_alone(self, tmp_path, monkeypatch):
        from src.posture.errors import ExecutorError

        ctx = self._ctx(tmp_path, monkeypatch)

        def recorded_run(*a, **k):
            raise ExecutorError("the run could not start")

        collected = app_inventory.collect(ctx, None, [_host()], "op", recorded_run, lambda c: None)
        assert collected.folder is None and "the run failed" in collected.warning


def test_the_record_keeps_the_application_inventory_and_reads_old_records(tmp_path):
    home = PostureHome(tmp_path / "ph")
    record = sboms.HostInventory("web1", "web1", datetime(2026, 1, 1, tzinfo=timezone.utc), "r1", "debian 12", 10, True,
                                 applications=3, applications_complete=True)  # fmt: skip
    saved = sboms.save(home, record, {"trivy": b"{}", "applications": b'{"components": []}'})
    loaded = sboms.load(home, "web1")
    assert (loaded.applications, loaded.applications_complete) == (3, True) and "applications" in saved.files
    raw = json.loads((sboms.host_dir(home, "web1") / sboms.RECORD).read_text())
    for key in ("applications", "applications_complete"):
        raw.pop(key)
    (sboms.host_dir(home, "web1") / sboms.RECORD).write_text(json.dumps(raw))
    old = sboms.load(home, "web1")
    assert (old.applications, old.applications_complete) == (0, False), "records from before the inventory"


class TestPlaybook:
    tasks = yaml.safe_load(PLAYBOOK.read_text())[0]["tasks"][0]

    def test_the_temporary_directory_is_always_removed(self):
        assert any(t.get("ansible.builtin.file", {}).get("state") == "absent" for t in self.tasks["always"])

    def test_syft_runs_from_argv_with_update_checks_off_and_no_shell(self):
        run = next(t for t in self.tasks["block"] if t["name"] == "collect: inventory")
        assert "ansible.builtin.command" in run and "argv" in run["ansible.builtin.command"]
        assert run["environment"]["SYFT_CHECK_FOR_APP_UPDATE"] == "false"
        assert (
            "--exclude=" in run["ansible.builtin.command"]["argv"] and "dir:/" in run["ansible.builtin.command"]["argv"]
        )

    def test_only_a_verified_build_for_the_hosts_cpu_is_copied(self):
        copy = next(t for t in self.tasks["block"] if t["name"].startswith("Copy the verified Syft"))
        assert copy["ansible.builtin.copy"]["src"].startswith("{{ posture_run_dir }}/inputs/syft-")
        assert (
            copy["when"] == "posture_runs" and "posture_collect_inventory_arches" in self.tasks["vars"]["posture_runs"]
        )

    def test_syft_is_bounded_on_the_host(self):
        run = next(t for t in self.tasks["block"] if t["name"] == "collect: inventory")
        argv = run["ansible.builtin.command"]["argv"]
        assert "'/usr/bin/timeout', '-k', '30', posture_collect_inventory_timeout" in argv and "/usr/bin/nice" in argv
        assert run["environment"]["TMPDIR"] == "{{ posture_tmp.path }}", "unpacked archives stay in the cleaned folder"
        assert "'--exclude=.' ~ posture_tmp.path ~ '/**'" in argv, "Syft never inventories itself"
        assert "posture-inventory.*/**" not in argv, "a folder named like posture's must not hide software"

    def test_leftovers_of_a_stopped_run_are_removed_first_and_only_the_scan_identitys(self):
        names = [t["name"] for t in self.tasks["block"]]
        assert names.index("Remove them (only the scan identity's own)") < names.index("Temporary directory")
        remove = next(t for t in self.tasks["block"] if t["name"].startswith("Remove them"))
        assert "selectattr('uid', 'equalto'" in remove["loop"]

    def test_an_oversized_inventory_is_not_fetched(self):
        fetch = next(t for t in self.tasks["block"] if t["name"] == "collect: fetch")
        assert "isreg" in fetch["vars"]["posture_present"]
        assert "'inventory.cdx.json')" in fetch["loop"] and "posture_collect_inventory_max_bytes" in fetch["loop"]
        assert "'inventory.owned')" in fetch["loop"] and "posture_collect_inventory_owned_max_bytes" in fetch["loop"]


class TestRematch:
    def test_a_stored_application_inventory_is_matched_again_in_its_own_layer(self, tmp_path, fake_match):
        from src.posture import rematch
        from src.posture.scanning import _Analysis

        copy = tmp_path / "web1.applications.cdx.json"
        copy.write_bytes(_inventory())
        record = sboms.HostInventory("web1", "web1", datetime(2026, 1, 1, tzinfo=timezone.utc), "r1", "debian 12", 10,
                                     True, applications=1, applications_complete=True)  # fmt: skip
        analysis = _Analysis()
        ctx = SimpleNamespace(home=PostureHome(tmp_path / "ph"))
        problems = rematch._rematch_applications(ctx, record, {"trivy": Path("t"), "grype": Path("g")}, copy, analysis)
        assert not problems and analysis.covered["grype"] == [("web1", "web1", True, applications.LAYER)]
        assert analysis.observations["trivy"][0]["layer"] == applications.LAYER

    def test_a_partial_inventory_never_retires_on_a_rematch(self, tmp_path, fake_match):
        from src.posture import rematch
        from src.posture.scanning import _Analysis

        copy = tmp_path / "web1.applications.cdx.json"
        copy.write_bytes(_inventory())
        record = sboms.HostInventory("web1", "web1", datetime(2026, 1, 1, tzinfo=timezone.utc), "r1", "debian 12", 10,
                                     True, applications=1, applications_complete=False)  # fmt: skip
        analysis = _Analysis()
        rematch._rematch_applications(
            SimpleNamespace(home=PostureHome(tmp_path / "ph")), record, {"trivy": Path("t")}, copy, analysis
        )
        assert analysis.covered["trivy"] == [("web1", "web1", False, applications.LAYER)]

    def test_hosts_inventoried_before_this_feature_rematch_their_os_only(self, tmp_path):
        from src.posture import rematch
        from src.posture.scanning import _Analysis

        record = sboms.HostInventory(
            "web1", "web1", datetime(2026, 1, 1, tzinfo=timezone.utc), "r1", "debian 12", 10, True
        )
        analysis = _Analysis()
        assert rematch._rematch_applications(SimpleNamespace(home=PostureHome(tmp_path / "ph")), record, {"trivy": Path("t")},
                                             "no applications SBOM in the last scan of web1", analysis) == []  # fmt: skip
        assert analysis.covered["trivy"] == []


def test_hosts_covered_in_any_layer_are_counted_once():
    from src.posture.scanning import _Analysis, _covered_hosts

    analysis = _Analysis()
    analysis.covered["trivy"] += [("web1", "web1", True), ("web1", "web1", False, applications.LAYER)]
    analysis.covered["grype"] += [("db1", "db1", True, applications.LAYER)]
    assert _covered_hosts(analysis) == ("db1", "web1")


def test_components_inside_os_package_files_are_counted_and_not_matched(tmp_path, fake_match):
    inventory = json.loads(_inventory())
    inventory["components"][1]["bom-ref"] = "pkg:deb/debian/libdemo@1.0-1?package-id=aa01"
    inventory["components"][2]["bom-ref"] = "pkg:npm/demo-widgets@2.3.4?package-id=bb01"
    collected = _collected(tmp_path, "rc=0 uid=0 arch=x86_64", json.dumps(inventory).encode())
    (collected.folder / "web1" / applications.OWNED_FILE).write_text("aa01 bb01\n")
    result = app_inventory.analyse_host(collected, {}, ("trivy",), _host(), tmp_path, PostureHome(tmp_path / "ph"))
    assert result.components == 0 and "1 inside OS package files" in " ".join(result.notes)


class TestOneHostNeverBreaksTheScan:
    def _run(self, tmp_path, inventory: bytes, status: str = "rc=0 uid=0 arch=x86_64"):
        return app_inventory.analyse_host(_collected(tmp_path, status, inventory), {"trivy": Path("trivy")}, ("trivy",),
                                          _host(), tmp_path, PostureHome(tmp_path / "ph"))  # fmt: skip

    @pytest.mark.parametrize(
        "content", [b"[" * 100_000 + b"]" * 100_000, b'{"components": [{"bom-ref": "ab", "properties": 1}]}',
                    b'{"components": [{"properties": true}]}', b"\xff\xfe", b'{"components": null}'],
    )  # fmt: skip
    def test_whatever_the_host_sends_the_analysis_returns(self, tmp_path, content):
        result = self._run(tmp_path, content)
        assert not result.complete and result.notes

    def test_a_scanner_that_runs_out_of_time_costs_only_this_hosts_retirement(self, tmp_path, monkeypatch):
        import subprocess

        def slow(*a, **k):
            raise subprocess.TimeoutExpired("trivy", 900)

        monkeypatch.setattr(app_inventory, "_report", slow)
        result = self._run(tmp_path, _inventory())
        assert not result.complete and "trivy ran out of time" in " ".join(result.notes)

    def test_an_invalid_finding_is_left_out_not_the_batch(self, tmp_path, monkeypatch):
        good = {"host_id": "web1", "layer": applications.LAYER, "vulnerability": {"id": "CVE-2099-0101"},
                "package": {"name": "demo-widgets", "version": "2.3.4", "path": "/srv/app/package-lock.json"}}  # fmt: skip
        bad = {**good, "package": {**good["package"], "name": "\u200b"}}
        monkeypatch.setattr(app_inventory, "_report", lambda *a, **k: [good, bad])
        result = self._run(tmp_path, _inventory())
        assert result.observations["trivy"] == [good] and not result.complete
        assert "1 findings were not valid" in " ".join(result.notes)
        from src.posture.findings.models import parse_batch
        from src.posture.scanners import os_packages

        content = os_packages.batch("r1", "trivy", "1.0", datetime(2026, 1, 1, tzinfo=timezone.utc),
                                    [("web1", "web1", False, applications.LAYER)], result.observations["trivy"])  # fmt: skip
        assert len(parse_batch(content, "test").findings) == 1

    def test_findings_beyond_the_per_host_cap_are_dropped_and_retire_nothing(self, tmp_path, monkeypatch):
        many = [{"host_id": "web1", "layer": applications.LAYER, "vulnerability": {"id": f"CVE-2099-{n:04}"},
                 "package": {"name": "demo-widgets", "version": "2.3.4"}} for n in range(1000, 1012)]  # fmt: skip
        monkeypatch.setattr(app_inventory, "_report", lambda *a, **k: many)
        monkeypatch.setattr(app_inventory, "MAX_FINDINGS_PER_HOST", 10)
        result = self._run(tmp_path, _inventory())
        assert len(result.observations["trivy"]) == 10 and not result.complete

    def test_an_inventory_far_smaller_than_the_last_retires_nothing(self, tmp_path, fake_match):
        home = PostureHome(tmp_path / "ph")
        sboms.save(home, sboms.HostInventory("web1", "web1", datetime(2026, 1, 1, tzinfo=timezone.utc), "r0", "debian 12",
                                             10, True, applications=40, applications_complete=True), {"trivy": b"{}"})  # fmt: skip
        result = app_inventory.analyse_host(_collected(tmp_path, "rc=0 uid=0 arch=x86_64"), {}, ("trivy",), _host(),
                                            tmp_path, home)  # fmt: skip
        assert not result.complete and "shrank from 40 to 1" in " ".join(result.notes)


class TestOneIdPerVulnerabilityOnlyWhereSafe:
    def _match(self, vid: str, related: list[str], name: str = "demo-widgets") -> dict:
        return {"vulnerability": {"id": vid, "severity": "High"}, "relatedVulnerabilities": [{"id": r} for r in related],
                "artifact": {"name": name, "version": "2.3.4", "purl": f"pkg:npm/{name}@2.3.4"}}  # fmt: skip

    def test_os_findings_keep_grypes_own_ids(self):
        from src.posture.scanners import os_packages

        report = {"matches": [self._match("ALSA-2099:0001", ["CVE-2099-0201"], name="libdemo")]}
        (o,) = os_packages.grype_observations(report, "h1")
        assert o["vulnerability"]["id"] == "ALSA-2099:0001", "existing OS fingerprints and exceptions stand"

    def test_two_advisories_naming_one_cve_keep_their_own_ids(self):
        from src.posture.scanners import os_packages

        report = {"matches": [self._match("GHSA-demo-0001-0001", ["CVE-2099-0202"]),
                              self._match("GHSA-demo-0002-0002", ["CVE-2099-0202"])]}  # fmt: skip
        ids = sorted(o["vulnerability"]["id"] for o in os_packages.grype_observations(report, "h1", applications.LAYER))
        assert ids == ["GHSA-demo-0001-0001", "GHSA-demo-0002-0002"], "no finding or fix version is lost"

    def test_an_advisory_whose_cve_is_also_reported_keeps_its_id(self):
        from src.posture.scanners import os_packages

        report = {"matches": [self._match("CVE-2099-0203", []), self._match("GHSA-demo-0003-0003", ["CVE-2099-0203"])]}
        ids = sorted(o["vulnerability"]["id"] for o in os_packages.grype_observations(report, "h1", applications.LAYER))
        assert ids == ["CVE-2099-0203", "GHSA-demo-0003-0003"]


def test_a_damaged_stored_application_inventory_is_said_on_a_rematch(tmp_path):
    from src.posture import rematch
    from src.posture.scanning import _Analysis

    record = sboms.HostInventory("web1", "web1", datetime(2026, 1, 1, tzinfo=timezone.utc), "r1", "debian 12", 10, True,
                                 files={"trivy": "a" * 64, "applications": "b" * 64})  # fmt: skip
    problems = rematch._rematch_applications(SimpleNamespace(home=PostureHome(tmp_path / "ph")), record, {},
                                             "applications does not match its inventory record", _Analysis())  # fmt: skip
    assert problems == ["inventory: applications does not match its inventory record"]


class TestTheShrinkCheckSurvivesFailedScans:
    def _save(self, home, **fields):
        record = sboms.HostInventory("web1", "web1", datetime(2026, 1, 1, tzinfo=timezone.utc), "r0", "debian 12", 10,
                                     True, **fields)  # fmt: skip
        sboms.save(home, record, {"trivy": b"{}"})

    def test_an_incomplete_scan_in_between_keeps_the_baseline(self, tmp_path, fake_match):
        home = PostureHome(tmp_path / "ph")
        self._save(home, applications=3, applications_complete=False, applications_baseline=40)
        result = app_inventory.analyse_host(_collected(tmp_path, "rc=0 uid=0 arch=x86_64"), {}, ("trivy",), _host(),
                                            tmp_path, home)  # fmt: skip
        assert not result.complete and "shrank from 40 to 1" in " ".join(result.notes)
        assert result.baseline == 1, "held back only for shrinking: the next scan confirms"

    def test_a_host_with_no_inventory_this_time_keeps_its_baseline(self, tmp_path):
        home = PostureHome(tmp_path / "ph")
        self._save(home, applications=40, applications_complete=True, applications_baseline=40)
        collected = app_inventory.Collected(None, {"web1": "inventory: unreachable"})
        assert app_inventory.analyse_host(collected, {}, ("trivy",), _host(), tmp_path, home).baseline == 40

    def test_a_partial_inventory_does_not_lower_the_baseline(self, tmp_path, fake_match):
        home = PostureHome(tmp_path / "ph")
        self._save(home, applications=40, applications_complete=True, applications_baseline=40)
        result = app_inventory.analyse_host(_collected(tmp_path, "rc=0 uid=1001 arch=x86_64"), {}, ("trivy",),
                                            _host(), tmp_path, home)  # fmt: skip
        assert result.baseline == 40

    def test_the_baseline_is_kept_in_the_record(self, tmp_path):
        home = PostureHome(tmp_path / "ph")
        self._save(home, applications_baseline=40)
        assert sboms.load(home, "web1").applications_baseline == 40


def test_findings_beyond_the_per_host_byte_cap_are_dropped(tmp_path, monkeypatch):
    many = [{"host_id": "web1", "layer": applications.LAYER, "vulnerability": {"id": f"CVE-2099-{n:04}"},
             "package": {"name": "demo-widgets", "version": "2.3.4", "path": "/srv/" + "p" * 900}} for n in range(1000, 1100)]  # fmt: skip
    monkeypatch.setattr(app_inventory, "MAX_FINDING_BYTES_PER_HOST", 20_000)
    kept, problems = app_inventory._accepted(many)
    assert 0 < len(kept) < 100 and "more findings than posture keeps" in problems[0]


class TestApplicationFindingsHaveTheirOwnBatches:
    def _analysis(self, hosts: int):
        from src.posture.scanning import _Analysis

        analysis = _Analysis()
        for n in range(hosts):
            analysis.covered["trivy"] += [(f"h{n}", f"h{n}", True), (f"h{n}", f"h{n}", True, applications.LAYER)]
            analysis.observations["trivy"] += [{"host_id": f"h{n}", "layer": "os_packages"},
                                               {"host_id": f"h{n}", "layer": applications.LAYER}]  # fmt: skip
        return analysis

    def test_the_os_batch_holds_only_os_findings_and_apps_go_a_few_hosts_at_a_time(self):
        from src.posture.scanning import APP_HOSTS_PER_BATCH, _parts

        parts = _parts(self._analysis(APP_HOSTS_PER_BATCH + 1), "trivy")
        assert [p[0] for p in parts] == [None, "apps1", "apps2"]
        os_part, first, second = parts
        assert {o["layer"] for o in os_part[2]} == {"os_packages"} and all(len(c) == 3 for c in os_part[1])
        assert len(first[1]) == APP_HOSTS_PER_BATCH and len(second[1]) == 1
        assert {o["host_id"] for o in second[2]} == {second[1][0][0]}, "each batch carries only its hosts' findings"

    def test_a_refused_application_batch_leaves_the_os_findings_in(self, tmp_path, monkeypatch):
        from src.posture import scanning
        from src.posture.errors import FindingsError
        from src.posture.toolstore.lockfile import load_lockfile

        def ingest(ctx, content, source, actor, *, sync=True):
            if "apps" in source:
                raise FindingsError("batch too large")
            return {"status": "ingested", "counts": {"observed": 1}, "warning": None}

        monkeypatch.setattr(scanning, "ingest_batch", ingest)
        monkeypatch.setattr(scanning, "active_lock", lambda ctx: load_lockfile())
        result = scanning._ingest(SimpleNamespace(now=lambda: datetime.now(timezone.utc)), "r1",
                                  self._analysis(2), ("trivy",), "t")  # fmt: skip
        assert result["trivy"]["status"] == "ingested" and result["trivy applications"]["status"] == "failed"


class TestBatchSummaries:
    @pytest.mark.parametrize(
        ("first", "second", "expected"),
        [("ingested", "failed", "partial"), ("failed", "failed", "failed"), ("already_ingested", "ingested", "ingested"),
         ("ingested", "ingested", "ingested"), ("partial", "ingested", "partial")],
    )  # fmt: skip
    def test_a_scanners_application_batches_add_up(self, first, second, expected):
        from src.posture.scanning import _combined

        row = lambda status: {"status": status, "counts": {"observed": 1}, "warning": None}  # noqa: E731
        assert _combined(row(first), row(second))["status"] == expected

    def test_a_rematch_says_when_one_application_batch_was_refused(self):
        from src.posture import rematch

        merged = rematch._merge(
            [{"trivy applications": {"status": "partial", "counts": {"observed": 3}, "warning": "refused"}}]
        )
        assert merged["trivy applications"]["status"] == "partial"


def test_a_failed_run_keeps_the_ir_hold_notes(tmp_path, monkeypatch):
    from src.posture.errors import ExecutorError

    ctx = TestCollect()._ctx(tmp_path, monkeypatch)

    def recorded_run(*a, **k):
        raise ExecutorError("the run could not start")

    collected = app_inventory.collect(ctx, None, [_host(), _host("web2")], "op", recorded_run, lambda c: None,
                                      held=frozenset({"web2"}))  # fmt: skip
    assert "IR hold" in collected.notes["web2"] and "the run failed" in collected.warning


def test_ionice_never_stops_syft_where_the_system_refuses_it():
    block = yaml.safe_load(PLAYBOOK.read_text())[0]["tasks"][0]["block"]
    run = next(t for t in block if t["name"] == "collect: inventory")
    assert "'/usr/bin/ionice', '-t', '-c', '3'" in run["ansible.builtin.command"]["argv"]


@pytest.mark.parametrize(
    ("runs", "expected"),
    [(["failed", "failed"], "failed"), (["failed", None], "failed"), (["ingested", "failed"], "partial"),
     (["partial"], "partial"), (["ingested", "ingested"], "ingested")],
)  # fmt: skip
def test_a_rematch_summary_says_failed_only_when_every_batch_failed(runs, expected):
    from src.posture import rematch

    results = [{"trivy": {"status": s, "counts": {}, "warning": None}} if s else {"grype": {"status": "ingested",
               "counts": {}, "warning": None}} for s in runs]  # fmt: skip
    assert rematch._merge(results)["trivy"]["status"] == expected

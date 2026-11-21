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


class TestCollect:
    def _ctx(self, tmp_path):
        home = PostureHome(tmp_path / "ph")
        home.runs_dir.mkdir(parents=True)
        return SimpleNamespace(home=home)

    def test_without_syft_every_host_gets_its_os_scan_and_a_note(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            app_inventory, "load_posture_config", lambda home: SimpleNamespace(config=SimpleNamespace(tool_store=None))
        )
        monkeypatch.setattr(app_inventory, "ToolStore", lambda *a: SimpleNamespace(materialize=lambda *a: (_ for _ in ()).throw(ToolStoreError("x"))))  # fmt: skip
        ran = []
        collected = app_inventory.collect(
            self._ctx(tmp_path), None, [_host()], "op", lambda *a, **k: ran.append(a), lambda c: None
        )
        assert not ran and collected.folder is None and not collected.notes
        assert "tools install syft" in collected.warning, "said once for the scan, not on every host"

    def test_each_installed_build_is_offered_and_the_run_is_read_only_by_its_settings(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            app_inventory, "load_posture_config", lambda home: SimpleNamespace(config=SimpleNamespace(tool_store=None))
        )

        def materialize(tool, into, platform):
            if platform != "linux-x86_64":
                raise ToolStoreError("not installed for this platform")
            (into / "syft").write_text("x")
            return into / "syft"

        monkeypatch.setattr(app_inventory, "ToolStore", lambda *a: SimpleNamespace(materialize=materialize))
        calls = []

        def recorded_run(ctx, selection, playbook, hosts, actor, extravars, inputs):
            calls.append((playbook, extravars, sorted(inputs)))
            outcome = SimpleNamespace(
                run_id="r1",
                status="ok",
                unexpected_hosts=(),
                hosts=[SimpleNamespace(host="web1", status="ok", detail=None)],
            )
            return outcome, None

        ctx = self._ctx(tmp_path)
        collected = app_inventory.collect(ctx, None, [_host()], "op", recorded_run, lambda c: None)
        ((playbook, extravars, inputs),) = calls
        assert playbook == "collect_inventory.yml" and inputs == ["syft-owned.tmpl", "syft-x86_64"]
        assert extravars["posture_collect_inventory_arches"] == ["x86_64"]
        from src.posture.executors.runner import INPUT_PREFIXES

        assert all(k.startswith(INPUT_PREFIXES) for k in extravars), "the runner drops any other extra variable"
        assert {"./proc/**", "./sys/**", "./var/lib/docker/**"} <= set(extravars["posture_collect_inventory_exclude"])
        assert collected.folder == ctx.home.runs_dir / "r1" / "collected" and not collected.notes

    def test_a_run_that_touched_other_hosts_is_not_used(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            app_inventory, "load_posture_config", lambda home: SimpleNamespace(config=SimpleNamespace(tool_store=None))
        )
        monkeypatch.setattr(
            app_inventory, "ToolStore", lambda *a: SimpleNamespace(materialize=lambda t, into, p: into / "syft")
        )

        def recorded_run(*a, **k):
            return SimpleNamespace(run_id="r1", status="scope_violation", unexpected_hosts=("other",), hosts=[]), None

        collected = app_inventory.collect(self._ctx(tmp_path), None, [_host()], "op", recorded_run, lambda c: None)
        assert collected.folder is None and "outside the selection" in collected.notes["web1"]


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
        assert "posture_collect_inventory_arches" in copy["when"]

    def test_an_oversized_inventory_is_not_fetched(self):
        fetch = next(t for t in self.tasks["block"] if t["name"] == "collect: fetch")
        assert "posture_collect_inventory_max_bytes" in fetch["loop"] and "isreg" in fetch["loop"]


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

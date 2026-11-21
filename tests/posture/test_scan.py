"""P2 slice 1: OS package vulnerabilities: parsers on real scanner output, the
vulnerability databases, the analysis with stand-in scanner binaries (including the inventory
gate that keeps an empty or shrunken package list from retiring findings), the scan's refusals,
the `data` setup step, doctor and the CLI.

The real end to end (live distros over SSH, real Trivy and Grype with real databases) is too
heavy for the suite; it is recorded in the slice's commit.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.posture.config.models import DataSourcesConfig, GrypeDbConfig, ToolStoreConfig, TrivyDbConfig
from src.posture.data import vulndb
from src.posture.findings.models import parse_batch
from src.posture.home import PostureHome
from src.posture.inventory.models import Host
from src.posture.scanners import os_packages
from src.posture.toolstore.lockfile import load_lockfile

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime.now(timezone.utc)
RUN_ID = "20261114T000000Z-0000abcd"


def _fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def _sbom(packages: int, os_name: str | None = "rocky") -> str:
    """A CycloneDX document as `trivy rootfs --format cyclonedx --pkg-types os` writes it."""
    components = [{"type": "operating-system", "name": os_name, "version": "9.8"}] if os_name else []
    components += [
        {"type": "library", "name": f"p{i}", "purl": f"pkg:rpm/rocky/p{i}@1.0-1.el9"} for i in range(packages)
    ]
    return json.dumps({"bomFormat": "CycloneDX", "components": components})


def _host(name: str = "rocky9", host_id: str | None = None) -> Host:
    return Host(
        name=name,
        host_id=host_id or name,
        fqdn=None,
        addresses=("192.0.2.9",),
        groups=(),
        asset_class="unknown",
        connection=None,
    )


class TestParsers:
    def test_trivy_findings_from_a_real_report(self):
        observations = os_packages.trivy_observations(_fixture("trivy-rocky9.json"), "rocky9")
        assert len(observations) == 3, "four entries, one a duplicate: reported once"
        first = observations[0]
        assert first["layer"] == "os_packages" and first["package"]["type"] == "rpm"
        assert first["fix"] == {"available": True, "version": first["fix"]["version"], "state": "fixed"}
        assert first["vulnerability"]["severity"] in {"critical", "high", "medium", "low", "unknown"}
        assert all(o["vulnerability"]["id"].startswith(("CVE-", "GHSA-", "RHSA-", "RLSA-")) for o in observations)

    def test_grype_findings_from_a_real_report(self):
        observations = os_packages.grype_observations(_fixture("grype-rocky9.json"), "rocky9")
        assert len(observations) == 5
        fixed = [o for o in observations if o["fix"]["available"]]
        assert len(fixed) == 3 and all(o["fix"]["version"] and o["fix"]["state"] == "fixed" for o in fixed)
        assert {o["package"]["type"] for o in observations} == {"rpm"}

    @pytest.mark.parametrize(
        ("status", "state"),
        [
            ("will_not_fix", "will_not_fix"),
            ("fix_deferred", "deferred"),
            ("end_of_life", "end_of_life"),
            ("affected", "not_fixed"),
        ],
    )
    def test_a_vendor_that_will_not_fix_is_not_no_fix_yet(self, status, state):
        report = _fixture("trivy-rocky9.json")
        vuln = report["Results"][0]["Vulnerabilities"][0]
        vuln.pop("FixedVersion")
        vuln["Status"] = status
        assert os_packages.trivy_observations(report, "h")[0]["fix"] == {
            "available": False,
            "version": None,
            "state": state,
        }

    def test_not_affected_entries_are_not_findings(self):
        report = _fixture("trivy-rocky9.json")
        report["Results"][0]["Vulnerabilities"][1]["Status"] = "not_affected"
        assert len(os_packages.trivy_observations(report, "h")) == 2

    def test_grype_wont_fix(self):
        report = _fixture("grype-rocky9.json")
        report["matches"][0]["vulnerability"]["fix"] = {"state": "wont-fix", "versions": []}
        assert os_packages.grype_observations(report, "h")[0]["fix"]["state"] == "will_not_fix"

    def test_batches_carry_each_hosts_coverage(self):
        observations = os_packages.trivy_observations(_fixture("trivy-rocky9.json"), "rocky9")
        content = os_packages.batch(
            RUN_ID, "trivy", "0.76.2", NOW, [("rocky9", "rocky9", True), ("deb12", "d", False)], observations
        )
        parsed = parse_batch(content, "test")
        assert parsed.run_id == f"{RUN_ID}-trivy" and parsed.scanner.name == "trivy"
        assert [(c.host_id, c.complete) for c in parsed.coverage] == [("rocky9", True), ("deb12", False)]
        assert len(parsed.findings) == 3 and parsed.findings[0].fix.state == "fixed"

    def test_long_or_hostile_text_is_truncated_not_rejected(self):
        report = _fixture("trivy-rocky9.json")
        vuln = report["Results"][0]["Vulnerabilities"][0]
        vuln.update({"Title": "x" * 1000, "Description": "\x1b[31m" + "y" * 9000})
        observations = os_packages.trivy_observations(report, "rocky9")
        parsed = parse_batch(os_packages.batch(RUN_ID, "trivy", "1", NOW, [("rocky9", "r", True)], observations), "t")
        finding = parsed.findings[0]
        assert len(finding.title or "") <= 300 and "\x1b" not in (finding.vulnerability.description or "")

    def test_collected_detects_identity_and_package_database(self, tmp_path):
        assert os_packages.collected(tmp_path) == (False, False)
        (tmp_path / "etc").mkdir()
        (tmp_path / "etc" / "os-release").write_text("ID=debian\n")
        (tmp_path / "var" / "lib" / "dpkg").mkdir(parents=True)
        (tmp_path / "var" / "lib" / "dpkg" / "status").write_text("Package: x\n")
        assert os_packages.collected(tmp_path) == (True, True)
        assert "/var/lib/rpm/rpmdb.sqlite" in os_packages.COLLECT_PATHS
        assert all(p.startswith("/") for p in os_packages.COLLECT_PATHS)

    def test_inventory_reads_os_and_counts_only_os_packages(self):
        found = os_packages.inventory(_sbom(3).encode())
        assert found == os_packages.Inventory("rocky 9.8", 3) and found.usable
        assert not os_packages.inventory(_sbom(0).encode()).usable
        assert not os_packages.inventory(_sbom(4, os_name=None).encode()).usable
        with pytest.raises(os_packages.ScanError):
            os_packages.inventory(b"not json")

    def test_reports_without_a_recognised_os_are_errors_not_empty_results(self, tmp_path):
        home = PostureHome(tmp_path)

        def run(stdout):
            return lambda argv, **_: subprocess.CompletedProcess(argv, 0, stdout, "")

        with pytest.raises(os_packages.ScanError, match="grype did not recognise"):
            os_packages.grype_report(run('{"matches": [], "distro": {"name": ""}}'), Path("/g"), "dir:/x", home)
        with pytest.raises(os_packages.ScanError, match="trivy did not recognise"):
            os_packages.trivy_sbom_report(run('{"Results": []}'), Path("/t"), Path("/s.json"), home)

    def test_scanners_run_with_a_minimal_environment(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "do-not-pass")
        monkeypatch.setenv("GRYPE_DB_AUTO_UPDATE", "true")
        seen = {}

        def run(argv, env=None, **_):
            seen.update(env)
            return subprocess.CompletedProcess(argv, 0, '{"matches": [], "distro": {"name": "debian"}}', "")

        os_packages.grype_report(run, Path("/g"), "dir:/x", PostureHome(tmp_path))
        assert "HTTPS_PROXY" not in seen and "AWS_SECRET_ACCESS_KEY" not in seen
        assert seen["GRYPE_DB_AUTO_UPDATE"] == "false" and seen["PATH"] == vulndb.SCANNER_PATH


# what `grype -o cyclonedx-json=<file>` writes: components plus its matches (which posture strips)
GRYPE_CDX = json.dumps(
    {
        "bomFormat": "CycloneDX",
        "components": [{"type": "library", "name": "openssl", "purl": "pkg:rpm/rocky/openssl@3.0.7-1.el9"}],
        "vulnerabilities": [{"id": "CVE-2026-0001"}],
    }
)


def _fake_tool(directory: Path, name: str, outputs: dict[str, str], exit_code: int = 0) -> Path:
    """A stand-in scanner binary: records argv and environment, prints outputs[$1] (or [""])."""
    cases = "".join(
        f"  {mode})\n    cat <<'POSTURE_EOF'\n{text}\nPOSTURE_EOF\n    ;;\n" for mode, text in outputs.items() if mode
    )
    default = outputs.get("", "")
    path = directory / name
    path.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{directory}/{name}.argv"\n'
        f'env >> "{directory}/{name}.env"\n'
        'for arg in "$@"; do case "$arg" in cyclonedx-json=*)\n'
        f"  cat > \"${{arg#cyclonedx-json=}}\" <<'POSTURE_EOF'\n{GRYPE_CDX}\nPOSTURE_EOF\n"
        ";; esac; done\n"
        f"case \"$1\" in\n{cases}  *)\n    cat <<'POSTURE_EOF'\n{default}\nPOSTURE_EOF\n    ;;\nesac\n"
        f"exit {exit_code}\n"
    )
    path.chmod(0o755)
    return path


class TestVulnDb:
    def _db(self, tmp_path, **sources) -> vulndb.VulnDb:
        return vulndb.VulnDb(
            PostureHome(tmp_path / "ph"), DataSourcesConfig(**sources), load_lockfile(), ToolStoreConfig()
        )

    def _trivy_built(self, db: vulndb.VulnDb, built: datetime) -> vulndb.DbStatus:
        meta = vulndb.cache_dir(db.home, "trivy") / "db" / "metadata.json"
        meta.parent.mkdir(parents=True, exist_ok=True)
        meta.write_text(json.dumps({"UpdatedAt": built.isoformat()}))
        return next(s for s in db.status(lambda *a, **k: None) if s.tool == "trivy")

    def test_trivy_age_comes_from_its_metadata_and_missing_is_not_fresh(self, tmp_path):
        db = self._db(tmp_path)
        trivy = next(s for s in db.status(lambda *a, **k: None) if s.tool == "trivy")
        assert trivy.built is None and not trivy.fresh(NOW) and trivy.detail == "not downloaded"
        trivy = self._trivy_built(db, NOW - timedelta(hours=30))
        assert trivy.built is not None and not trivy.fresh(NOW), "30h old against a 24h limit"
        assert self._db(tmp_path, trivy_db=TrivyDbConfig(max_age_hours=48)).status(lambda *a, **k: None)[0].fresh(NOW)

    def test_a_database_from_the_future_is_not_fresh(self, tmp_path):
        trivy = self._trivy_built(self._db(tmp_path), NOW + timedelta(days=365))
        assert not trivy.fresh(NOW) and "future" in trivy.to_dict(NOW)["detail"]
        assert self._trivy_built(self._db(tmp_path), NOW + timedelta(minutes=5)).fresh(NOW), "small clock skew is fine"

    def test_require_fresh_refuses_with_the_command_to_run(self, tmp_path):
        with pytest.raises(vulndb.DataError, match="posture data refresh"):
            self._db(tmp_path).require_fresh(lambda *a, **k: None, NOW, ("trivy",))

    def test_refresh_uses_the_mirrors(self, tmp_path, monkeypatch):
        calls = []
        db = self._db(
            tmp_path,
            trivy_db=TrivyDbConfig(repository="registry.corp.example/trivy-db:2"),
            grype_db=GrypeDbConfig(url="https://mirror.corp.example/grype/listing.json"),
        )
        monkeypatch.setattr(db, "_materialized", lambda tool, scratch: Path(f"/opt/{tool}"))

        def run(argv, timeout=120, env=None, **_):
            calls.append((argv, env))
            return subprocess.CompletedProcess(argv, 0, "", "")

        assert db.refresh(run) == ["trivy", "grype"]
        assert calls[0][0][-2:] == ["--db-repository", "registry.corp.example/trivy-db:2"]
        assert calls[1][1]["GRYPE_DB_UPDATE_URL"] == "https://mirror.corp.example/grype/listing.json"
        assert calls[1][1]["GRYPE_DB_CACHE_DIR"].endswith("cache/grype")

    def test_a_failed_refresh_says_what_was_refreshed_first(self, tmp_path, monkeypatch):
        db = self._db(tmp_path)
        monkeypatch.setattr(db, "_materialized", lambda tool, scratch: Path(f"/opt/{tool}"))

        def run(argv, **_):
            return subprocess.CompletedProcess(argv, int(argv[0] == "/opt/grype"), "", "mirror unreachable")

        with pytest.raises(vulndb.DataError, match="grype database refresh failed") as raised:
            db.refresh(run)
        assert raised.value.refreshed == ("trivy",)

    def test_scans_never_update_the_data_on_their_own(self, tmp_path):
        env = vulndb.scanner_env(PostureHome(tmp_path), "grype")
        assert env["GRYPE_DB_AUTO_UPDATE"] == "false" and env["GRYPE_CHECK_FOR_APP_UPDATE"] == "false"


@pytest.fixture
def analysis_setup(tmp_path):
    """A collected rootfs, a posture home and stand-in scanners (trivy: SBOM + report; grype)."""
    from src.posture.service import ServiceContext

    tools = tmp_path / "bin"
    tools.mkdir()
    rootfs = tmp_path / "collected" / "rocky9"
    (rootfs / "etc").mkdir(parents=True)
    (rootfs / "etc" / "os-release").write_text("ID=rocky\n")
    (rootfs / "var" / "lib" / "rpm").mkdir(parents=True)
    (rootfs / "var" / "lib" / "rpm" / "rpmdb.sqlite").write_bytes(b"db")
    home = PostureHome(tmp_path / "ph")
    home.state_dir.mkdir(parents=True)

    def scanners(sbom: str = _sbom(88), trivy_exit: int = 0) -> dict[str, Path]:
        report = json.dumps(_fixture("trivy-rocky9.json"))
        return {
            "trivy": _fake_tool(tools, "trivy", {"rootfs": sbom, "sbom": report}, trivy_exit),
            "grype": _fake_tool(tools, "grype", {"": json.dumps(_fixture("grype-rocky9.json"))}),
        }

    return ServiceContext(home=home), rootfs, tools, scanners


def _analyse(ctx, rootfs, binaries, scanners=("trivy", "grype")):
    from src.posture.scanning import _analyse_host, _Analysis, _Job

    analysis = _Analysis()
    _analyse_host(_Job(ctx, RUN_ID, binaries, scanners, datetime.now(timezone.utc)), _host(), rootfs, analysis)
    return analysis


class TestAnalysis:
    def test_a_host_is_matched_by_both_scanners_and_its_sbom_kept(self, analysis_setup):
        from src.posture import sboms

        ctx, rootfs, tools, scanners = analysis_setup
        analysis = _analyse(ctx, rootfs, scanners())
        assert analysis.rows == [
            {"host": "rocky9", "status": "scanned", "detail": None, "findings": {"trivy": 3, "grype": 5}}
        ]
        assert analysis.covered == {"trivy": [("rocky9", "rocky9", True)], "grype": [("rocky9", "rocky9", True)]}
        trivy_calls = (tools / "trivy.argv").read_text().splitlines()
        assert trivy_calls[0].startswith("rootfs --skip-db-update --offline-scan --format cyclonedx")
        assert str(rootfs) in trivy_calls[0]
        assert trivy_calls[1].startswith("sbom ") and trivy_calls[1].endswith("trivy.cdx.json"), "report from the SBOM"
        grype_calls = (tools / "grype.argv").read_text().splitlines()
        assert "dir:" + str(rootfs) in grype_calls[0] and "-o json -o cyclonedx-json=" in grype_calls[0], "one pass"
        assert grype_calls[1].startswith("sbom:") and len(grype_calls) == 2, "the once-per-OS parity check"
        assert "GRYPE_DB_AUTO_UPDATE=false" in (tools / "grype.env").read_text()
        record = sboms.load(ctx.home, "rocky9")
        assert (record.run_id, record.os, record.packages, record.complete) == (RUN_ID, "rocky 9.8", 88, True)
        assert record.exact == {"grype": True, "trivy": True} and record.retires("grype")
        with tempfile.TemporaryDirectory() as into:
            _, copies = sboms.snapshot(ctx.home, "rocky9", ("trivy", "grype"), Path(into))
            grype_sbom = json.loads(Path(copies["grype"]).read_text())
            assert "vulnerabilities" not in grype_sbom and grype_sbom["components"], "matches stripped, inventory kept"
        trivy_file = sboms.sbom_file(ctx.home, "rocky9", "trivy")
        assert json.loads(trivy_file.read_text())["bomFormat"] == "CycloneDX"
        assert (trivy_file.stat().st_mode & 0o777) == 0o600

    def test_an_os_whose_grype_sbom_does_not_rematch_exactly_never_retires(self, analysis_setup):
        from src.posture import sboms

        ctx, rootfs, tools, scanners = analysis_setup
        binaries = scanners()
        fewer = _fixture("grype-rocky9.json")
        fewer["matches"] = fewer["matches"][:2]
        binaries["grype"] = _fake_tool(
            tools, "grype", {"": json.dumps(_fixture("grype-rocky9.json")), "sbom:*": json.dumps(fewer)}
        )
        analysis = _analyse(ctx, rootfs, binaries)
        assert analysis.rows[0]["status"] == "scanned", "the live scan itself is complete"
        record = sboms.load(ctx.home, "rocky9")
        assert record.exact == {"grype": False, "trivy": True} and not record.retires("grype")

    def test_an_empty_package_list_fails_the_host_and_claims_no_coverage(self, analysis_setup):
        ctx, rootfs, _, scanners = analysis_setup
        analysis = _analyse(ctx, rootfs, scanners(sbom=_sbom(0)))
        assert analysis.rows[0]["status"] == "failed" and "no packages" in analysis.rows[0]["detail"]
        assert analysis.covered == {"trivy": [], "grype": []}, "nothing may be retired"

    def test_an_unrecognised_os_fails_the_host(self, analysis_setup):
        ctx, rootfs, _, scanners = analysis_setup
        analysis = _analyse(ctx, rootfs, scanners(sbom=_sbom(50, os_name=None)))
        assert analysis.rows[0]["status"] == "failed" and "no recognised OS" in analysis.rows[0]["detail"]

    def test_a_shrunken_package_list_is_partial_until_a_second_scan_confirms_it(self, analysis_setup):
        ctx, rootfs, _, scanners = analysis_setup
        _analyse(ctx, rootfs, scanners(sbom=_sbom(400)))
        shrunk = _analyse(ctx, rootfs, scanners(sbom=_sbom(100)))
        assert shrunk.rows[0]["status"] == "partial" and "shrank from 400 to 100" in shrunk.rows[0]["detail"]
        assert {c for _, _, c in shrunk.covered["trivy"] + shrunk.covered["grype"]} == {False}
        confirmed = _analyse(ctx, rootfs, scanners(sbom=_sbom(100)))
        assert confirmed.rows[0]["status"] == "scanned" and confirmed.covered["grype"][0][2] is True

    def test_a_host_without_a_package_database_fails_alone(self, analysis_setup):
        ctx, rootfs, _, scanners = analysis_setup
        (rootfs / "var" / "lib" / "rpm" / "rpmdb.sqlite").unlink()
        analysis = _analyse(ctx, rootfs, scanners())
        assert analysis.rows[0]["status"] == "failed" and "package database" in analysis.rows[0]["detail"]

    def test_when_the_sbom_cannot_be_made_the_host_fails(self, analysis_setup):
        ctx, rootfs, _, scanners = analysis_setup
        analysis = _analyse(ctx, rootfs, scanners(trivy_exit=1))
        assert analysis.rows[0]["status"] == "failed" and "trivy failed" in analysis.rows[0]["detail"]

    def test_a_failing_scanner_makes_the_host_partial(self, analysis_setup):
        ctx, rootfs, tools, scanners = analysis_setup
        binaries = {**scanners(), "grype": _fake_tool(tools, "grype", {"": "boom"}, exit_code=1)}
        analysis = _analyse(ctx, rootfs, binaries)
        assert analysis.rows[0]["status"] == "partial" and "grype failed" in analysis.rows[0]["detail"]
        assert analysis.covered["grype"] == [] and len(analysis.covered["trivy"]) == 1

    def test_a_scanner_timeout_fails_that_scanner_not_the_scan(self, analysis_setup, monkeypatch):
        from src.posture import scanning

        ctx, rootfs, _, scanners = analysis_setup
        binaries = scanners()
        real = scanning.run_command

        def slow_grype(argv, **kwargs):
            if argv[0] == str(binaries["grype"]):
                raise subprocess.TimeoutExpired(argv, 900)
            return real(argv, **kwargs)

        monkeypatch.setattr(scanning, "run_command", slow_grype)
        analysis = _analyse(ctx, rootfs, binaries)
        assert analysis.rows[0]["status"] == "partial" and "grype timed out after 900s" in analysis.rows[0]["detail"]

    def test_only_the_selected_scanner_covers_the_host(self, analysis_setup):
        ctx, rootfs, _, scanners = analysis_setup
        analysis = _analyse(ctx, rootfs, scanners(), scanners=("grype",))
        assert analysis.rows[0] == {"host": "rocky9", "status": "scanned", "detail": None, "findings": {"grype": 5}}
        assert analysis.covered["trivy"] == []

    def test_collected_files_are_removed_even_when_analysis_fails(self, tmp_path, monkeypatch):
        from src.posture import scanning
        from src.posture.service import ServiceContext

        home = PostureHome(tmp_path)
        collected = home.runs_dir / RUN_ID / "collected"
        (collected / "h").mkdir(parents=True)
        monkeypatch.setattr(scanning, "load_posture_config", lambda home: (_ for _ in ()).throw(OSError("disk")))
        with pytest.raises(OSError):
            scanning._analyse(ServiceContext(home=home), RUN_ID, [], ("trivy",))
        assert not collected.exists()


class TestIngest:
    def test_one_scanner_failing_to_ingest_does_not_lose_the_other(self, analysis_setup, monkeypatch):
        from src.posture import scanning
        from src.posture.errors import FindingsError

        ctx, rootfs, _, scanners = analysis_setup
        analysis = _analyse(ctx, rootfs, scanners())
        sent = []

        def ingest(ctx, content, source, actor, *, sync=True):
            if "(trivy)" in source:
                raise FindingsError("refusing to rewind")
            sent.append(source)
            return {"status": "ingested", "counts": {"observed": 5}, "warning": None}

        monkeypatch.setattr(scanning, "ingest_batch", ingest)
        monkeypatch.setattr(scanning, "active_lock", lambda ctx: load_lockfile())
        result = scanning._ingest(ctx, RUN_ID, analysis, ("trivy", "grype"), "tester")
        assert result["trivy"]["status"] == "failed" and result["grype"]["status"] == "ingested"
        assert sent == [f"posture scan {RUN_ID} (grype)"]


def test_a_scan_refuses_stale_data_before_touching_any_host(configured_home, monkeypatch):
    from src.posture import scanning
    from src.posture.service import ServiceContext

    monkeypatch.setattr(scanning, "_collect_and_analyse", lambda *a, **k: pytest.fail("no host may be contacted"))
    with pytest.raises(vulndb.DataError):
        scanning.scan(ServiceContext.from_env(), "group:linux", "tester")


def test_scanner_data_is_needed_only_when_posix_hosts_are_scanned_for_packages(configured_home, monkeypatch):
    """Seen live: a domain controller's os_packages scan (Microsoft data) refused for stale Trivy data."""
    from src.posture import scanning
    from src.posture.service import ServiceContext

    monkeypatch.setattr(scanning, "_collect_and_analyse", lambda *a, **k: pytest.fail("no POSIX host selected"))
    data = scanning.scan(ServiceContext.from_env(), "host:nonexistent-host", "tester")  # nothing to scan: no refusal
    assert data["results"] == [] and data["runs"] == []


def test_host_ids_that_cannot_name_a_record_are_not_run():
    from src.posture.scanning import _unsafe_ids

    hosts = (_host("ok"), _host("bad", host_id="../../etc/x"), _host("bad2", host_id="a/b"))
    assert [(r["host"], r["status"], r["detail"]) for r in _unsafe_ids(hosts)] == [
        ("bad", "not_run", "host_id_not_usable"),
        ("bad2", "not_run", "host_id_not_usable"),
    ]


def test_nothing_collected_is_used_when_the_run_left_its_selection(tmp_path, monkeypatch):
    from src.posture import scanning
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.service import ServiceContext

    ctx = ServiceContext(home=PostureHome(tmp_path))
    outcome = RunOutcome(RUN_ID, scanning.SCAN_PLAYBOOK, "successful", 0, (HostResult("h", "ok", None),), ("intruder",))
    (tmp_path / "runs" / RUN_ID / "collected" / "h").mkdir(parents=True)
    monkeypatch.setattr(scanning, "_recorded_run", lambda *a, **k: (outcome, None))
    monkeypatch.setattr(scanning, "_analyse", lambda *a, **k: pytest.fail("must not analyse"))
    _, warning, _, analysis = scanning._collect_and_analyse(ctx, None, (_host("h"),), "t", ("trivy",))
    assert "outside the selection" in (warning or "") and analysis.rows == []
    assert not (tmp_path / "runs" / RUN_ID / "collected").exists()


def test_the_collection_playbook_is_read_only_and_bounded():
    from src.posture.executors.runner import BUILTIN_PLAYBOOKS, PLAYBOOK_DIR

    assert "collect_os_packages.yml" in BUILTIN_PLAYBOOKS
    play = (PLAYBOOK_DIR / "collect_os_packages.yml").read_text()
    assert "import_tasks: scope_pin.yml" in play
    assert "posture_collect_paths" in play and "selectattr('stat.isreg')" in play
    assert "selectattr('stat.size', 'le', posture_collect_max_bytes | int)" in play
    assert "become" not in play and "shell" not in play and "command" not in play


def test_request_extravars_cannot_override_enforced_run_variables(tmp_path):
    """Only posture_collect* keys pass, and posture's enforced variables win. (Inventory variables
    cannot override extra vars at all; the live E2E checks that with a real run.)"""
    from src.posture.executors.runner import RunRequest, _invoke

    captured = {}

    class Runner:
        @staticmethod
        def run(**kwargs):
            captured.update(kwargs)

    request = RunRequest(
        RUN_ID,
        "collect_os_packages.yml",
        ("h",),
        (),
        60,
        60,
        pins={"h": {}},
        extravars={
            "posture_collect_paths": ["/etc/os-release"],
            "ansible_ssh_args": "-o StrictHostKeyChecking=no",
            "posture_run_dir": "/evil",
        },
    )
    _invoke(Runner, request, PostureHome(tmp_path), tmp_path, None, {})
    extra = captured["extravars"]
    assert extra["posture_collect_paths"] == ["/etc/os-release"]
    assert "StrictHostKeyChecking=yes" in extra["ansible_ssh_args"] and extra["posture_run_dir"] == str(tmp_path)


def test_operators_may_scan_and_read_data_status_but_not_refresh():
    from src.posture.setup.scripts import OPERATOR_COMMANDS

    assert {"scan", "data status"} <= set(OPERATOR_COMMANDS) and "data refresh" not in OPERATOR_COMMANDS


class TestDoctorAndStep:
    def test_doctor_warns_on_missing_and_fails_on_stale(self, posture_home):
        from src.posture.doctor import _vulnerability_data
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        assert _vulnerability_data(ctx).status == "warn"
        meta = vulndb.cache_dir(ctx.home, "trivy") / "db" / "metadata.json"
        meta.parent.mkdir(parents=True)
        meta.write_text(json.dumps({"UpdatedAt": (NOW - timedelta(days=3)).isoformat()}))
        check = _vulnerability_data(ctx)
        assert check.status == "fail" and "trivy" in check.detail

    def test_the_data_step_waits_for_the_scanners(self, tmp_path):
        from src.posture.setup.answers import resolve_settings
        from src.posture.setup.engine import SetupContext
        from src.posture.setup.steps.data import DataStep

        settings = resolve_settings(
            None, env={"HOME": str(tmp_path), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph")}
        )
        ctx = SetupContext.create(settings, check=True, actor="t")
        assert "not installed" in (DataStep().skip_reason(ctx) or ""), "no downloads before the scanners exist"

    def test_a_partial_refresh_is_still_ledgered(self, tmp_path):
        from src.posture.ledger import read_entries

        home = PostureHome(tmp_path)
        os.makedirs(home.ledger_file.parent, exist_ok=True)
        vulndb.record_refresh(home, "tester", ("trivy",))
        vulndb.record_refresh(home, "tester", ())
        entries = [e for e in read_entries(home.ledger_file) if e["action"] == vulndb.DATA_REFRESHED]
        assert [(e["actor"], e["subject"]) for e in entries] == [("tester", "trivy")]


def test_a_failed_loop_reports_the_items_reason_not_the_loop_summary():
    from src.posture.executors.runner import _failure_details

    class Runner:
        events = [
            {
                "event": "runner_on_unreachable",
                "event_data": {
                    "host": "h",
                    "res": {
                        "msg": "All items completed",
                        "results": [{"msg": "ssh: connect to host port 22: refused"}],
                    },
                },
            }
        ]

    assert _failure_details(Runner) == {"h": "ssh: connect to host port 22: refused"}


class TestScanEndToEndWithStandIns:
    """`scan()` over the shared test inventory and scope: real selection, scope guard, ledger and
    findings store; only the SSH run and the scanner binaries are stood in."""

    def _stand_ins(self, monkeypatch, tmp_path, sbom: str = _sbom(88)):
        from src.posture import scanning
        from src.posture.executors.runner import HostResult, RunOutcome

        tools = tmp_path / "bin"
        tools.mkdir(exist_ok=True)
        binaries = {
            "trivy": _fake_tool(tools, "trivy", {"rootfs": sbom, "sbom": json.dumps(_fixture("trivy-rocky9.json"))}),
            "grype": _fake_tool(tools, "grype", {"": json.dumps(_fixture("grype-rocky9.json"))}),
        }
        calls = []

        class Store:
            def __init__(self, *args):
                pass

            def materialize(self, tool, destination):
                return binaries[tool]

        def recorded_run(ctx, selection, playbook, hosts, actor, extravars=None):
            calls.append((playbook, tuple(h.name for h in hosts), extravars))
            rootfs = ctx.home.runs_dir / RUN_ID / "collected" / "web01.corp.example"
            (rootfs / "etc").mkdir(parents=True)
            (rootfs / "etc" / "os-release").write_text("ID=rocky\n")
            (rootfs / "var" / "lib" / "rpm").mkdir(parents=True)
            (rootfs / "var" / "lib" / "rpm" / "rpmdb.sqlite").write_bytes(b"db")
            results = (HostResult("web01.corp.example", "ok"),)
            return RunOutcome(RUN_ID, playbook, "successful", 0, results), None

        fresh = type("Fresh", (), {"require_fresh": lambda self, *a: None})()
        monkeypatch.setattr(scanning, "_vulndb", lambda ctx: fresh)
        monkeypatch.setattr(scanning, "ToolStore", Store)
        monkeypatch.setattr(scanning, "_recorded_run", recorded_run)
        return calls

    def test_a_mixed_scan_reports_the_windows_ingest_too(self, configured_home, tmp_path, monkeypatch):
        from src.posture import scanning, windows
        from src.posture.service import ServiceContext

        self._stand_ins(monkeypatch, tmp_path)
        msrc_row = {"status": "ingested", "counts": {"observed": 1}, "warning": None}
        monkeypatch.setattr(windows, "scan_windows", lambda c, sel, hosts, actor: (
            {"status": "successful"}, None, [{"host": h.name, "layer": "os_packages", "status": "scanned"} for h in hosts],
            {"msrc": msrc_row}))  # fmt: skip
        data = scanning.scan(ServiceContext.from_env(), "all", "tester@test")
        assert data["ingested"]["msrc"] == msrc_row and data["ingested"]["trivy"]["status"] == "ingested"
        assert {r["host"]: r["status"] for r in data["results"]}["ws01.corp.example"] == "scanned"

    def test_scan_selects_in_scope_hosts_and_ingests_both_scanners(self, configured_home, tmp_path, monkeypatch):
        from src.posture import scanning
        from src.posture.ledger import read_entries
        from src.posture.output import render
        from src.posture.service import ServiceContext

        calls = self._stand_ins(monkeypatch, tmp_path)
        ctx = ServiceContext.from_env()
        data = scanning.scan(ctx, "all", "tester@test")
        (playbook, hosts, extravars) = calls[0]
        assert playbook == "collect_os_packages.yml" and hosts == ("web01.corp.example",)
        assert extravars["posture_collect_max_bytes"] == os_packages.COLLECT_MAX_BYTES
        rows = {r["host"]: (r["status"], r.get("detail")) for r in data["results"]}
        assert rows["web01.corp.example"] == ("scanned", None)
        status, detail = rows["ws01.corp.example"]  # Windows: the msrc collector, refused without Microsoft data
        assert status == "not_run" and "no Microsoft security update data" in detail and "--feed msrc" in detail
        refused = {r["name"] for r in data["refused"]}
        assert {"db01.corp.example", "plc01.corp.example", "ext01.example.net"} <= refused, "never contacted"
        assert data["ingested"]["trivy"]["counts"]["new"] == 3 and data["ingested"]["grype"]["status"] == "ingested"
        assert data["standing"]["active"] > 0 and data["standing"]["hosts"] == 1
        assert not (ctx.home.runs_dir / RUN_ID / "collected").exists()
        actions = [e["action"] for e in read_entries(ctx.home.ledger_file)]
        assert actions.count("findings_ingested") == 2, "one ledgered ingest per scanner"
        assert "web01.corp.example" in render("scan", data, "json")
        assert "SCANNED  web01.corp.example" in render("scan", data, "table")
        summary = render("scan", data, "summary")  # names only the hosts that need attention
        assert summary.startswith("all: 1 scanned, 1 not, 4 refused") and "ws01.corp.example" in summary

    def test_an_empty_package_list_retires_nothing(self, configured_home, tmp_path, monkeypatch):
        from src.posture import scanning
        from src.posture.service import ServiceContext

        self._stand_ins(monkeypatch, tmp_path)
        ctx = ServiceContext.from_env()
        first = scanning.scan(ctx, "host:web01.corp.example", "t")["standing"]["active"]
        tools = tmp_path / "bin"
        for path in tools.iterdir():
            path.unlink()
        monkeypatch.undo()
        os.environ["CROWDSENTINEL_POSTURE_HOME"] = str(configured_home)
        self._stand_ins(monkeypatch, tmp_path, sbom=_sbom(0))
        second = scanning.scan(ctx, "host:web01.corp.example", "t")
        assert second["results"][0]["status"] == "failed" and second["ingested"] == {}
        from src.posture.findings.store import Filters, FindingsStore

        still = FindingsStore(ctx.home.findings_db).query("default", Filters(limit=1))["total"]
        assert first > 0 and still == first


class TestScanWithTheSoftwareInventory:
    """The whole `scan()` with an inventory: real selection, analysis, mixed-layer batches and the
    findings store; only the SSH runs and the scanner binaries are stood in."""

    INVENTORY = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "operating-system", "name": "rocky", "version": "9.8"},
        {"type": "library", "name": "demo-widgets", "version": "2.3.4", "purl": "pkg:npm/demo-widgets@2.3.4",
         "properties": [{"name": "syft:location:0:path", "value": "srv/app/package-lock.json"}]}]})  # fmt: skip

    def _reports(self, vulnerable: bool) -> tuple[str, str]:
        trivy = {"Metadata": {"OS": {"Family": "rocky", "Name": "9.8"}}, "Results": [{"Vulnerabilities": [
            {"VulnerabilityID": "CVE-2099-0301", "PkgName": "demo-widgets", "InstalledVersion": "2.3.4",
             "FixedVersion": "2.3.5", "Severity": "HIGH", "PkgIdentifier": {"PURL": "pkg:npm/demo-widgets@2.3.4"}}]
            if vulnerable else []}]}  # fmt: skip
        grype = {"distro": {"name": "rocky", "version": "9.8"}, "matches": [
            {"vulnerability": {"id": "GHSA-demo-0301-0301", "severity": "High", "fix": {"state": "fixed", "versions": ["2.3.5"]}},
             "relatedVulnerabilities": [{"id": "CVE-2099-0301"}],
             "artifact": {"name": "demo-widgets", "version": "2.3.4", "purl": "pkg:npm/demo-widgets@2.3.4"}}]
            if vulnerable else []}  # fmt: skip
        return json.dumps(trivy), json.dumps(grype)

    def _stand_ins(self, monkeypatch, tmp_path, vulnerable: bool, status: str = "rc=0 uid=0 arch=x86_64", run: int = 1):
        from src.posture import app_inventory, scanning

        tmp_path.mkdir(parents=True, exist_ok=True)
        TestScanEndToEndWithStandIns()._stand_ins(monkeypatch, tmp_path)
        tools = tmp_path / "bin"
        for tool, report in zip(("trivy", "grype"), self._reports(vulnerable), strict=True):
            (tools / f"{tool}.app.json").write_text(report)
            os.replace(tools / tool, tools / f"{tool}-os")
            (tools / tool).write_text(
                "#!/bin/sh\n"
                f'case "$*" in *applications.cdx.json*) cat "{tools}/{tool}.app.json";; '
                f'*) exec "{tools}/{tool}-os" "$@";; esac\n'
            )
            (tools / tool).chmod(0o755)
        os_run = scanning._recorded_run

        def recorded_run(ctx, selection, playbook, hosts, actor, extravars=None, inputs=None, timeouts=None):
            from src.posture.executors.runner import HostResult, RunOutcome

            if playbook != app_inventory.PLAYBOOK:  # each scan its own run id: a batch is imported once
                import dataclasses

                outcome, warning = os_run(ctx, selection, playbook, hosts, actor, extravars)
                run_id = f"{RUN_ID[:-1]}{run}"
                os.replace(ctx.home.runs_dir / RUN_ID, ctx.home.runs_dir / run_id)
                return dataclasses.replace(outcome, run_id=run_id), warning
            folder = ctx.home.runs_dir / "inv1" / "collected" / "web01.corp.example"
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "inventory.status").write_text(status)
            (folder / "inventory.cdx.json").write_text(self.INVENTORY)
            outputs = {h.name: {"fetch": {"failed": False}} for h in hosts}
            return RunOutcome("inv1", playbook, "successful", 0, tuple(HostResult(h.name, "ok") for h in hosts),
                              outputs=outputs), None  # fmt: skip

        class Store:
            def __init__(self, *args):
                pass

            def materialize(self, tool, into, platform):
                (into / "syft").write_text("stand-in")
                return into / "syft"

        monkeypatch.setattr(scanning, "_recorded_run", recorded_run)
        monkeypatch.setattr(app_inventory, "ToolStore", Store)

    def _app_findings(self, ctx):
        from src.posture.findings.store import Filters, FindingsStore

        states = ("new", "open", "reopened", "fixed")
        return FindingsStore(ctx.home.findings_db).query(
            "default", Filters(layers=("app_dependencies",), states=states)
        )

    def test_one_batch_per_scanner_carries_both_layers_and_only_complete_coverage_retires(
        self, configured_home, tmp_path, monkeypatch
    ):
        from src.posture import scanning
        from src.posture.service import ServiceContext

        self._stand_ins(monkeypatch, tmp_path, vulnerable=True)
        ctx = ServiceContext.from_env()
        first = scanning.scan(ctx, "host:web01.corp.example", "t")
        (row,) = [r for r in first["results"] if r["host"] == "web01.corp.example"]
        assert row["status"] == "scanned" and "applications: 1 components (npm 1)" in row["detail"]
        (finding,) = self._app_findings(ctx)["findings"]
        assert (
            finding["vulnerability"]["id"] == "CVE-2099-0301"
            and finding["package"]["path"] == "/srv/app/package-lock.json"
        )
        assert sorted(s["scanner"] for s in finding["posture"]["sources"]) == ["grype", "trivy"], "one finding, both"
        os_active = first["standing"]["active"] - 1

        monkeypatch.undo()
        os.environ["CROWDSENTINEL_POSTURE_HOME"] = str(configured_home)
        self._stand_ins(monkeypatch, tmp_path / "partial", vulnerable=False, status="rc=0 uid=1001 arch=x86_64", run=2)
        scanning.scan(ctx, "host:web01.corp.example", "t")
        assert self._app_findings(ctx)["findings"][0]["posture"]["state"] != "fixed", "partial: nothing retired"

        monkeypatch.undo()
        os.environ["CROWDSENTINEL_POSTURE_HOME"] = str(configured_home)
        self._stand_ins(monkeypatch, tmp_path / "complete", vulnerable=False, run=3)
        third = scanning.scan(ctx, "host:web01.corp.example", "t")
        assert self._app_findings(ctx)["findings"][0]["posture"]["state"] == "fixed", (
            third["results"],
            third["ingested"],
        )
        assert third["standing"]["active"] == os_active, "the OS findings are untouched by the application layer"


class TestDataCommands:
    class _Db:
        def __init__(self, statuses, fail=None):
            self.statuses, self.fail = statuses, fail

        def status(self, *_args):
            return self.statuses

        def refresh(self, _run, tools=("trivy", "grype")):
            if self.fail:
                raise self.fail
            return list(tools)

    class _Feeds(_Db):
        def default_feeds(self):
            return ("kev", "epss", "vulnrichment")

        def refresh(self, _now, feeds=("kev", "epss", "vulnrichment")):
            if self.fail:
                raise self.fail
            return [{"feed": f, "sha256": "0" * 64, "records": 1} for f in feeds]

    def _statuses(self, built):
        return [vulndb.DbStatus(t, built, timedelta(hours=24)) for t in ("trivy", "grype")]

    def _feeds(self, built):
        from src.posture.enrich.feeds import FeedStatus

        return [FeedStatus(f, built, timedelta(hours=48)) for f in ("kev", "epss", "vulnrichment")]

    def _stub(self, monkeypatch, databases, feeds):
        from src.posture.data import commands

        monkeypatch.setattr(commands, "vulndb", lambda ctx: databases)
        monkeypatch.setattr(commands, "feeds", lambda ctx: feeds)
        return commands

    def test_status_and_refresh_cover_databases_and_feeds(self, posture_home, monkeypatch):
        from src.posture.ledger import read_entries
        from src.posture.output import render
        from src.posture.service import ServiceContext

        recent = NOW - timedelta(hours=2)
        commands = self._stub(monkeypatch, self._Db(self._statuses(recent)), self._Feeds(self._feeds(recent)))
        ctx = ServiceContext.from_env()
        status = commands.data_status(ctx)
        assert status["fresh"] and status["scan_ready"]
        assert [(d["db"], d["kind"]) for d in status["databases"]][::2] == [
            ("trivy", "database"),
            ("kev", "feed"),
            ("vulnrichment", "feed"),
        ]
        assert "fresh" in render("data", status, "summary") and "FRESH" in render("data", status, "table")
        assert commands.data_refresh(ctx, "admin")["refreshed"] == ["trivy", "grype", "kev", "epss", "vulnrichment"]
        assert [e["subject"] for e in read_entries(ctx.home.ledger_file)] == ["trivy,grype", "kev,epss,vulnrichment"]
        assert commands.data_refresh(ctx, "admin", ("feeds",))["refreshed"] == ["kev", "epss", "vulnrichment"]

    def test_stale_feeds_do_not_stop_scans(self, posture_home, monkeypatch):
        from src.posture.service import ServiceContext

        commands = self._stub(monkeypatch, self._Db(self._statuses(NOW)), self._Feeds(self._feeds(None)))
        status = commands.data_status(ServiceContext.from_env())
        assert status["scan_ready"] and not status["fresh"]

    def test_a_partial_refresh_is_ledgered_and_raised(self, posture_home, monkeypatch):
        from src.posture.enrich.feeds import FeedError
        from src.posture.ledger import read_entries
        from src.posture.service import ServiceContext

        failure = FeedError("vulnrichment feed refresh failed: offline", ("kev", "epss"))
        commands = self._stub(monkeypatch, self._Db(self._statuses(NOW)), self._Feeds(self._feeds(None), failure))
        ctx = ServiceContext.from_env()
        with pytest.raises(FeedError):
            commands.data_refresh(ctx, "admin")
        assert [e["subject"] for e in read_entries(ctx.home.ledger_file)] == ["trivy,grype", "kev,epss"]
        assert "missing" in render_summary(commands.data_status(ctx))

    def test_the_data_step_refreshes_what_is_stale_and_records_it(self, tmp_path, monkeypatch):
        from src.posture.ledger import read_entries
        from src.posture.setup.answers import resolve_settings
        from src.posture.setup.engine import SetupContext, StepError
        from src.posture.setup.steps.data import DataStep

        settings = resolve_settings(
            None, env={"HOME": str(tmp_path), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph")}
        )
        ctx = SetupContext.create(settings, check=False, actor="admin")
        os.makedirs(ctx.home.ledger_file.parent, exist_ok=True)
        step = DataStep()
        old = ctx.now() - timedelta(hours=60)
        monkeypatch.setattr(step, "_scanners_ready", lambda ctx: True)
        monkeypatch.setattr(step, "_db", lambda ctx: self._Db(self._statuses(old)))
        monkeypatch.setattr(step, "_feeds", lambda ctx: self._Feeds(self._feeds(old)))
        changes = step.plan(ctx)
        assert [c.target for c in changes] == ["trivy", "grype", "kev", "epss", "vulnrichment"]
        step.apply(ctx, changes)
        assert "kev" in step.describe(ctx)
        failure = vulndb.DataError("grype database refresh failed", ("trivy",))
        monkeypatch.setattr(step, "_db", lambda ctx: self._Db(self._statuses(old), failure))
        with pytest.raises(StepError, match="grype"):
            step.apply(ctx, changes)
        subjects = [e["subject"] for e in read_entries(ctx.home.ledger_file) if e["action"] == vulndb.DATA_REFRESHED]
        assert subjects == ["trivy,grype", "kev,epss,vulnrichment", "trivy"]
        fresh = ctx.now() - timedelta(hours=1)
        monkeypatch.setattr(step, "_db", lambda ctx: self._Db(self._statuses(fresh)))
        monkeypatch.setattr(step, "_feeds", lambda ctx: self._Feeds(self._feeds(fresh)))
        assert step.plan(ctx) == ()


def render_summary(data):
    from src.posture.output import render

    return render("data", data, "summary")

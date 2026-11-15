"""The binaries layer (src/posture/checksec.py, src/posture/scanners/checksec.py, collect_checksec.yml)."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.posture import checksec as layer
from src.posture.scanners import checksec


def _entry(nx="NX enabled", pie="PIE Enabled", relro="Full RELRO", canary="Canary Found", rpath="No RPATH",
           runpath="No RUNPATH") -> dict:  # fmt: skip
    values = {"nx": nx, "pie": pie, "relro": relro, "canary": canary, "rpath": rpath, "runpath": runpath}
    return {key: {"value": value, "status": "green"} for key, value in values.items()}


MANIFEST = [
    "0|service|1000|/usr/sbin/sshd",
    "1|setid|2000|/usr/bin/legacy-helper",
    "2|service|30|/opt/app/bin/server",
    "3|setid|abc|/usr/bin/x",
    "4|other|10|/usr/bin/y",
    "5|service|10|relative/path",
    "6|service|10|/usr/../etc/shadow",
    "garbage",
]


def test_manifest_keeps_only_well_formed_entries():
    files = checksec.manifest(MANIFEST)
    assert set(files) == {"0", "1", "2"} and files["1"] == {
        "path": "/usr/bin/legacy-helper",
        "setid": True,
        "size": 2000,
    }


def test_findings_per_missing_mitigation_with_setid_weighing_more():
    files = checksec.manifest(MANIFEST)
    results = [
        {"name": "/tmp/x/files/0", "checks": _entry()},
        {"name": "/tmp/x/files/1", "checks": _entry(nx="NX disabled", pie="PIE Disabled", canary="No Canary Found")},
        {"name": "/tmp/x/files/2", "checks": _entry(relro="No RELRO", runpath="RUNPATH [/tmp/evil] (nonexistent)")},
        {"name": "/tmp/x/files/9", "checks": _entry(nx="NX disabled")},
        {"name": "/tmp/x/files/0", "checks": "not a mapping"},
    ]
    found = {f["rule"]["id"]: f["rule"]["severity"] for f in checksec.findings("h1", results, files)}
    assert found == {
        "checksec.nx:/usr/bin/legacy-helper": "high",
        "checksec.pie:/usr/bin/legacy-helper": "medium",
        "checksec.canary:/usr/bin/legacy-helper": "medium",
        "checksec.relro:/opt/app/bin/server": "low",
        "checksec.runpath:/opt/app/bin/server": "low",
    }, "file 9 was not ours; a hardened sshd has none"


@pytest.mark.parametrize(
    ("value", "risky"),
    [
        ("RUNPATH [/usr/libexec/sudo]", False),
        ("RUNPATH [/usr/lib/x86_64-linux-gnu/systemd]", False),
        ("RPATH [/usr/lib64:/lib64]", False),
        ("RUNPATH [/tmp/evil] (nonexistent)", True),
        ("RUNPATH [/usr/lib/absent-here] (nonexistent)", False),
        ("RUNPATH [$ORIGIN/../lib]", True),
        ("RUNPATH [lib]", True),
        ("RUNPATH [/opt/vendor/lib]", True),
        ("RUNPATH [/usr/libevil]", True),
        ("RUNPATH set", True),
    ],
)
def test_only_search_paths_someone_else_could_fill_are_findings(value, risky):
    assert checksec.risky_search_path(value) is risky


def test_run_checksec_reads_json_and_reports_failures(tmp_path):
    fake = tmp_path / "checksec"
    fake.write_text('#!/bin/sh\nprintf \'[{"name": "%s/0", "checks": {}}]\' "$2"\n')
    fake.chmod(0o755)
    (tmp_path / "files").mkdir()
    assert checksec.run_checksec(str(fake), tmp_path / "files", tmp_path) == [
        {"name": f"{tmp_path}/files/0", "checks": {}}
    ]
    fake.write_text("#!/bin/sh\nexit 4\n")
    with pytest.raises(checksec.ChecksecError, match="exited 4"):
        checksec.run_checksec(str(fake), tmp_path / "files", tmp_path)
    fake.write_text("#!/bin/sh\necho nope\n")
    with pytest.raises(checksec.ChecksecError, match="no JSON"):
        checksec.run_checksec(str(fake), tmp_path / "files", tmp_path)


def _listings(manifest: list[str]) -> dict:
    """Raw listings consistent with a manifest: services from ExecStart, setuid files from find."""
    service = [line.split("|")[3] for line in manifest if line.split("|")[1] == "service"]
    setid = [line.split("|")[3] for line in manifest if line.split("|")[1] == "setid"]
    return {"units": {"rc": 0, "stdout": "x.service loaded active running x\n"},
            "exec": {"rc": 0, "stdout": "".join(f"{{ path={p} ; argv[]={p} ; }}\n" for p in service)},
            "setid": {"rc": 0, "stdout": "\n".join(setid)}}  # fmt: skip


def test_candidates_follow_the_playbooks_rules():
    exec_out = "{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; }\n{ path=/usr/bin/../../etc/x ; }\n"
    assert checksec.candidates(exec_out, "/usr/bin/sudo\n/usr/bin/sudo\nrelative\n/usr/bin/a b\n") == [
        "/usr/sbin/sshd", "/usr/bin/sudo"]  # fmt: skip


class TestLayer:
    def _hosts(self, *names):
        from src.posture.inventory.models import Host

        return tuple(Host(name=n, host_id=n, fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
                          connection=None) for n in names)  # fmt: skip

    def _run(self, monkeypatch, tmp_path, manifest: list[str], fetched: dict[str, bytes], results: list, run: int = 1,
             failed: tuple[str, ...] = (), listings: dict | None = None, broken: bool = False):  # fmt: skip
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        run_id = f"20261114T00000{run}Z-0000abcd"
        seen = {}

        def fake_run(context, selection, playbook, hosts, actor, extravars):
            assert playbook == "collect_checksec.yml"
            seen.update(extravars)
            folder = context.home.runs_dir / run_id / "collected" / "h1" / "files"
            folder.mkdir(parents=True, exist_ok=True)
            for index, data in fetched.items():
                (folder / index).write_bytes(data)
            status = [{"failed": str(i) in failed or str(i) not in fetched} for i in range(len(manifest))]
            raw = _listings(manifest) if listings is None else listings
            outputs = {"h1": {**raw, "files": {"results": [{"msg": line} for line in manifest]},
                              "fetched": {"results": status}}}  # fmt: skip
            return RunOutcome(run_id, playbook, "successful", 0, (HostResult("h1", "ok"),), (), outputs), None

        def fake_checksec(binary, directory, workdir):
            if broken:
                raise OSError(8, "Exec format error")
            seen["inputs"] = sorted(p.name for p in directory.iterdir())
            return results

        tools = type(
            "Tools", (), {"materialize": lambda self, t, d: d / "checksec", "version": lambda self, t: "3.2.0"}
        )()
        monkeypatch.setattr(layer, "_recorded_run", fake_run)
        monkeypatch.setattr(layer, "_tool_store", lambda c: (tools, None))
        monkeypatch.setattr(checksec, "run_checksec", fake_checksec)
        summary, warning, rows, ingested = layer.scan_binaries(ctx, None, self._hosts("h1"), "tester")
        assert not (ctx.home.runs_dir / run_id / "collected").exists(), "fetched binaries are removed"
        return rows[0], ingested, {**seen, "warning": warning}

    def test_every_candidate_arrived_is_complete_and_retires(self, configured_home, monkeypatch, tmp_path):
        manifest = ["0|service|4|/usr/sbin/sshd", "1|setid|4|/usr/bin/helper"]
        bad = [{"name": "x/1", "checks": _entry(nx="NX disabled")}]
        row, ingested, seen = self._run(monkeypatch, tmp_path, manifest, {"0": b"ELF0", "1": b"ELF1"}, bad)
        assert seen["posture_collect_max_files"] == layer.MAX_FILES and seen["inputs"] == ["0", "1"]
        assert seen["posture_collect_budget_bytes"] == layer.MAX_HOST_BYTES, "the playbook caps a host's total"
        assert row["status"] == "scanned" and row["findings"] == {"hardening": 1} and "1 setuid/setgid" in row["detail"]
        assert ingested["checksec"]["counts"]["new"] == 1
        row, ingested, _ = self._run(monkeypatch, tmp_path, manifest, {"0": b"ELF0", "1": b"ELF1"}, [], run=2)
        assert ingested["checksec"]["counts"]["fixed"] == 1

    def test_a_missing_or_resized_file_makes_it_partial(self, configured_home, monkeypatch, tmp_path):
        manifest = ["0|service|4|/usr/sbin/sshd", "1|setid|4|/usr/bin/helper", "2|setid|4|/usr/bin/other"]
        row, _, seen = self._run(monkeypatch, tmp_path, manifest, {"0": b"ELF0", "1": b"grown!"}, [])
        assert seen["inputs"] == ["0"], "a file whose size differs from the host's listing is not used"
        assert row["status"] == "partial" and "2 of 3 files not checked" in row["detail"]

    def test_a_file_whose_fetch_failed_is_never_used(self, configured_home, monkeypatch, tmp_path):
        manifest = ["0|service|4|/usr/sbin/sshd", "1|setid|4|/usr/bin/helper"]
        row, _, seen = self._run(monkeypatch, tmp_path, manifest, {"0": b"ELF0", "1": b"ELF1"}, [], failed=("1",))
        assert seen["inputs"] == ["0"] and row["status"] == "partial", "a checksum mismatch leaves the file behind"

    def test_a_file_the_playbook_left_out_keeps_its_findings(self, configured_home, monkeypatch, tmp_path):
        """chmod 4711 on a setuid file: the scan identity can no longer read it, the playbook drops it."""
        manifest = ["0|service|4|/usr/sbin/sshd"]
        listings = {**_listings(manifest), "setid": {"rc": 0, "stdout": "/usr/bin/unreadable"}}
        bad = [{"name": "x/0", "checks": _entry(pie="PIE Disabled")}]
        self._run(monkeypatch, tmp_path, manifest, {"0": b"ELF0"}, bad)
        row, ingested, _ = self._run(monkeypatch, tmp_path, manifest, {"0": b"ELF0"}, [], listings=listings, run=2)
        assert row["status"] == "partial" and "1 of 2 files not checked" in row["detail"]
        assert ingested["checksec"]["counts"]["fixed"] == 0

    @pytest.mark.parametrize(
        ("change", "complete"),
        [
            ({"units": {"rc": 1, "stderr": "Failed to connect to bus: Connection timed out"}}, False),
            ({"units": {"rc": 1, "stderr": "System has not been booted with systemd as init system (PID 1)."}}, True),
            ({"setid": {"rc": 1, "stdout": "/usr/bin/helper", "stderr": "find: '/opt/x': Permission denied"}}, False),
            ({"exec": {"rc": 1, "stdout": "{ path=/usr/sbin/sshd ; }"}}, False),
            ({"setid": {"rc": 0, "stdout": "/usr/bin/helper", "truncated": True}}, False),
        ],
        ids=["units-failed", "no-systemd", "find-denied", "exec-failed", "cut"],
    )
    def test_listings_that_did_not_finish_cleanly_make_it_partial(self, configured_home, monkeypatch, tmp_path,
                                                                    change, complete):  # fmt: skip
        manifest = ["0|service|4|/usr/sbin/sshd", "1|setid|4|/usr/bin/helper"]
        row, _, _ = self._run(monkeypatch, tmp_path, manifest, {"0": b"ELF0", "1": b"ELF1"}, [],
                              listings={**_listings(manifest), **change})  # fmt: skip
        assert (row["status"] == "scanned") is complete

    def test_a_controller_error_fails_every_reached_host(self, configured_home, monkeypatch, tmp_path):
        manifest = ["0|service|4|/usr/sbin/sshd"]
        row, ingested, seen = self._run(monkeypatch, tmp_path, manifest, {"0": b"ELF0"}, [], broken=True)
        assert row["status"] == "failed" and "Exec format error" in seen["warning"] and ingested == {}

    def test_nothing_to_check_is_a_clean_scan(self, configured_home, monkeypatch, tmp_path):
        row, ingested, _ = self._run(monkeypatch, tmp_path, [], {}, [])
        assert row["status"] == "scanned" and ingested["checksec"]["counts"]["observed"] == 0, "complete, so retires"


def test_the_playbook_is_read_only_and_scope_pinned():
    import yaml

    play = yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/collect_checksec.yml").read_text()
    )[0]
    assert play["pre_tasks"][0]["ansible.builtin.import_tasks"] == "scope_pin.yml"
    modules = {key for task in play["tasks"] for key in task if key.startswith("ansible.builtin.")}
    assert modules <= {"ansible.builtin.command", "ansible.builtin.stat", "ansible.builtin.set_fact",
                       "ansible.builtin.debug", "ansible.builtin.fetch"}  # fmt: skip
    commands = [t["ansible.builtin.command"]["argv"] for t in play["tasks"] if "ansible.builtin.command" in t]
    assert all(isinstance(c, str) or c[0] in {"systemctl", "find"} for c in commands)
    assert not any(task.get("become") for task in play["tasks"])
    fetch = next(t for t in play["tasks"] if "ansible.builtin.fetch" in t)
    assert fetch.get("ignore_errors") is True and "failed_when" not in fetch, "failed_when: false would clear `failed`"

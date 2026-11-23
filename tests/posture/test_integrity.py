"""P3 slice 1: integrity and hardening checks (src/posture/scanners/integrity.py) on outputs in the
formats seen on Debian 12, Ubuntu 24.04 and Rocky 9 as a non-root scan user; the runner's
`collect:` outputs; the scan's layers; the leads export. The live run (planted unowned SUID,
modified binaries, unsigned sources, world-writable directory; then fixed) is in the commit."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.posture.scanners import integrity

DEBIAN_SUID = "/usr/bin/su\n/usr/bin/mount\n/usr/lib/openssh/ssh-keysign\n/usr/local/bin/sneaky\n"
RPM_SUID = "/usr/bin/su\n/usr/libexec/utempter/utempter\n/opt/tool/runme\n"


def _owners(answers: dict[str, int], stdout: dict[str, str] | None = None) -> dict:
    """The `collect: owners` loop: one lookup per path, rc 0 = owned (as dpkg-query -S / rpm -qf)."""
    stdout = stdout or {}
    return {
        "results": [{"item": p, "rc": rc, "stdout": stdout.get(p, ""), "failed": False} for p, rc in answers.items()]
    }


# Debian 12 (merged /usr, database not migrated): /usr/bin/su is not found, its alias /bin/su is
DEBIAN_OWNERS = _owners(
    {
        "/usr/bin/su": 1,
        "/bin/su": 0,
        "/usr/bin/mount": 1,
        "/bin/mount": 0,
        "/usr/lib/openssh/ssh-keysign": 0,
        "/lib/openssh/ssh-keysign": 1,
        "/usr/local/bin/sneaky": 1,
    }
)
RPM_OWNERS = _owners({"/usr/bin/su": 0, "/usr/libexec/utempter/utempter": 0, "/opt/tool/runme": 1})
DPKG_VERIFY = "??5??????   /bin/hostname\n??5?????? c /etc/ssh/sshd_config\n"
RPM_VERIFY = (
    ".M.......    /\n..?......  c /etc/libaudit.conf\n..?......    /usr/sbin/unix_update\n"
    "........P    /usr/bin/newuidmap\nS.5......  c /etc/dnf/dnf.conf\nS.5......    /usr/bin/write\n"
    "missing     /usr/share/doc/x\n"
)


def _out(stdout: str = "", rc: int = 0) -> dict:
    return {"stdout": stdout, "rc": rc, "content": "", "item": "", "skipped": False, "failed": False}


def _slurped(files: dict[str, str | None]) -> dict:
    results = [
        {
            "item": path,
            "content": base64.b64encode(text.encode()).decode() if text is not None else "",
            "failed": text is None,
        }
        for path, text in files.items()
    ]
    return {**_out(), "results": results}


class TestIntegrity:
    def test_unowned_suid_is_merged_usr_aware_on_debian(self):
        found = integrity.unowned_suid("h", {"suid": _out(DEBIAN_SUID), "owners": DEBIAN_OWNERS})
        assert [f["package"]["path"] for f in found] == ["/usr/local/bin/sneaky"]
        assert found[0]["rule"]["id"] == "integrity.unowned_suid" and found[0]["layer"] == "integrity"

    def test_unowned_suid_from_rpm(self):
        found = integrity.unowned_suid("h", {"suid": _out(RPM_SUID), "owners": RPM_OWNERS})
        assert [f["package"]["path"] for f in found] == ["/opt/tool/runme"]

    def test_glob_names_and_diversions_are_never_taken_as_owned(self):
        suid = "/usr/bin/x*\n/usr/bin/diverted\n"
        owners = _owners(
            {"/usr/bin/x*": 0, "/usr/bin/diverted": 0}, {"/usr/bin/diverted": "local diversion from: /usr/bin/diverted"}
        )
        found = integrity.unowned_suid("h", {"suid": _out(suid), "owners": owners})
        assert sorted(f["package"]["path"] for f in found) == ["/usr/bin/diverted", "/usr/bin/x*"]

    def test_newline_pieces_never_become_options(self):
        """A file named "/home/u/x\\n--pipe=cmd": the playbook keeps only lines starting with /, one
        lookup each after `--`; the parser reports what it could not attribute."""
        suid = "/home/u/x\n--pipe=touch PWNED\n"
        found = integrity.unowned_suid("h", {"suid": _out(suid), "owners": _owners({"/home/u/x": 1})})
        assert [f["package"]["path"] for f in found] == ["/home/u/x"]
        play = (Path(integrity.__file__).parents[1] / "ansible" / "playbooks" / "collect_integrity.yml").read_text()
        assert "select('match', '^/')" in play and 'dpkg-query -S -- "$p"' in play and 'rpm -qf -- "$p"' in play

    def test_no_owner_answer_means_no_claim(self):
        assert integrity.unowned_suid("h", {"suid": _out(DEBIAN_SUID)}) == [], "owners not collected: not judged"

    def test_only_content_changes_of_package_files_are_leads(self):
        debian = integrity.modified_package_files("h", {"verify": _out(DPKG_VERIFY, rc=1)})
        rocky = integrity.modified_package_files("h", {"verify": _out(RPM_VERIFY, rc=1)})
        assert [f["package"]["path"] for f in debian] == ["/bin/hostname"], "config file changes are expected"
        assert [f["package"]["path"] for f in rocky] == ["/usr/bin/write"], "?, P, mode-only and missing are not"


class TestHardening:
    def test_unsigned_apt_sources_one_line_and_deb822(self):
        files = {
            "/etc/apt/sources.list.d/sketchy.list": "deb [trusted=yes] http://example.invalid/debian bookworm main\n# deb [trusted=yes] http://ignored\n",
            "/etc/apt/sources.list.d/debian.sources": "Types: deb\nURIs: http://deb.debian.org/debian\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n",
            "/etc/apt/sources.list.d/other.sources": "Types: deb\nURIs: http://x.invalid\nAllow-Insecure: yes\n",
            "/etc/apt/sources.list": None,
        }
        found = integrity.repo_trust("h", {"repos": _slurped(files)})
        assert sorted(f["package"]["path"] for f in found) == [
            "/etc/apt/sources.list.d/other.sources",
            "/etc/apt/sources.list.d/sketchy.list",
        ]

    def test_dnf_gpgcheck_inherits_from_main_and_sslverify(self):
        repo = "[ok]\nbaseurl=https://a\n[off]\nbaseurl=https://b\ngpgcheck=False\nsslverify=0\n[disabled]\nenabled=False\ngpgcheck=0\n"
        with_main = {"/etc/dnf/dnf.conf": "[main]\ngpgcheck=1\n", "/etc/yum.repos.d/x.repo": repo}
        found = integrity.repo_trust("h", {"repos": _slurped(with_main)})
        assert sorted((f["rule"]["id"], f["package"]["path"]) for f in found) == [
            ("hardening.repo_tls_unverified", "/etc/yum.repos.d/x.repo [off]"),
            ("hardening.repo_unsigned", "/etc/yum.repos.d/x.repo [off]"),
        ]
        no_main = integrity.repo_trust(
            "h", {"repos": _slurped({"/etc/yum.repos.d/x.repo": "[ok]\nbaseurl=https://a\n"})}
        )
        assert [f["rule"]["id"] for f in no_main] == ["hardening.repo_unsigned"], "dnf's own default is gpgcheck off"

    def test_world_writable_and_mac(self):
        assert [
            f["package"]["path"] for f in integrity.world_writable("h", {"world_writable": _out("/srv/drop\n")})
        ] == ["/srv/drop"]
        enforcing = _slurped({"/sys/module/apparmor/parameters/enabled": "Y\n", "/sys/fs/selinux/enforce": None})
        assert integrity.mac_status("h", {"mac": enforcing}) == []
        neither = _slurped({"/sys/module/apparmor/parameters/enabled": None, "/sys/fs/selinux/enforce": "0"})
        assert [f["rule"]["id"] for f in integrity.mac_status("h", {"mac": neither})] == ["hardening.mac_disabled"]


class TestCompleteness:
    def _all(self, **overrides) -> dict:
        outputs = {
            "suid": _out(DEBIAN_SUID),
            "owners": DEBIAN_OWNERS,
            "verify": _out(DPKG_VERIFY, rc=1),
            "world_writable": _out(""),
            "repo_count": {**_out(), "msg": "1 0"},
            "repos": _slurped({}),
            "mac": _slurped({}),
        }
        return {**outputs, **overrides}

    def test_everything_reported_is_complete(self):
        assert integrity.observations("h", self._all())[1] == []

    def test_a_non_root_find_that_only_hit_unreadable_dirs_is_complete(self):
        denied = {**_out(DEBIAN_SUID, rc=1), "stderr": "find: '/root': Permission denied\n"}
        assert integrity.observations("h", self._all(suid=denied), {"/usr/local/bin/sneaky"})[1] == []

    def test_a_held_lead_under_an_unreadable_dir_blocks_retirement(self):
        denied = {**_out("", rc=1), "stderr": "find: '/srv/hidden': Permission denied\n"}
        _, missing = integrity.observations("h", self._all(suid=denied), {"/srv/hidden/x"})
        assert any("could not read where held leads are: /srv/hidden/x" in m for m in missing)

    @pytest.mark.parametrize(
        "suid",
        [
            {**_out("", rc=None), "msg": "The command action failed to execute in the expected time frame (480)"},
            {**_out(DEBIAN_SUID, rc=1), "stderr": "find: '/x': Input/output error\n"},
            {**_out(DEBIAN_SUID, rc=2)},
            {**_out(DEBIAN_SUID), "truncated": True},
        ],
    )
    def test_a_collector_that_did_not_finish_is_partial(self, suid):
        assert any(m.startswith("suid:") for m in integrity.observations("h", self._all(suid=suid))[1])

    def test_an_unverifiable_held_lead_blocks_retirement(self):
        verify = _out("..?......    /usr/bin/write\n", rc=1)
        _, missing = integrity.observations("h", self._all(verify=verify), {"/usr/bin/write"})
        assert any(m.startswith("verify: could not check held leads") for m in missing)

    def test_unread_repo_files_and_capped_checks_are_partial(self):
        _, missing = integrity.observations("h", self._all(repo_count={**_out(), "msg": "3 1"}))
        assert any(m.startswith("repos:") for m in missing)
        many = _out("\n".join(f"/srv/d{i}" for i in range(integrity.MAX_PER_CHECK + 5)))
        found, missing = integrity.observations("h", self._all(world_writable=many))
        assert sum(f["rule"]["id"] == "hardening.world_writable_dir" for f in found) == integrity.MAX_PER_CHECK
        assert any("more than" in m for m in missing)

    def test_a_missing_collector_is_partial(self):
        outputs = self._all()
        del outputs["verify"]
        assert any(m.startswith("verify:") for m in integrity.observations("h", outputs)[1])


def test_runner_returns_collect_outputs_per_host_only_for_its_hosts():
    from src.posture.executors.runner import _collected_outputs

    class Runner:
        events = [
            {
                "event": "runner_on_ok",
                "event_data": {"host": "a", "task": "collect: suid", "res": {"stdout": "/x", "rc": 0}},
            },
            {
                "event": "runner_on_ok",
                "event_data": {"host": "a", "task": "Posture scope pin", "res": {"stdout": "no"}},
            },
            {
                "event": "runner_on_ok",
                "event_data": {"host": "intruder", "task": "collect: suid", "res": {"stdout": "/y"}},
            },
            {
                "event": "runner_on_ok",
                "event_data": {
                    "host": "a",
                    "task": "collect: repos",
                    "res": {"results": [{"item": "/r", "content": "eA=="}]},
                },
            },
        ]

    outputs = _collected_outputs(Runner, ("a", "b"))
    assert set(outputs) == {"a"} and outputs["a"]["suid"]["stdout"] == "/x"
    assert outputs["a"]["repos"]["results"][0]["item"] == "/r"


def test_the_collection_playbook_is_read_only_and_pins_scope():
    from src.posture.executors.runner import BUILTIN_PLAYBOOKS, PLAYBOOK_DIR

    play = (PLAYBOOK_DIR / "collect_integrity.yml").read_text()
    assert "collect_integrity.yml" in BUILTIN_PLAYBOOKS and "import_tasks: scope_pin.yml" in play
    assert "become" not in play and "ansible.builtin.shell" not in play and "copy:" not in play and "file:" not in play


def test_scan_dispatches_layers(configured_home, monkeypatch):
    from src.posture import integrity as layer
    from src.posture import scanning
    from src.posture.errors import PostureError
    from src.posture.service import ServiceContext

    ctx = ServiceContext.from_env()
    with pytest.raises(PostureError, match="layers"):
        scanning.scan(ctx, "group:linux", "t", layers=("firewall",))
    called = {}

    def fake(context, selection, hosts, actor):
        called["hosts"] = [h.name for h in hosts]
        return {"run_id": "r"}, None, [{"host": "web01.corp.example", "layer": "integrity", "status": "scanned"}], {}

    monkeypatch.setattr(layer, "scan_integrity", fake)
    monkeypatch.setattr(scanning, "_vulndb", lambda c: pytest.fail("integrity needs no vulnerability data"))
    result = scanning.scan(ctx, "group:linux", "t", layers=("integrity",))
    assert result["layers"] == ["integrity"] and called["hosts"] == ["web01.corp.example"]
    assert result["results"][-1]["layer"] == "integrity"


def test_leads_export_writes_integrity_findings_only(configured_home, tmp_path):
    from src.posture.leads import FORMAT, export
    from src.posture.service import ServiceContext, ingest_batch

    ctx = ServiceContext.from_env()
    found = integrity.unowned_suid("web01", {"suid": _out(DEBIAN_SUID), "owners": DEBIAN_OWNERS})
    found += integrity.world_writable("web01", {"world_writable": _out("/srv/drop\n")})
    batch = {
        "batch_version": 1,
        "run_id": "20261114T000000Z-0000abcd-integrity",
        "scanner": {"name": "posture-integrity", "version": "1"},
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "coverage": [
            {"host_id": "web01", "host_name": "web01", "layer": name, "complete": True}
            for name in ("integrity", "hardening")
        ],
        "findings": found,
    }
    ingest_batch(ctx, json.dumps(batch).encode(), "t", "tester", sync=False)
    target = tmp_path / "leads.json"
    result = export(ctx, "tester", target)
    document = json.loads(target.read_text())
    assert result["leads"] == 1 and document["format"] == FORMAT and "not evidence" in document["label"]
    assert [(lead["check"], lead["untrusted"]["path"]) for lead in document["leads"]] == [
        ("integrity.unowned_suid", "/usr/local/bin/sneaky")
    ]
    assert target.stat().st_mode & 0o777 == 0o600


class TestOrchestrator:
    """scan_integrity with a stand-in run (the outputs as the runner returns them)."""

    def _hosts(self):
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
            for n in ("full", "partial", "down")
        )

    def _outcome(self, outputs, unexpected=()):
        from src.posture.executors.runner import HostResult, RunOutcome

        hosts = (HostResult("full", "ok"), HostResult("partial", "ok"), HostResult("down", "unreachable", "no route"))
        return RunOutcome(
            "20261114T000000Z-0000abcd", "collect_integrity.yml", "successful", 0, hosts, unexpected, outputs
        )

    def _complete(self) -> dict:
        return {
            "suid": _out("/usr/local/bin/sneaky\n"),
            "owners": _owners({"/usr/local/bin/sneaky": 1}),
            "verify": _out("", rc=0),
            "world_writable": _out(""),
            "writable": _out(""),
            "repo_count": {**_out(), "msg": "0 0"},
            "repos": _slurped({}),
            "mac": _slurped({"/sys/module/apparmor/parameters/enabled": "Y"}),
        }

    def test_complete_partial_and_unreachable_hosts(self, configured_home, monkeypatch):
        from src.posture import integrity as layer
        from src.posture.findings.store import Filters, FindingsStore
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        partial = {k: v for k, v in self._complete().items() if k != "verify"}
        outcome = self._outcome({"full": self._complete(), "partial": partial})
        monkeypatch.setattr(layer, "_recorded_run", lambda *a, **k: (outcome, None))
        summary, warning, rows, ingested = layer.scan_integrity(ctx, None, self._hosts(), "tester")
        by_host = {r["host"]: r for r in rows}
        assert by_host["full"]["status"] == "scanned" and by_host["full"]["findings"] == {
            "integrity": 1,
            "hardening": 0,
        }
        assert by_host["partial"]["status"] == "partial" and "verify" in by_host["partial"]["detail"]
        assert by_host["down"]["status"] == "unreachable" and by_host["down"]["layer"] == "integrity"
        assert ingested["posture-integrity"]["counts"]["new"] == 2
        # a later partial scan of `partial` that no longer sees its lead retires nothing
        outcome = self._outcome({"partial": {**partial, "suid": _out("")}})
        monkeypatch.setattr(layer, "_recorded_run", lambda *a, **k: (outcome, None))
        layer.scan_integrity(ctx, None, self._hosts()[1:2], "tester")
        still = FindingsStore(ctx.home.findings_db).query("default", Filters(hosts=("partial",), layers=("integrity",)))
        assert still["total"] == 1, "partial coverage never retires"

    def test_a_host_whose_answer_cannot_be_judged_fails_alone(self, configured_home, monkeypatch):
        from src.posture import integrity as layer
        from src.posture.scanners import provenance
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        outcome = self._outcome({"full": self._complete(), "partial": self._complete()})
        monkeypatch.setattr(layer, "_recorded_run", lambda *a, **k: (outcome, None))
        real = provenance.judge

        def judge(host_id, outputs, *rest):
            if host_id == "partial":
                raise ValueError("an answer of a shape no judge expects")
            return real(host_id, outputs, *rest)

        monkeypatch.setattr(provenance, "judge", judge)
        _summary, _warning, rows, ingested = layer.scan_integrity(ctx, None, self._hosts(), "tester")
        by_host = {r["host"]: r for r in rows}
        assert by_host["full"]["status"] == "scanned" and by_host["partial"]["status"] == "failed"
        assert "ValueError" in by_host["partial"]["detail"] and ingested["posture-integrity"]["counts"]["new"] == 1

    def test_posture_own_errors_are_not_taken_for_a_hosts_own(self, configured_home, monkeypatch):
        from src.posture import integrity as layer
        from src.posture.errors import ConfigError
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        outcome = self._outcome({"full": self._complete()})
        monkeypatch.setattr(layer, "_recorded_run", lambda *a, **k: (outcome, None))

        def held(*_a):
            raise ConfigError("posture.yaml: not readable")

        monkeypatch.setattr(layer, "_held", held)
        with pytest.raises(ConfigError):
            layer.scan_integrity(ctx, None, self._hosts(), "tester")

    def test_a_run_that_left_its_selection_is_not_used(self, configured_home, monkeypatch):
        from src.posture import integrity as layer
        from src.posture.service import ServiceContext

        outcome = self._outcome({"full": self._complete()}, unexpected=("intruder",))
        monkeypatch.setattr(layer, "_recorded_run", lambda *a, **k: (outcome, None))
        _, warning, rows, ingested = layer.scan_integrity(ServiceContext.from_env(), None, self._hosts(), "tester")
        assert "outside the selection" in warning and ingested == {} and [r["host"] for r in rows] == ["down"]


class TestBatchedOwners:
    """One host-side loop answers every path's ownership (scale run 2026-11-18: one Ansible round
    trip per SUID path made integrity the slowest layer); each path is still looked up on its own."""

    def _loop(self, outputs_lines: str, rc: int = 0) -> dict:
        return {"stdout": outputs_lines, "rc": rc, "failed": False, "truncated": False}

    def test_each_path_has_its_own_answer_and_diversions_are_not_owned(self):
        suid = "/usr/bin/su\n/usr/local/bin/backdoor\n/usr/bin/diverted\n"
        owners = self._loop("0\t0\t/usr/bin/su\n1\t0\t/usr/local/bin/backdoor\n0\t1\t/usr/bin/diverted\n")
        found = integrity.unowned_suid("h", {"suid": _out(suid), "owners": owners})
        assert sorted(f["package"]["path"] for f in found) == ["/usr/bin/diverted", "/usr/local/bin/backdoor"]
        assert integrity._owners_complete({"suid": _out(suid), "owners": owners}) is None

    def test_a_path_without_an_answer_or_a_cut_loop_is_incomplete(self):
        suid = "/usr/bin/su\n/usr/bin/passwd\n"
        missing = {"suid": _out(suid), "owners": self._loop("0\t0\t/usr/bin/su\n")}
        assert integrity._owners_complete(missing) == "a path was not looked up"
        cut = {"suid": _out(suid), "owners": {**self._loop("0\t0\t/usr/bin/su\n"), "rc": -9}}
        assert integrity._owners_complete(cut) == "the lookups did not finish"
        odd = {"suid": _out(suid), "owners": self._loop("2\t0\t/usr/bin/su\n0\t0\t/usr/bin/passwd\n")}
        assert integrity._owners_complete(odd) == "a lookup did not finish"

    def test_the_host_side_loop_against_a_real_package_database(self, tmp_path):
        import shutil
        import subprocess

        import yaml

        if not shutil.which("dpkg-query"):
            pytest.skip("needs dpkg-query")
        play = yaml.safe_load(
            (Path(integrity.__file__).parents[1] / "ansible" / "playbooks" / "collect_integrity.yml").read_text()
        )
        task = next(t for t in play[0]["tasks"] if t["name"] == "collect: owners")
        odd = tmp_path / "a b"
        odd.write_text("x")
        out = subprocess.run(["/bin/sh", "-c", task["vars"]["script"], "posture-owners", "dpkg", "/usr/bin/dpkg",
                              str(odd), "--version"], capture_output=True, text=True, check=True).stdout  # fmt: skip
        lines = [line.split("\t", 4) for line in out.splitlines() if line[:1].isdigit()]
        assert [lines[0][i] for i in (0, 1, 3, 4)] == ["0", "0", "dpkg", "/usr/bin/dpkg"] and lines[0][2].isdigit()
        assert lines[1][0] == "1" and lines[1][3] == "" and lines[1][4] == str(odd)
        assert any(line.startswith("P\tdpkg\tdpkg\t") for line in out.splitlines()), "the owning package's version"
        assert lines[2][4] == "--version" and lines[2][0] != "0", (
            "a path that looks like an option is looked up as a path"
        )

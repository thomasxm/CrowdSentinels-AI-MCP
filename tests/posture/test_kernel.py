"""The kernel layer (src/posture/kernel.py, src/posture/scanners/kernel.py, collect_kernel.yml)."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from src.posture import kernel as layer
from src.posture.errors import ToolStoreError
from src.posture.scanners import kernel

CHECKS = [
    {"option_name": "CONFIG_BUG", "type": "kconfig", "reason": "self_protection", "decision": "defconfig",
     "desired_val": "y", "check_result": "OK", "check_result_bool": True},
    {"option_name": "CONFIG_STACKPROTECTOR_STRONG", "type": "kconfig", "reason": "self_protection",
     "decision": "kspp", "desired_val": "y", "check_result": "FAIL: \"is not set\"", "check_result_bool": False},
    {"option_name": "kernel.kptr_restrict", "type": "sysctl", "reason": "self_protection", "decision": "kspp",
     "desired_val": "2", "check_result": "FAIL: \"1\"", "check_result_bool": False},
    {"option_name": "net.core.bpf_jit_harden", "type": "sysctl", "reason": "cut_attack_surface", "decision": "kspp",
     "desired_val": "2", "check_result": "FAIL: \"0\"", "check_result_bool": False},
    {"option_name": "init_on_alloc", "type": "cmdline", "reason": "self_protection", "decision": "kspp",
     "desired_val": "1", "check_result": "FAIL: is not found", "check_result_bool": False},
    {"option_name": "bad name;rm", "type": "sysctl", "check_result": "FAIL: x"},
    {"option_name": "vm.x", "type": "elsewhere", "check_result": "FAIL: x"},
]  # fmt: skip

# A stand-in for the pinned package: same entry point, records its arguments, prints JSON like 0.6.x.
CHECKER = """
import json, os, sys
def main():
    with open(os.path.join(os.environ["HOME"], "argv.json"), "w") as out:
        json.dump(sys.argv[1:], out)
    mode = os.environ.get("KHC_MODE", "")
    if mode == "fail":
        sys.stderr.write("[!] ERROR: unexpected kernel version\\n")
        sys.exit(1)
    if mode == "garbage":
        print("not json")
        return
    print("[+] Detected kernel version: (6, 1, 0)")
    print(json.dumps(CHECKS))
CHECKS = json.loads(%r)
"""


def test_findings_classify_and_skip_what_is_unusable():
    found, counts = kernel.findings("h1", CHECKS)
    assert counts == {"ok": 1, "fail": 4, "not_found": 0}, "bad names/types skipped"
    by_id = {f["rule"]["id"]: f for f in found}
    assert set(by_id) == {"khc.kconfig.CONFIG_STACKPROTECTOR_STRONG", "khc.sysctl.kernel.kptr_restrict",
                          "khc.sysctl.net.core.bpf_jit_harden", "khc.cmdline.init_on_alloc"}  # fmt: skip
    assert by_id["khc.sysctl.kernel.kptr_restrict"]["rule"]["severity"] == "medium", "runtime self-protection"
    assert by_id["khc.kconfig.CONFIG_STACKPROTECTOR_STRONG"]["rule"]["severity"] == "low", "a build decision"
    assert all(f["layer"] == "hardening" for f in found)


def test_not_found_is_a_failure_only_on_a_command_line_that_was_read():
    _, counts = kernel.findings("h1", CHECKS, cmdline_read=False)
    assert counts == {"ok": 1, "fail": 3, "not_found": 1}
    sysctl_missing = [{**CHECKS[2], "check_result": "FAIL: is not found"}]
    assert kernel.findings("h1", sysctl_missing)[1]["not_found"] == 1, "an unreadable sysctl is not evidence"


@pytest.fixture
def checker(tmp_path, monkeypatch):
    pack = tmp_path / "pack"
    (pack / "kernel_hardening_checker").mkdir(parents=True)
    (pack / "kernel_hardening_checker" / "__init__.py").write_text(CHECKER % json.dumps(CHECKS))
    return pack


class TestRunChecker:
    def _argv(self, work: Path) -> list[str]:
        return json.loads((work / "argv.json").read_text())

    def test_with_a_build_configuration_every_check_kind_runs(self, checker, tmp_path):
        work = tmp_path / "work"
        work.mkdir()
        checks = kernel.run_checker(checker, work / "sysctl", work / "kconfig", work / "cmdline", work)
        assert len(checks) == len(CHECKS)
        argv = self._argv(work)
        assert argv[:2] == ["-m", "json"] and {"-c", "-l", "-s"} <= set(argv)

    def test_without_one_only_sysctl_checks_run(self, checker, tmp_path):
        work = tmp_path / "work"
        work.mkdir()
        kernel.run_checker(checker, work / "sysctl", None, work / "cmdline", work)
        assert self._argv(work) == ["-m", "json", "-s", str(work / "sysctl")]

    @pytest.mark.parametrize(("mode", "message"), [("fail", "exited 1: .*unexpected kernel"), ("garbage", "no JSON")])
    def test_failures_are_errors(self, checker, tmp_path, monkeypatch, mode, message):
        work = tmp_path / "work"
        work.mkdir()
        monkeypatch.setattr(
            kernel, "_RUNNER", kernel._RUNNER.replace("main()", f"import os; os.environ['KHC_MODE']='{mode}'; main()")
        )
        with pytest.raises(kernel.KernelCheckError, match=message):
            kernel.run_checker(checker, work / "sysctl", None, None, work)


ROOT_SYSCTL = "kernel.cad_pid = 1\nkernel.kptr_restrict = 1\nnet.core.bpf_jit_harden = 0\n"


def _outputs(
    sysctl: str = ROOT_SYSCTL, fetch: dict | None = None, cmdline: bytes = b"BOOT_IMAGE=/vmlinuz ro\n"
) -> dict:
    found = {"sysctl": {"stdout": sysctl, "rc": 0, "truncated": False},
             "cmdline": {"content": base64.b64encode(cmdline).decode()},
             "release": {"stdout": "6.1.0-28-amd64"}}  # fmt: skip
    return {**found, "fetch": fetch} if fetch is not None else found


FETCH_OK = {"rc": None, "failed": False, "skipped": False}


class TestLayer:
    def _hosts(self, *names):
        from src.posture.inventory.models import Host

        return tuple(Host(name=n, host_id=n, fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
                          connection=None) for n in names)  # fmt: skip

    def _run(self, monkeypatch, checker, outputs: dict, kconfig: dict | None = None, run: int = 1, installed=True,
             unexpected=(), broken=False):  # fmt: skip
        import shutil

        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        run_id = f"20261114T00000{run}Z-0000abcd"
        seen = {}

        class Store:
            def archive_bytes(self, content_id):
                if not installed:
                    raise ToolStoreError(f"{content_id} 1.0 is not installed (`posture tools install {content_id}`)")
                return b"archive"

            def materialize(self, content_id, destination):
                if broken:
                    raise OSError(28, "No space left on device")
                shutil.copytree(checker, destination / content_id)
                return destination / content_id

            def version(self, content_id):
                return "1.0"

        def fake_run(context, selection, playbook, hosts, actor, extravars):
            assert playbook == "collect_kernel.yml"
            seen.update(extravars)
            for name, files in (kconfig or {}).items():
                folder = context.home.runs_dir / run_id / "collected" / name
                folder.mkdir(parents=True, exist_ok=True)
                for filename, data in files.items():
                    if isinstance(data, Path):
                        (folder / filename).symlink_to(data)
                    else:
                        (folder / filename).write_bytes(data)
            results = tuple(HostResult(n, "ok") for n in outputs)
            return RunOutcome(run_id, playbook, "successful", 0, results, unexpected, outputs), None

        monkeypatch.setattr(layer, "_recorded_run", fake_run)
        monkeypatch.setattr(layer, "content_store", lambda c: Store())
        summary, warning, rows, ingested = layer.scan_kernel(ctx, None, self._hosts(*outputs), "tester")
        assert not (ctx.home.runs_dir / run_id / "collected").exists(), "fetched files are removed"
        return ctx, {r["host"]: r for r in rows}, ingested, warning, seen

    def test_a_root_read_with_its_build_configuration_is_complete(self, configured_home, monkeypatch, checker):
        _, rows, ingested, warning, seen = self._run(
            monkeypatch, checker, {"h1": _outputs(fetch=FETCH_OK)}, kconfig={"h1": {"kconfig": b"CONFIG_BUG=y\n"}}
        )
        assert warning is None and set(seen) == {"posture_collect_max_bytes"}
        assert rows["h1"]["status"] == "scanned" and rows["h1"]["findings"] == {"hardening": 4}
        assert rows["h1"]["detail"] == "4 failed, 1 ok, 0 not found"
        assert ingested["kernel-hardening-checker"]["counts"]["new"] == 4

    @pytest.mark.parametrize(
        ("outputs", "files", "why"),
        [
            (_outputs(sysctl="kernel.kptr_restrict = 1\n", fetch=FETCH_OK), {"kconfig": b"CONFIG_BUG=y\n"}, "not root"),
            (_outputs(fetch={"failed": True}), {"kconfig": b"half a file"}, "sysctl checks only"),
            (_outputs(fetch=FETCH_OK), {"kconfig": Path("/etc/hostname")}, "sysctl checks only"),
            (_outputs(), {"kconfig": b"CONFIG_BUG=y\n"}, "sysctl checks only"),
            (_outputs(fetch=FETCH_OK, cmdline=b""), {"kconfig": b"CONFIG_BUG=y\n"}, "command line was not read"),
        ],
        ids=["not-root", "failed-fetch-leftover", "symlink", "no-fetch-recorded", "empty-cmdline"],
    )
    def test_anything_not_fully_read_is_partial(self, configured_home, monkeypatch, checker, outputs, files, why):
        _, rows, ingested, _, _ = self._run(monkeypatch, checker, {"h1": outputs}, kconfig={"h1": files})
        assert rows["h1"]["status"] == "partial" and why in rows["h1"]["detail"]

    def test_a_compressed_configuration_is_bounded_by_posture(self, configured_home, monkeypatch, checker):
        import gzip

        small = gzip.compress(b"CONFIG_BUG=y\n")
        _, rows, _, _, _ = self._run(
            monkeypatch, checker, {"h1": _outputs(fetch=FETCH_OK)}, kconfig={"h1": {"kconfig.gz": small}}
        )
        assert rows["h1"]["status"] == "scanned"
        monkeypatch.setattr(layer, "MAX_CONFIG_TEXT", 1000)
        bomb = gzip.compress(b"#" * 50_000)
        _, rows, _, _, _ = self._run(
            monkeypatch, checker, {"h1": _outputs(fetch=FETCH_OK)}, kconfig={"h1": {"kconfig.gz": bomb}}, run=2
        )
        assert rows["h1"]["status"] == "partial", "an over-large expansion is not used"
        _, rows, _, _, _ = self._run(
            monkeypatch, checker, {"h1": _outputs(fetch=FETCH_OK)}, kconfig={"h1": {"kconfig.gz": b"not gzip"}}, run=3
        )
        assert rows["h1"]["status"] == "partial"

    def test_sysctl_only_retires_nothing(self, configured_home, monkeypatch, checker):
        self._run(
            monkeypatch, checker, {"h1": _outputs(fetch=FETCH_OK)}, kconfig={"h1": {"kconfig": b"CONFIG_BUG=y\n"}}
        )
        changed = json.dumps([c for c in CHECKS if c["type"] != "kconfig"])
        (checker / "kernel_hardening_checker" / "__init__.py").write_text(CHECKER % changed)
        _, rows, ingested, _, _ = self._run(monkeypatch, checker, {"h1": _outputs()}, run=2)
        assert rows["h1"]["status"] == "partial"
        assert ingested["kernel-hardening-checker"]["counts"]["fixed"] == 0, "the kconfig finding is not retired"

    def test_no_sysctl_output_fails_the_host(self, configured_home, monkeypatch, checker):
        _, rows, ingested, _, _ = self._run(monkeypatch, checker, {"h1": _outputs(sysctl="")})
        assert rows["h1"]["status"] == "failed" and ingested == {}

    def test_not_installed_runs_nothing(self, configured_home, monkeypatch, checker):
        _, rows, ingested, _, _ = self._run(monkeypatch, checker, {"h1": _outputs()}, installed=False)
        assert rows["h1"]["status"] == "not_run" and "tools install" in rows["h1"]["detail"] and ingested == {}

    def test_a_controller_error_is_a_row_for_every_reached_host(self, configured_home, monkeypatch, checker):
        _, rows, ingested, warning, _ = self._run(
            monkeypatch, checker, {"h1": _outputs(), "h2": _outputs()}, broken=True
        )
        assert {r["status"] for r in rows.values()} == {"failed"} and set(rows) == {"h1", "h2"}
        assert "No space left" in warning and ingested == {}

    def test_hosts_outside_the_selection_void_the_run(self, configured_home, monkeypatch, checker):
        _, _, ingested, warning, _ = self._run(monkeypatch, checker, {"h1": _outputs()}, unexpected=("stranger",))
        assert "outside the selection" in warning and ingested == {}


def test_the_playbook_is_read_only_and_scope_pinned():
    import yaml

    play = yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "src/posture/ansible/playbooks/collect_kernel.yml").read_text()
    )[0]
    assert play["pre_tasks"][0]["ansible.builtin.import_tasks"] == "scope_pin.yml"
    modules = {key for task in play["tasks"] for key in task if key.startswith("ansible.builtin.")}
    assert modules <= {"ansible.builtin.command", "ansible.builtin.slurp", "ansible.builtin.stat",
                       "ansible.builtin.debug", "ansible.builtin.fetch"}  # fmt: skip
    assert not any(task.get("become") for task in play["tasks"])

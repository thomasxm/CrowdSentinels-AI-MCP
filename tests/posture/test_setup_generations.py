# ruff: noqa: F811 - the env and mirror fixtures are imported, then injected by pytest
"""Generations, rollback and upgrade (plan §17.8, §16.9 scenario 7) against a real posture home:
a real HTTP mirror serving two versions of one tool, the real tool store and the real doctor.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile

import pytest
import yaml
from tests.posture.test_setup_steps import _statuses, _step, env  # noqa: F401
from tests.posture.test_toolstore import _publish, _tarball, mirror  # noqa: F401

from src.posture.errors import ConfigError
from src.posture.generations import (
    KEPT_GENERATIONS,
    Generation,
    GenerationError,
    Pin,
    active_lockfile,
    choose_lock,
    generations_dir,
    list_generations,
    lock_digest,
    pins_honoured,
    prune,
    read_pin,
    record_generation,
    rollback_target,
)
from src.posture.home import PostureHome
from src.posture.ledger import read_entries
from src.posture.service import ServiceContext, _windows_collection_problem, tools_status
from src.posture.setup.engine import EXIT_CHECK_PENDING, EXIT_FAILED, EXIT_OK, run_setup
from src.posture.setup.steps import STEPS
from src.posture.tooling import ansible_tool
from src.posture.toolstore.galaxy import collection_problem
from src.posture.toolstore.lockfile import Lockfile

NEW_BINARY = b"#!/bin/sh\necho scanner 1.3.0\n"


@pytest.fixture
def newer(env, mirror):
    """This release's lockfile with scanner-a moved to 1.3.0 (published on the same mirror)."""
    sha = _publish(mirror, "scanner-a", "1.3.0", "scanner-a.tar.gz", _tarball({"scanner": NEW_BINARY}))
    data = env.release_lock.model_dump(mode="json")
    tool = data["tools"]["scanner-a"]
    tool["version"] = "1.3.0"
    for artifact in tool["artifacts"].values():
        artifact["sha256"] = sha
    return Lockfile.model_validate(data)


def _run(env, lock, **kwargs):
    return run_setup(env.ctx(scope_file=str(env.scope_file), lock_override=lock, **kwargs), STEPS)


def _runtime(env, release: Lockfile) -> ServiceContext:
    """What the runtime sees when `release` is the packaged lockfile: the pin wins if present."""
    home = PostureHome(env.home)
    return ServiceContext(home=home, lock=active_lockfile(home, release))


def _scanner_version(env, release: Lockfile) -> str:
    """The version the runtime would run (service layer, active lockfile)."""
    tools = tools_status(_runtime(env, release))["tools"]
    return next(t["version"] for t in tools if t["tool"] == "scanner-a" and t["state"] == "installed")


def _upgraded(env, newer):
    assert _run(env, env.release_lock)["exit_code"] == EXIT_OK
    report = _run(env, newer)
    assert report["exit_code"] == EXIT_OK, json.dumps(report, indent=1)
    return report


class TestGenerations:
    def test_first_install_records_generation_1_and_a_rerun_records_nothing(self, env):
        first = _run(env, env.release_lock)
        assert first["exit_code"] == EXIT_OK
        assert _step(first, "generation")["status"] == "changed"
        (record,) = list_generations(PostureHome(env.home))
        assert record.generation == 1 and record.tools == {"scanner-a": "1.2.3"}
        assert record.lockfile_sha256 == lock_digest(env.release_lock)
        assert record.actor == "tester@controller"
        second = _run(env, env.release_lock)
        assert second["changed"] == 0 and _step(second, "generation")["status"] == "ok"
        assert len(list_generations(PostureHome(env.home))) == 1

    def test_check_on_a_fresh_host_plans_the_generation_and_writes_nothing(self, env):
        report = _run(env, env.release_lock, check=True)
        assert report["exit_code"] == EXIT_CHECK_PENDING
        assert _step(report, "generation")["status"] == "pending"
        assert not env.home.exists()

    def test_an_upgrade_records_a_new_generation_with_the_new_versions(self, env, newer):
        _upgraded(env, newer)
        generations = list_generations(PostureHome(env.home))
        assert [g.tools["scanner-a"] for g in generations] == ["1.2.3", "1.3.0"]
        assert _scanner_version(env, newer) == "1.3.0"
        files = sorted(p.name for p in generations_dir(PostureHome(env.home)).iterdir())
        assert files == sorted(["1.json", "2.json", *(f"lock-{g.lockfile_sha256}.json" for g in generations)])


class TestRollback:
    def test_rollback_reinstalls_the_previous_tools_and_pins_them_for_the_runtime(self, env, newer):
        _upgraded(env, newer)
        report = _run(env, newer, lock_request="rollback")
        assert report["exit_code"] == EXIT_OK, json.dumps(report, indent=1)
        assert _step(report, "generation")["changes"][0]["action"] == "pin"
        home = PostureHome(env.home)
        assert read_pin(home).generation == 1
        assert _scanner_version(env, newer) == "1.2.3"  # the runtime follows the pin
        current = home.tool_store_dir / "scanner-a" / "current"
        assert os.readlink(current).startswith("1.2.3/")
        actions = [e["action"] for e in read_entries(home.ledger_file)]
        assert actions[-1] == "lockfile_pinned"

    def test_rollback_is_idempotent_and_a_plain_rerun_stays_pinned(self, env, newer):
        _upgraded(env, newer)
        _run(env, newer, lock_request="rollback")
        again = _run(env, newer, lock_request="rollback")
        plain = _run(env, newer)
        for report in (again, plain):
            assert report["exit_code"] == EXIT_OK and report["changed"] == 0, json.dumps(report, indent=1)
            assert "pinned to generation 1" in _step(report, "generation")["detail"]
        assert read_pin(PostureHome(env.home)).generation == 1
        assert len(list_generations(PostureHome(env.home))) == 2  # a pinned run records nothing

    def test_check_with_rollback_plans_the_flip_and_changes_nothing(self, env, newer):
        _upgraded(env, newer)
        report = _run(env, newer, lock_request="rollback", check=True)
        assert report["exit_code"] == EXIT_CHECK_PENDING
        assert _statuses(report)["tool_store"] == "pending"
        assert read_pin(PostureHome(env.home)) is None
        assert _scanner_version(env, newer) == "1.3.0"

    def test_doctor_warns_while_pinned_and_stays_ready(self, env, newer):
        from src.posture.doctor import run_doctor

        _upgraded(env, newer)
        _run(env, newer, lock_request="rollback")
        report = run_doctor(_runtime(env, newer))
        check = next(c for c in report["checks"] if c["name"] == "generation")
        assert check["status"] == "warn" and "generation 1" in check["detail"] and "--upgrade" in check["detail"]
        tools = next(c for c in report["checks"] if c["name"] == "tool_store")
        assert tools["status"] == "ok"
        assert report["ready"]

    def test_upgrade_leaves_the_pin_and_returns_to_this_release(self, env, newer):
        _upgraded(env, newer)
        _run(env, newer, lock_request="rollback")
        report = _run(env, newer, lock_request="upgrade")
        assert report["exit_code"] == EXIT_OK, json.dumps(report, indent=1)
        assert [c["action"] for c in _step(report, "generation")["changes"]] == ["unpin"]
        assert read_pin(PostureHome(env.home)) is None
        assert _scanner_version(env, newer) == "1.3.0"
        assert len(list_generations(PostureHome(env.home))) == 2  # generation 2 already describes it
        assert _run(env, newer)["changed"] == 0

    def test_rollback_without_an_earlier_generation_is_refused(self, env):
        _run(env, env.release_lock)
        with pytest.raises(ConfigError, match="nothing to roll back to"):
            env.ctx(lock_request="rollback")

    def test_a_rollback_whose_tools_fail_never_writes_the_pin(self, env, newer, mirror):
        _upgraded(env, newer)
        home = PostureHome(env.home)
        shutil.rmtree(home.tool_store_dir / "scanner-a" / "1.2.3")
        (mirror.root / "scanner-a" / "1.2.3" / "scanner-a.tar.gz").unlink()  # the old artefact is gone
        report = _run(env, newer, lock_request="rollback")
        assert report["exit_code"] == EXIT_FAILED
        assert _statuses(report)["generation"] == "blocked"
        assert read_pin(home) is None
        assert _scanner_version(env, newer) == "1.3.0"


class TestIntegrity:
    def test_a_tampered_pinned_lockfile_is_refused_everywhere(self, env, newer):
        from src.posture.doctor import run_doctor

        _upgraded(env, newer)
        _run(env, newer, lock_request="rollback")
        home = PostureHome(env.home)
        pin = read_pin(home)
        copy = generations_dir(home) / f"lock-{pin.lockfile_sha256}.json"
        copy.write_text(copy.read_text().replace("1.2.3", "9.9.9"))
        with pytest.raises(GenerationError, match="does not match its digest"):
            active_lockfile(home)
        doctor = run_doctor(ServiceContext(home=home))
        assert next(c for c in doctor["checks"] if c["name"] == "generation")["status"] == "fail"
        assert not doctor["ready"]
        with pytest.raises(GenerationError):
            env.ctx()  # a plain run refuses rather than guess which lockfile is in force
        report = _run(env, newer, lock_request="upgrade")  # the way out
        assert report["exit_code"] == EXIT_OK, json.dumps(report, indent=1)
        assert read_pin(home) is None

    def test_a_damaged_pin_file_is_replaced_by_upgrade(self, env, newer):
        _upgraded(env, newer)
        home = PostureHome(env.home)
        (generations_dir(home) / "pin.json").write_text("{not json")
        with pytest.raises(GenerationError, match="invalid pin"):
            env.ctx()
        report = _run(env, newer, lock_request="upgrade")
        assert report["exit_code"] == EXIT_OK
        assert _step(report, "generation")["changes"][0]["detail"].endswith("(damaged pin)")
        assert read_pin(home) is None

    def test_a_damaged_record_fails_the_generation_step_and_names_the_file(self, env):
        from src.posture.doctor import run_doctor

        _run(env, env.release_lock)
        home = PostureHome(env.home)
        (generations_dir(home) / "1.json").write_text("[]")
        report = _run(env, env.release_lock)
        assert report["exit_code"] == EXIT_FAILED
        step = _step(report, "generation")
        assert step["status"] == "failed" and "1.json" in step["detail"] and "move it aside" in step["detail"]
        doctor = run_doctor(ServiceContext(home=home, lock=env.release_lock))
        check = next(c for c in doctor["checks"] if c["name"] == "generation")
        assert check["status"] == "fail" and "1.json" in check["detail"]

    def test_record_refuses_a_lockfile_that_does_not_match_the_record(self, tmp_path, env):
        home = PostureHome(tmp_path / "h")
        record = Generation(
            generation=1,
            created_at="2026-11-13T00:00:00Z",
            actor="a",
            run_id="0" * 32,
            lockfile_sha256="1" * 64,
            package_version="0",
        )
        with pytest.raises(GenerationError):
            record_generation(home, record, env.release_lock)


class TestSelection:
    @staticmethod
    def _gen(number: int, lock: str) -> Generation:
        return Generation(
            generation=number,
            created_at="2026-11-13T00:00:00Z",
            actor="a",
            run_id="0" * 32,
            lockfile_sha256=lock * 64,
            package_version="1",
        )

    def test_target_skips_generations_with_the_newest_lockfile(self):
        gens = (self._gen(1, "a"), self._gen(2, "b"), self._gen(3, "c"), self._gen(4, "c"))
        assert rollback_target(gens, "c" * 64).generation == 2
        assert rollback_target((self._gen(1, "a"), self._gen(2, "a")), "a" * 64) is None
        assert rollback_target((), "a" * 64) is None

    def test_after_a_failed_upgrade_rollback_returns_to_the_last_good_generation(self):
        gens = (self._gen(1, "a"), self._gen(2, "b"))
        assert rollback_target(gens, "c" * 64).generation == 2  # release c never converged

    def test_prune_keeps_the_newest_and_the_pinned_generation(self, tmp_path, env, newer):
        home = PostureHome(tmp_path / "h")
        old, new = lock_digest(env.release_lock), lock_digest(newer)
        record_generation(home, self._gen(1, "a").model_copy(update={"lockfile_sha256": old}), env.release_lock)
        for number in range(2, KEPT_GENERATIONS + 5):
            record = self._gen(number, "a").model_copy(update={"lockfile_sha256": new})
            record_generation(home, record, newer)
        pin = Pin(generation=1, lockfile_sha256=old, pinned_at="2026-11-13T00:00:00Z", actor="a")
        (generations_dir(home) / "pin.json").write_text(pin.model_dump_json())
        prune(home)
        remaining = [g.generation for g in list_generations(home)]
        assert remaining == [1, *range(5, KEPT_GENERATIONS + 5)], "the pinned generation survives"
        assert (generations_dir(home) / f"lock-{old}.json").is_file()
        (generations_dir(home) / "pin.json").unlink()
        prune(home)
        assert not (generations_dir(home) / f"lock-{old}.json").exists(), "an unreferenced lockfile copy goes"
        assert (generations_dir(home) / f"lock-{new}.json").is_file()


class TestReviewFindings:
    def test_the_runtime_follows_the_pin_without_being_told(self, env, newer):
        _upgraded(env, newer)
        _run(env, newer, lock_request="rollback")
        # no lockfile injected: service.active_lock must find the pin on its own
        tools = tools_status(ServiceContext(home=PostureHome(env.home)))["tools"]
        assert [(t["tool"], t["version"], t["state"]) for t in tools] == [("scanner-a", "1.2.3", "installed")]

    def test_a_rollback_with_skipped_tools_fails_and_pins_nothing(self, env, newer):
        _upgraded(env, newer)
        shutil.rmtree(PostureHome(env.home).tool_store_dir / "scanner-a" / "1.2.3")
        ctx = env.ctx(scope_file=str(env.scope_file), lock_override=newer, lock_request="rollback")
        report = run_setup(ctx, STEPS, skip=frozenset({"tool_store"}))
        assert report["exit_code"] == EXIT_FAILED
        step = _step(report, "generation")
        assert step["status"] == "failed" and "not at the chosen lockfile" in step["detail"]
        assert read_pin(PostureHome(env.home)) is None

    def test_a_plain_run_with_skipped_tools_records_no_generation(self, env):
        ctx = env.ctx(scope_file=str(env.scope_file), lock_override=env.release_lock)
        report = run_setup(ctx, STEPS, skip=frozenset({"tool_store"}))
        assert report["exit_code"] == EXIT_OK
        step = _step(report, "generation")
        assert step["status"] == "skipped" and "not converged" in step["detail"]
        assert list_generations(PostureHome(env.home)) == ()

    def test_a_plain_run_never_undoes_a_concurrent_rollback(self, env, newer):
        _upgraded(env, newer)
        plain = env.ctx(scope_file=str(env.scope_file), lock_override=newer)  # chose before the rollback
        _run(env, newer, lock_request="rollback")
        report = run_setup(plain, STEPS)
        step = _step(report, "generation")
        assert step["status"] == "failed" and "pin appeared" in step["detail"]
        assert read_pin(PostureHome(env.home)).generation == 1

    def test_the_report_names_the_lockfile_in_force(self, env, newer):
        _upgraded(env, newer)
        report = _run(env, newer, lock_request="rollback")
        assert report["lock_sha256"] == lock_digest(env.release_lock)


class TestSystemMode:
    SYSTEM = {"CROWDSENTINEL_POSTURE_SYSTEM": "1"}

    def test_pins_are_ignored_and_rollback_refused(self, env, newer):
        _upgraded(env, newer)
        _run(env, newer, lock_request="rollback")  # a pin, as if planted in a system-mode home
        home = PostureHome(env.home)
        assert not pins_honoured(self.SYSTEM) and pins_honoured({})
        assert active_lockfile(home, newer, self.SYSTEM) is newer
        with pytest.raises(ConfigError, match="system mode rolls back the package"):
            choose_lock(home, newer, "rollback", now=None, actor="a", honour_pins=False)  # type: ignore[arg-type]

    def test_setup_removes_a_planted_pin_and_doctor_fails_on_it(self, env, newer, monkeypatch):
        from src.posture.doctor import run_doctor

        _upgraded(env, newer)
        _run(env, newer, lock_request="rollback")
        monkeypatch.setenv("CROWDSENTINEL_POSTURE_SYSTEM", "1")
        home = PostureHome(env.home)
        doctor = run_doctor(ServiceContext(home=home, lock=newer))
        check = next(c for c in doctor["checks"] if c["name"] == "generation")
        assert check["status"] == "fail" and "trust root" in check["detail"]
        report = _run(env, newer)
        assert report["exit_code"] == EXIT_OK, json.dumps(report, indent=1)
        change = _step(report, "generation")["changes"][0]
        assert change["action"] == "unpin" and "never honours" in change["detail"]
        assert read_pin(home) is None


def _build_collection(tmp_path, version: str) -> bytes:
    """A real `ansible.windows` stand-in, built by ansible-galaxy (nothing is downloaded)."""
    galaxy = ansible_tool("ansible-galaxy")
    if galaxy is None:
        pytest.skip("ansible-galaxy not installed")
    source = tmp_path / f"src-{version}"
    (source / "plugins" / "modules").mkdir(parents=True)
    meta = {"namespace": "ansible", "name": "windows", "version": version, "readme": "README.md"}
    (source / "galaxy.yml").write_text(yaml.safe_dump({**meta, "authors": ["tests"], "license": ["GPL-3.0-or-later"]}))
    (source / "README.md").write_text("stand-in\n")
    (source / "plugins" / "modules" / "win_ping.py").write_text(f"# {version}\n")
    out = tmp_path / f"out-{version}"
    subprocess.run(
        [galaxy, "collection", "build", "--output-path", str(out), str(source)], check=True, capture_output=True
    )
    return next(out.glob("*.tar.gz")).read_bytes()


def _with_collection(lock: Lockfile, mirror, tarball: bytes, version: str) -> Lockfile:  # noqa: F811
    filename = f"ansible-windows-{version}.tar.gz"
    path = mirror.root / "collections" / "ansible.windows" / version / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(tarball)
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as archive:
        manifest = hashlib.sha256(archive.extractfile("MANIFEST.json").read()).hexdigest()  # type: ignore[union-attr]
    data = lock.model_dump(mode="json")
    data["collections"] = {
        "ansible.windows": {
            "version": version,
            "license": "GPL-3.0-or-later",
            "url": f"https://galaxy.example/{filename}",
            "sha256": hashlib.sha256(tarball).hexdigest(),
            "manifest_sha256": manifest,
        }
    }
    return Lockfile.model_validate(data)


class TestCollectionsFollowTheLockfile:
    def test_a_failed_rollback_never_runs_windows_hosts_on_the_wrong_collection(self, env, newer, mirror, tmp_path):
        old = _with_collection(env.release_lock, mirror, _build_collection(tmp_path, "1.0.0"), "1.0.0")
        new = _with_collection(newer, mirror, _build_collection(tmp_path, "1.1.0"), "1.1.0")
        assert _run(env, old)["exit_code"] == EXIT_OK
        assert _run(env, new)["exit_code"] == EXIT_OK
        home = PostureHome(env.home)
        runtime = ServiceContext(home=home, lock=new)
        assert _windows_collection_problem(runtime) is None
        shutil.rmtree(home.tool_store_dir / "scanner-a" / "1.2.3")
        (mirror.root / "scanner-a" / "1.2.3" / "scanner-a.tar.gz").unlink()
        report = _run(env, new, lock_request="rollback")  # collections roll back, then tools fail
        assert report["exit_code"] == EXIT_FAILED and _statuses(report)["collections"] == "changed"
        assert read_pin(home) is None
        assert collection_problem(home, "ansible.windows", new.collections["ansible.windows"]) is not None
        assert _windows_collection_problem(runtime) == "collection_unverified:ansible.windows"
        repaired = _run(env, new)  # a plain run puts this release's collection back
        assert repaired["exit_code"] == EXIT_OK and _statuses(repaired)["collections"] == "changed"
        assert _windows_collection_problem(runtime) is None

    def test_rollback_and_upgrade_move_collections_too(self, env, newer, mirror, tmp_path):
        old = _with_collection(env.release_lock, mirror, _build_collection(tmp_path, "1.0.0"), "1.0.0")
        new = _with_collection(newer, mirror, _build_collection(tmp_path, "1.1.0"), "1.1.0")
        _run(env, old)
        _run(env, new)
        home = PostureHome(env.home)
        assert _run(env, new, lock_request="rollback")["exit_code"] == EXIT_OK
        assert collection_problem(home, "ansible.windows", old.collections["ansible.windows"]) is None
        assert _windows_collection_problem(ServiceContext(home=home)) is None  # pinned lockfile, found alone
        assert _run(env, new, lock_request="upgrade")["exit_code"] == EXIT_OK
        assert collection_problem(home, "ansible.windows", new.collections["ansible.windows"]) is None


def test_a_crash_between_the_lockfile_copy_and_the_record_is_harmless(env, newer, monkeypatch):
    """record_generation writes the lockfile copy, then the record (each atomically). Dying between
    the two leaves an unreferenced copy, never a record without its lockfile."""
    import src.posture.generations as generations_module

    assert _run(env, env.release_lock)["exit_code"] == EXIT_OK
    real = generations_module.atomic_write

    def die_on_record(path, content, mode=0o600):
        if path.name.endswith(".json") and path.name[0].isdigit():
            raise KeyboardInterrupt  # stands in for SIGKILL: nothing after this point runs
        real(path, content, mode)

    monkeypatch.setattr(generations_module, "atomic_write", die_on_record)
    with pytest.raises(KeyboardInterrupt):
        _run(env, newer)
    monkeypatch.setattr(generations_module, "atomic_write", real)
    home = PostureHome(env.home)
    assert [g.generation for g in list_generations(home)] == [1]
    assert (generations_dir(home) / f"lock-{lock_digest(newer)}.json").is_file()
    report = _run(env, newer)
    assert report["exit_code"] == EXIT_OK and [g.generation for g in list_generations(home)] == [1, 2]
    assert _run(env, newer)["changed"] == 0

"""The execution-environment image in an offline bundle (src/posture/bundle_ee.py) and setup's image
step loading it: kept only when labelled with this release's digest, then recorded like a build.
A real build and load with no network are checked by hand."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from tests.posture import test_ee
from tests.posture.test_ee import EE_STEPS, FakeRuntime

ee_ctx = test_ee.ee_ctx  # the image step's setup-context fixture, shared

from src.posture import bundle_ee, ee
from src.posture.bundle import BundleError


class LoadingRuntime(FakeRuntime):
    """An engine that also loads an archive (setting the image it holds) and saves one."""

    def __init__(self, loaded_label: str | None, load_rc: int = 0) -> None:
        super().__init__()
        self.loaded_label, self.load_rc = loaded_label, load_rc

    def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002
        if argv[1] == "load":
            self.calls.append((list(argv), env))
            if self.load_rc:
                return subprocess.CompletedProcess(argv, 1, "", "not an image archive")
            self.label, self.image = self.loaded_label, "sha256:" + "c" * 64
            return subprocess.CompletedProcess(argv, 0, "Loaded image\n", "")
        if argv[1] == "rmi":
            self.calls.append((list(argv), env))
            self.label = self.image = None
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[1] == "save":
            self.calls.append((list(argv), env))
            Path(argv[argv.index("--output") + 1]).write_bytes(b"image archive")
            return subprocess.CompletedProcess(argv, 0, "", "")
        return super().run(argv, timeout, env, input, cwd)


def _with_bundle(ctx, tmp_path: Path, archive: bool = True):
    from dataclasses import replace

    bundle = tmp_path / "bundle"
    (bundle / "ee").mkdir(parents=True, exist_ok=True)
    if archive:
        (bundle / "ee" / "image.tar").write_bytes(b"image archive")
    return replace(ctx, settings=replace(ctx.settings, bundle=bundle))


def _step(report):
    return next(s for s in report["steps"] if s["id"] == "ee_image")


class TestLoadFromABundle:
    def test_loads_instead_of_building_records_it_then_converges(self, ee_ctx, tmp_path):
        from src.posture.ledger import read_entries
        from src.posture.setup.engine import run_setup
        from src.posture.setup.steps import STEPS

        first = ee_ctx(LoadingRuntime(None))
        digest = ee.expected(first.active_lock).digest
        fake = LoadingRuntime(digest)
        ctx = _with_bundle(ee_ctx(fake), tmp_path)
        step = _step(run_setup(ctx, STEPS, only=EE_STEPS))
        assert step["status"] == "changed" and [c["action"] for c in step["changes"]][-1] == "load_image"
        assert any(argv[1] == "load" for argv, _ in fake.calls) and not any(
            argv[1] == "build" for argv, _ in fake.calls
        )
        recorded = [e["detail"] for e in read_entries(ctx.home.ledger_file) if e["action"] == ee.EE_IMAGE_BUILT]
        assert recorded[-1]["source"] == "bundle" and recorded[-1]["digest"] == digest
        assert run_setup(_with_bundle(ee_ctx(fake), tmp_path), STEPS, only=EE_STEPS)["changed"] == 0

    def test_an_image_for_another_release_is_removed_and_refused(self, ee_ctx, tmp_path):
        from src.posture.ledger import read_entries
        from src.posture.setup.engine import run_setup
        from src.posture.setup.steps import STEPS

        fake = LoadingRuntime("0" * 64)  # labelled with another release's digest
        ctx = _with_bundle(ee_ctx(fake), tmp_path)
        step = _step(run_setup(ctx, STEPS, only=EE_STEPS))
        assert step["status"] == "failed" and "not this release's" in step["detail"]
        assert any(argv[1] == "rmi" for argv, _ in fake.calls) and fake.image is None
        assert not [e for e in read_entries(ctx.home.ledger_file) if e["action"] == ee.EE_IMAGE_BUILT]

    def test_a_load_that_fails_fails_the_step(self, ee_ctx, tmp_path):
        from src.posture.setup.engine import run_setup
        from src.posture.setup.steps import STEPS

        ctx = _with_bundle(ee_ctx(LoadingRuntime(None, load_rc=1)), tmp_path)
        step = _step(run_setup(ctx, STEPS, only=EE_STEPS))
        assert step["status"] == "failed" and "load failed" in step["detail"]

    def test_a_bundle_without_an_image_builds_as_before(self, ee_ctx, tmp_path):
        from src.posture.setup.engine import run_setup
        from src.posture.setup.steps import STEPS

        fake = LoadingRuntime(None)
        step = _step(run_setup(_with_bundle(ee_ctx(fake), tmp_path, archive=False), STEPS, only=EE_STEPS))
        assert [c["action"] for c in step["changes"]][-1] == "build_image"


class TestCollect:
    def _lock_root(self, ee_ctx, tmp_path):
        """A bundle root holding the collection tarballs the lock pins, as the build fetched them."""
        lock = ee_ctx(LoadingRuntime(None)).active_lock
        root = tmp_path / "root"
        for name, collection in lock.collections.items():
            path = root / "mirror" / "collections" / name / collection.version / collection.filename
            path.parent.mkdir(parents=True)
            path.write_bytes(b"verified tarball")
        return lock, root

    def test_builds_fresh_and_saves_the_image(self, ee_ctx, tmp_path, monkeypatch):
        from src.posture import service

        lock, root = self._lock_root(ee_ctx, tmp_path)
        monkeypatch.setattr(service, "active_lock", lambda ctx: lock)
        fake = LoadingRuntime(None)
        ctx = type("C", (), {"home": ee_ctx(fake).home})()
        result = bundle_ee.collect(
            ctx, root, run=fake.run, which=lambda n: "/usr/bin/docker" if n == "docker" else None
        )
        assert (root / "ee" / "image.tar").read_bytes() == b"image archive"
        assert (root / "ee" / "image.tar").stat().st_mode & 0o777 == 0o644  # readable like the other files
        assert result["digest"] == ee.expected(lock).digest and result["built_with"] == "docker"
        build = next(argv for argv, _ in fake.calls if argv[1] == "build")
        assert build[:3] == ["/usr/bin/docker", "build", "--no-cache"]

    def test_a_tarball_that_is_not_the_lockfile_s_is_refused(self, ee_ctx, tmp_path, monkeypatch):
        from src.posture import service

        lock, root = self._lock_root(ee_ctx, tmp_path)
        next(root.glob("mirror/collections/*/*/*")).write_bytes(b"tampered")
        monkeypatch.setattr(service, "active_lock", lambda ctx: lock)
        ctx = type("C", (), {"home": ee_ctx(LoadingRuntime(None)).home})()
        with pytest.raises(BundleError, match="does not match the lockfile"):
            bundle_ee.collect(ctx, root, run=LoadingRuntime(None).run, which=lambda n: "/usr/bin/podman")

    def test_an_image_that_does_not_carry_the_digest_is_never_saved(self, ee_ctx, tmp_path, monkeypatch):
        from src.posture import service

        class Mislabelling(LoadingRuntime):
            def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002
                done = super().run(argv, timeout, env, input, cwd)
                if argv[1] == "build":
                    self.label = "0" * 64  # an engine that built something else
                return done

        lock, root = self._lock_root(ee_ctx, tmp_path)
        monkeypatch.setattr(service, "active_lock", lambda ctx: lock)
        fake = Mislabelling(None)
        ctx = type("C", (), {"home": ee_ctx(fake).home})()
        with pytest.raises(BundleError, match="does not carry this release's digest"):
            bundle_ee.collect(ctx, root, run=fake.run, which=lambda n: "/usr/bin/podman")
        assert not (root / "ee").exists()

    def test_no_engine_says_how_to_go_on(self, tmp_path):
        with pytest.raises(BundleError, match="--no-ee"):
            bundle_ee.collect(type("C", (), {"home": None})(), tmp_path, which=lambda n: None)


def test_the_build_job_takes_ee():
    from src.posture.operations import validate

    assert (
        validate("bundle_build", {"name": "b", "platform": "linux-x86_64", "python": "3.13", "ee": False})["ee"]
        is False
    )
    assert validate("bundle_build", {"name": "b", "platform": "linux-x86_64", "python": "3.13"})["ee"] is True

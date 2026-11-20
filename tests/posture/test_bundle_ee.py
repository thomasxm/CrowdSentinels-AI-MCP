"""The execution-environment image in an offline bundle (src/posture/bundle_ee.py) and setup's image
step loading it: an archive of exactly one image tagged only with this release's name, kept only
when labelled with this release's digest and loaded with the archive's id, then recorded like a
build. A real build and a load with no network are checked by hand."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest
from tests.posture import test_ee
from tests.posture.test_ee import EE_STEPS, FakeRuntime

from src.posture import bundle_ee, ee
from src.posture.bundle import BundleError

ee_ctx = test_ee.ee_ctx  # the image step's setup-context fixture, shared
CONFIG = b'{"config": {"Labels": {}}}'


def _docker_archive(path: Path, tags: list[str], images: int = 1, config: bytes = CONFIG) -> str:
    """A `docker save`-shaped archive; returns the image id (the config's SHA-256)."""
    digest = hashlib.sha256(config).hexdigest()
    entries = [{"Config": f"{digest}.json", "RepoTags": tags, "Layers": []} for _ in range(images)]
    with tarfile.open(path, "w") as tar:
        for name, data in (("manifest.json", json.dumps(entries).encode()), (f"{digest}.json", config)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return f"sha256:{digest}"


class LoadingRuntime(FakeRuntime):
    """An engine that also loads an archive (holding the image it names, with the archive's id),
    saves one, tags and removes."""

    def __init__(self, loaded_label: str | None, load_rc: int = 0, loaded_id: str | None = None) -> None:
        super().__init__()
        self.loaded_label, self.load_rc, self.loaded_id = loaded_label, load_rc, loaded_id

    def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002
        verb = argv[1]
        if verb in {"load", "rmi", "save", "tag"}:
            self.calls.append((list(argv), env))
        if verb == "load":
            if self.load_rc:
                return subprocess.CompletedProcess(argv, 1, "", "not an image archive")
            archive = Path(argv[argv.index("--input") + 1])
            self.label, self.image = self.loaded_label, self.loaded_id or bundle_ee.archive_image(archive)[1]
            return subprocess.CompletedProcess(argv, 0, "Loaded image\n", "")
        if verb == "rmi":
            if not argv[-1].startswith("sha256:") or argv[-1] == self.image:  # by name, or by this image's id
                self.label = self.image = None
            return subprocess.CompletedProcess(argv, 0, "", "")
        if verb == "save":
            _docker_archive(Path(argv[argv.index("--output") + 1]), [argv[-1]])
            return subprocess.CompletedProcess(argv, 0, "", "")
        if verb == "tag":
            self.image = argv[2]
            return subprocess.CompletedProcess(argv, 0, "", "")
        return super().run(argv, timeout, env, input, cwd)


def _with_bundle(ctx, tmp_path: Path, archive: bool = True, tags: list[str] | None = None, images: int = 1):
    from dataclasses import replace

    bundle = tmp_path / "bundle"
    (bundle / "ee").mkdir(parents=True, exist_ok=True)
    if archive:
        reference = ee.expected(ctx.active_lock).reference
        _docker_archive(bundle / "ee" / "image.tar", [reference] if tags is None else tags, images)
    return replace(ctx, settings=replace(ctx.settings, bundle=bundle))


def _step(report):
    return next(s for s in report["steps"] if s["id"] == "ee_image")


def _run(ctx):
    from src.posture.setup.engine import run_setup
    from src.posture.setup.steps import STEPS

    return run_setup(ctx, STEPS, only=EE_STEPS)


def _digest(ee_ctx) -> str:
    return ee.expected(ee_ctx(LoadingRuntime(None)).active_lock).digest


class TestLoadFromABundle:
    def test_loads_instead_of_building_records_it_then_converges(self, ee_ctx, tmp_path):
        from src.posture.ledger import read_entries

        fake = LoadingRuntime(_digest(ee_ctx))
        ctx = _with_bundle(ee_ctx(fake), tmp_path)
        step = _step(_run(ctx))
        assert step["status"] == "changed" and [c["action"] for c in step["changes"]][-1] == "load_image"
        assert any(argv[1] == "load" for argv, _ in fake.calls) and not any(
            argv[1] == "build" for argv, _ in fake.calls
        )
        recorded = [e["detail"] for e in read_entries(ctx.home.ledger_file) if e["action"] == ee.EE_IMAGE_BUILT]
        assert recorded[-1]["source"] == "bundle" and recorded[-1]["image_id"] == fake.image
        assert _run(_with_bundle(ee_ctx(fake), tmp_path))["changed"] == 0

    def test_an_image_for_another_release_is_removed_and_refused(self, ee_ctx, tmp_path):
        from src.posture.ledger import read_entries

        fake = LoadingRuntime("0" * 64)  # labelled with another release's digest
        ctx = _with_bundle(ee_ctx(fake), tmp_path)
        step = _step(_run(ctx))
        assert step["status"] == "failed" and "not this release's" in step["detail"] and "removed" in step["detail"]
        assert any(argv[1] == "rmi" for argv, _ in fake.calls) and fake.image is None
        assert not [e for e in read_entries(ctx.home.ledger_file) if e["action"] == ee.EE_IMAGE_BUILT]

    def test_an_image_whose_id_is_not_the_archive_s_is_refused(self, ee_ctx, tmp_path):
        fake = LoadingRuntime(_digest(ee_ctx), loaded_id="sha256:" + "d" * 64)
        step = _step(_run(_with_bundle(ee_ctx(fake), tmp_path)))
        assert step["status"] == "failed" and "not this release's" in step["detail"]

    @pytest.mark.parametrize(("tags", "images"), [(["localhost/victim:1"], 1), (None, 2), ([], 1)])
    def test_an_archive_that_could_retag_anything_else_is_never_loaded(self, ee_ctx, tmp_path, tags, images):
        fake = LoadingRuntime(_digest(ee_ctx))
        ctx = ee_ctx(fake)
        reference = ee.expected(ctx.active_lock).reference
        extra = [reference, *tags] if tags else ([] if tags == [] else None)
        step = _step(_run(_with_bundle(ctx, tmp_path, tags=extra, images=images)))
        assert step["status"] == "failed" and not any(argv[1] == "load" for argv, _ in fake.calls)

    def test_a_load_that_fails_fails_the_step(self, ee_ctx, tmp_path):
        step = _step(_run(_with_bundle(ee_ctx(LoadingRuntime(None, load_rc=1)), tmp_path)))
        assert step["status"] == "failed" and "load failed" in step["detail"]

    def test_a_bundle_without_an_image_builds_as_before(self, ee_ctx, tmp_path):
        step = _step(_run(_with_bundle(ee_ctx(LoadingRuntime(None)), tmp_path, archive=False)))
        assert [c["action"] for c in step["changes"]][-1] == "build_image"


class TestArchive:
    def test_one_image_its_tags_and_its_id(self, tmp_path):
        image = _docker_archive(tmp_path / "a.tar", ["localhost/x:1"])
        assert bundle_ee.archive_image(tmp_path / "a.tar") == (["localhost/x:1"], image)

    @pytest.mark.parametrize("damage", ["two-images", "no-manifest", "not-a-tar", "huge-config"])
    def test_anything_else_is_refused(self, tmp_path, damage):
        path = tmp_path / "a.tar"
        if damage == "two-images":
            _docker_archive(path, ["localhost/x:1"], images=2)
        elif damage == "no-manifest":
            with tarfile.open(path, "w") as tar:
                tar.addfile(tarfile.TarInfo("layer.tar"), io.BytesIO(b""))
        elif damage == "not-a-tar":
            path.write_bytes(b"plain bytes")
        else:
            _docker_archive(path, ["localhost/x:1"], config=b"x" * (bundle_ee.MAX_CONFIG_BYTES + 1))
        with pytest.raises(BundleError):
            bundle_ee.archive_image(path)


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

    def _collect(
        self, ee_ctx, tmp_path, monkeypatch, fake, which=lambda n: "/usr/bin/docker" if n == "docker" else None
    ):
        from src.posture import service

        lock, root = self._lock_root(ee_ctx, tmp_path)
        monkeypatch.setattr(service, "active_lock", lambda ctx: lock)
        ctx = type("C", (), {"home": ee_ctx(fake).home})()
        return lock, root, bundle_ee.collect(ctx, root, run=fake.run, which=which)

    def test_builds_fresh_saves_one_image_and_cleans_up(self, ee_ctx, tmp_path, monkeypatch):
        fake = LoadingRuntime(None)
        lock, root, result = self._collect(ee_ctx, tmp_path, monkeypatch, fake)
        archive = root / "ee" / "image.tar"
        assert archive.stat().st_mode & 0o777 == 0o644  # readable like the other files
        assert bundle_ee.archive_image(archive) == ([ee.expected(lock).reference], result["image_id"])
        assert result["digest"] == ee.expected(lock).digest and result["built_with"] == "docker"
        build = next(argv for argv, _ in fake.calls if argv[1] == "build")
        assert build[:3] == ["/usr/bin/docker", "build", "--no-cache"]
        assert fake.image is None  # the image built for the bundle is not left in this host's engine

    def test_this_host_s_own_image_is_put_back_under_its_name(self, ee_ctx, tmp_path, monkeypatch):
        fake = LoadingRuntime(None)
        fake.label, fake.image = "own label", "sha256:" + "e" * 64  # a controller's own, recorded image
        self._collect(ee_ctx, tmp_path, monkeypatch, fake)
        assert fake.image == "sha256:" + "e" * 64
        assert any(argv[1] == "tag" and argv[2] == "sha256:" + "e" * 64 for argv, _ in fake.calls)

    def test_a_tarball_that_is_not_the_lockfile_s_is_refused(self, ee_ctx, tmp_path, monkeypatch):
        from src.posture import service

        lock, root = self._lock_root(ee_ctx, tmp_path)
        next(root.glob("mirror/collections/*/*/*")).write_bytes(b"tampered")
        monkeypatch.setattr(service, "active_lock", lambda ctx: lock)
        ctx = type("C", (), {"home": ee_ctx(LoadingRuntime(None)).home})()
        with pytest.raises(BundleError, match="does not match the lockfile"):
            bundle_ee.collect(ctx, root, run=LoadingRuntime(None).run, which=lambda n: "/usr/bin/podman")

    def test_an_image_that_does_not_carry_the_digest_is_never_saved(self, ee_ctx, tmp_path, monkeypatch):
        class Mislabelling(LoadingRuntime):
            def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002
                done = super().run(argv, timeout, env, input, cwd)
                if argv[1] == "build":
                    self.label = "0" * 64  # an engine that built something else
                return done

        with pytest.raises(BundleError, match="does not carry this release's digest"):
            self._collect(ee_ctx, tmp_path, monkeypatch, Mislabelling(None))
        assert not (tmp_path / "root" / "ee").exists()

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


def _hybrid_archive(path: Path, reference: str, extra: dict[str, bytes], layers: list[str] | None = None) -> str:
    """A podman-style save: manifest.json plus OCI index.json, oci-layout and blobs."""
    config = CONFIG
    digest = hashlib.sha256(config).hexdigest()
    layer = b"layer bytes"
    layer_name = f"blobs/sha256/{hashlib.sha256(layer).hexdigest()}"
    manifest = [{"Config": f"blobs/sha256/{digest}", "RepoTags": [reference], "Layers": layers or [layer_name]}]
    members = {"manifest.json": json.dumps(manifest).encode(), f"blobs/sha256/{digest}": config, layer_name: layer,
               **extra}  # fmt: skip
    with tarfile.open(path, "w") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return f"sha256:{digest}"


class TestNormalise:
    """Review of 392e9d7: podman reads names from index.json when an archive has one."""

    REF = "localhost/crowdsentinel-posture-ee:0123456789abcdef"

    def test_only_the_one_image_goes_in_named_only_by_posture(self, tmp_path):
        hostile = {"index.json": json.dumps({"manifests": [{"annotations": {
            "io.containerd.image.name": "localhost/victim:1", "org.opencontainers.image.ref.name": "victim-1"}}]}).encode(),
            "oci-layout": b'{"imageLayoutVersion": "1.0.0"}', "repositories": b'{"localhost/victim": {"1": "x"}}'}  # fmt: skip
        image = _hybrid_archive(tmp_path / "in.tar", self.REF, hostile)
        assert bundle_ee.normalise(tmp_path / "in.tar", self.REF, tmp_path / "out.tar") == image
        with tarfile.open(tmp_path / "out.tar") as tar:
            names = sorted(tar.getnames())
            manifest = json.loads(tar.extractfile("manifest.json").read())
        assert "index.json" not in names and "oci-layout" not in names and "repositories" not in names
        assert len(names) == 3 and manifest[0]["RepoTags"] == [self.REF]

    @pytest.mark.parametrize(
        "damage",
        [
            "duplicate",
            "missing-layer",
            "unsafe-layer",
            "other-tag",
            "config-as-layer",
            "manifest-as-layer",
            "too-many-members",
        ],
    )
    def test_anything_else_is_refused(self, tmp_path, damage):
        archive = tmp_path / "in.tar"
        if damage == "duplicate":
            _hybrid_archive(archive, self.REF, {})
            with tarfile.open(archive, "a") as tar:  # the config a second time: which one would an engine read?
                name = next(n for n in tar.getnames() if n.startswith("blobs/") and "layer" not in n)
                info = tarfile.TarInfo(name)
                info.size = 7
                tar.addfile(info, io.BytesIO(b"another"))
        elif damage == "missing-layer":
            _hybrid_archive(archive, self.REF, {}, layers=["blobs/sha256/" + "f" * 64])
        elif damage == "unsafe-layer":
            _hybrid_archive(archive, self.REF, {"../escape": b"x"}, layers=["../escape"])
        elif damage == "config-as-layer":
            _hybrid_archive(archive, self.REF, {}, layers=["blobs/sha256/" + hashlib.sha256(CONFIG).hexdigest()])
        elif damage == "manifest-as-layer":
            _hybrid_archive(archive, self.REF, {}, layers=["manifest.json"])
        elif damage == "too-many-members":
            _hybrid_archive(archive, self.REF, {f"pad/{i}": b"" for i in range(bundle_ee.MAX_MEMBERS)})
        else:
            _hybrid_archive(archive, "localhost/victim:1", {})
        with pytest.raises(BundleError):
            bundle_ee.normalise(archive, self.REF, tmp_path / "out.tar")
        assert not (tmp_path / "out.tar").exists() or damage != "other-tag"

    def test_setup_loads_the_normalised_archive_not_the_bundle_s(self, ee_ctx, tmp_path):
        fake = LoadingRuntime(_digest(ee_ctx))
        ctx = _with_bundle(ee_ctx(fake), tmp_path)
        _run(ctx)
        load = next(argv for argv, _ in fake.calls if argv[1] == "load")
        assert Path(load[load.index("--input") + 1]) != tmp_path / "bundle" / "ee" / "image.tar"


class TestRestore:
    def test_a_failed_put_back_fails_the_build_and_removes_nothing(self, ee_ctx, tmp_path, monkeypatch):
        class TagFails(LoadingRuntime):
            def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002
                if argv[1] == "tag":
                    self.calls.append((list(argv), env))
                    return subprocess.CompletedProcess(argv, 1, "", "tag refused")
                return super().run(argv, timeout, env, input, cwd)

        fake = TagFails(None)
        fake.label, fake.image = "own label", "sha256:" + "e" * 64
        with pytest.raises(BundleError, match="could not be put back"):
            TestCollect()._collect(ee_ctx, tmp_path, monkeypatch, fake)
        assert not any(argv[1] == "rmi" for argv, _ in fake.calls)

    def test_this_host_s_image_is_put_back_after_a_failed_build_too(self, ee_ctx, tmp_path, monkeypatch):
        class BuildFails(LoadingRuntime):
            def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002
                if argv[1] == "build":
                    self.image = "sha256:" + "b" * 64  # it got as far as tagging a half-built image
                    return subprocess.CompletedProcess(argv, 1, "", "build exploded")
                return super().run(argv, timeout, env, input, cwd)

        fake = BuildFails(None)
        fake.label, fake.image = "own label", "sha256:" + "e" * 64
        with pytest.raises(BundleError, match="build exploded"):
            TestCollect()._collect(ee_ctx, tmp_path, monkeypatch, fake)
        assert fake.image == "sha256:" + "e" * 64

    def test_a_failing_check_never_hides_the_build_s_own_error(self, ee_ctx, tmp_path, monkeypatch):
        class BuildFailsThenInspectRaises(LoadingRuntime):
            def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002
                if argv[1] == "build":
                    self.broken = True
                    return subprocess.CompletedProcess(argv, 1, "", "build exploded")
                if argv[1:3] == ["image", "inspect"] and getattr(self, "broken", False):
                    raise subprocess.TimeoutExpired(argv, 1)
                return super().run(argv, timeout, env, input, cwd)

        with pytest.raises(BundleError, match="build exploded"):
            TestCollect()._collect(ee_ctx, tmp_path, monkeypatch, BuildFailsThenInspectRaises(None))


# ── direct tests (CI policy: every public function named by a test) ──


def test_build_runtime_is_podman_then_docker_else_none():
    both = {"podman": "/usr/bin/podman", "docker": "/usr/bin/docker"}
    assert bundle_ee.build_runtime(both.get) == "/usr/bin/podman"
    assert bundle_ee.build_runtime({"docker": "/usr/bin/docker"}.get) == "/usr/bin/docker"
    assert bundle_ee.build_runtime({}.get) is None


def test_archive_in_gives_the_saved_image_only_when_it_is_a_regular_file(tmp_path):
    archive = tmp_path / bundle_ee.ARCHIVE
    assert bundle_ee.archive_in(None) is None
    assert bundle_ee.archive_in(tmp_path) is None, "a bundle without an image"
    archive.mkdir(parents=True)
    assert bundle_ee.archive_in(tmp_path) is None, "a directory is no image"
    archive.rmdir()
    archive.write_bytes(b"image")
    assert bundle_ee.archive_in(tmp_path) == archive
    archive.unlink()
    (tmp_path / "elsewhere.tar").write_bytes(b"image")
    archive.symlink_to(tmp_path / "elsewhere.tar")
    assert bundle_ee.archive_in(tmp_path) is None, "never through a link"

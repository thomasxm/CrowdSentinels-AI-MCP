"""Execution environment: image recipe and digest, runtime choice,
mounts, the ee_image setup step, the run-time check and doctor.

The real image build and a real run inside it (docker or podman) are in TestRealImage, which
needs a container runtime and CROWDSENTINEL_POSTURE_EE_TESTS=1 (it builds a ~180 MB image).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from src.posture import ee
from src.posture.config.models import EeConfig
from src.posture.home import PostureHome
from src.posture.setup.steps.packages import REQUIREMENTS
from src.posture.toolstore.lockfile import load_lockfile


def _lock_pinning(content: bytes):
    """The release lockfile with ansible.windows pinned to `content` (a stand-in tarball)."""
    lock = load_lockfile()
    windows = lock.collections["ansible.windows"].model_copy(update={"sha256": hashlib.sha256(content).hexdigest()})
    return lock.model_copy(update={"collections": {"ansible.windows": windows}})


def test_the_packaged_ee_requirements_are_the_closure_of_the_release_lock():
    lock = load_lockfile()
    assert lock.ee is not None
    assert ee.REQUIREMENTS_EE.read_text() == ee.ee_requirements(REQUIREMENTS.read_text(), lock.ee.python)
    pins = [line.split("==")[0] for line in ee.REQUIREMENTS_EE.read_text().splitlines() if "==" in line]
    assert {"ansible-core", "pypsrp", "cryptography"} <= set(pins)
    assert "fastmcp" not in pins and "ansible-runner" not in pins, "only what playbooks need"
    blocks = ee._blocks(ee.REQUIREMENTS_EE.read_text())
    assert blocks and all(any("--hash=sha256:" in line for line in block) for block in blocks.values())


class TestRecipe:
    def test_digest_covers_base_recipe_requirements_and_collections(self):
        lock = load_lockfile()
        base = ee.expected(lock).digest
        changed_base = lock.model_copy(update={"ee": lock.ee.model_copy(update={"base_digest": "sha256:" + "1" * 64})})
        assert ee.expected(changed_base).digest != base
        windows = lock.collections["ansible.windows"]
        other = lock.model_copy(
            update={"collections": {"ansible.windows": windows.model_copy(update={"sha256": "2" * 64})}}
        )
        assert ee.expected(other).digest != base
        assert ee.image_digest(lock.ee, "different requirements", {}) != ee.image_digest(lock.ee, "x", {})

    def test_the_containerfile_pins_the_base_by_digest_and_labels_the_image(self):
        lock = _lock_pinning(b"tarball")
        files = ee.build_files(lock, {lock.collections["ansible.windows"].filename: b"tarball"})
        recipe = files.files["Containerfile"].decode()
        assert recipe.startswith(f"FROM {lock.ee.base_image}@sha256:")
        assert "--require-hashes" in recipe and "--no-deps" in recipe
        assert f'LABEL {ee.LABEL}="{files.digest}"' in recipe
        assert files.reference == f"{ee.REPOSITORY}:{files.digest[:16]}"
        assert "chmod g=u /etc/passwd" in recipe and "/tmp/ansible-local" in recipe


class TestRuntime:
    @staticmethod
    def _which(*present):
        return lambda name: f"/usr/bin/{name}" if name in present else None

    def test_auto_uses_podman_only(self):
        assert ee.resolve(EeConfig(), self._which("podman")).runtime == "/usr/bin/podman"
        off = ee.resolve(EeConfig(), self._which("docker"))
        assert not off.enabled and "podman is not installed" in off.reason, "docker access is root-equivalent"
        assert ee.resolve(EeConfig(runtime="docker"), self._which("docker")).runtime == "/usr/bin/docker"

    def test_on_without_a_runtime_is_enabled_so_it_fails_loudly(self):
        choice = ee.resolve(EeConfig(mode="on"), self._which())
        assert choice.enabled and choice.runtime is None
        assert not ee.resolve(EeConfig(mode="off"), self._which("podman")).enabled

    def test_podman_gets_posture_s_own_engine_config(self, tmp_path):
        home = PostureHome(tmp_path)
        assert ee.runtime_env("/usr/bin/podman", home) == {
            "CONTAINERS_CONF": str(home.root / "ansible" / "containers.conf")
        }
        assert ee.runtime_env("/usr/bin/docker", home) == {}
        assert 'cgroup_manager = "cgroupfs"' in ee.CONTAINERS_CONF_TEXT


class TestMounts:
    def test_a_directory_source_becomes_the_run_inventory(self, tmp_path):
        source = tmp_path / "inv"
        (source / "group_vars").mkdir(parents=True)
        (source / "hosts.yml").write_text("all: {}\n")
        run_dir = tmp_path / "run"
        run_dir.mkdir()
        mounts = ee.inventory_mounts([str(source)], run_dir / "inventory")
        assert mounts == [f"{source}:/runner/inventory:ro"]
        assert list((run_dir / "inventory").iterdir()) == [], "a mount point, never a copy"

    def test_a_file_source_brings_its_group_and_host_vars(self, tmp_path):
        source = tmp_path / "inv" / "hosts.yml"
        (source.parent / "group_vars").mkdir(parents=True)
        source.write_text("all: {}\n")
        mounts = ee.inventory_mounts([str(source)], tmp_path / "inventory")
        assert mounts == [
            f"{source}:/runner/inventory/hosts.yml:ro",
            f"{source.parent / 'group_vars'}:/runner/inventory/group_vars:ro",
        ]
        assert (tmp_path / "inventory" / "hosts.yml").read_text() == "", "placeholder only"

    def test_several_sources_are_kept_apart(self, tmp_path):
        a, b = tmp_path / "a.yml", tmp_path / "b"
        a.write_text("x")
        b.mkdir()
        mounts = ee.inventory_mounts([str(a), str(b)], tmp_path / "inventory")
        assert mounts == [f"{a}:/runner/inventory/0-a.yml:ro", f"{b}:/runner/inventory/1-b:ro"]

    def test_run_mounts_are_read_only_and_exclude_secrets(self, tmp_path):
        home = PostureHome(tmp_path / "ph")
        (home.root / "ssh").mkdir(parents=True)
        (home.root / "secrets").mkdir()
        mounts = ee.run_mounts(home)
        assert all(m.endswith(":ro") for m in mounts) and not any("secrets" in m for m in mounts)


class FakeRuntime:
    """An engine as posture sees it: images by reference with a label and an id."""

    def __init__(
        self, built_label: str | None = None, build_rc: int = 0, version: str = "podman version 3.4.4"
    ) -> None:
        self.label, self.build_rc, self.version, self.calls = built_label, build_rc, version, []
        self.image = "sha256:" + "a" * 64 if built_label else None

    def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002
        self.calls.append((list(argv), env))
        done = lambda out="", rc=0: subprocess.CompletedProcess(argv, rc, out, "")  # noqa: E731
        if argv[1:] == ["--version"]:
            return done(self.version + "\n")
        if argv[1:3] == ["image", "inspect"]:
            if self.image is None:
                return done(rc=1)
            return done((self.image if "{{.Id}}" in argv else self.label) + "\n")
        if argv[1] == "build":
            if self.build_rc:
                return subprocess.CompletedProcess(argv, 1, "", "boom")
            recipe = Path(argv[argv.index("--file") + 1]).read_text()
            self.label = recipe.split(f'LABEL {ee.LABEL}="')[1].split('"')[0]
            self.image = "sha256:" + "b" * 64
            return done()
        if argv[1] == "run":
            return done("openssh-client 1:9.2p1-2+deb12u10\n")
        return done()


@pytest.fixture
def ee_ctx(tmp_path, monkeypatch):
    from src.posture.setup.answers import Answers, resolve_settings
    from src.posture.setup.engine import SetupContext
    from src.posture.toolstore import galaxy

    (tmp_path / "user").mkdir()
    lock = _lock_pinning(b"verified tarball")

    def fake_fetch(home, name, pinned, settings):
        path = tmp_path / pinned.filename
        path.write_bytes(b"verified tarball")
        return path

    monkeypatch.setattr(galaxy, "fetch", fake_fetch)

    def make(fake: FakeRuntime, mode: str = "on", runtime: str = "podman") -> SetupContext:
        data = {"setup_version": 1, "posture": {"mcp_clients": ["none"], "ee": {"mode": mode, "runtime": runtime}}}
        env = {"HOME": str(tmp_path / "user"), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph")}
        settings = resolve_settings(Answers.model_validate(data), env=env)
        which = lambda name: f"/usr/bin/{name}" if name in {"podman", "docker"} else __import__("shutil").which(name)  # noqa: E731
        return SetupContext.create(settings, check=False, actor="t", run=fake.run, which=which, lock=lock)

    return make


EE_STEPS = frozenset({"preflight", "dirs", "config", "ee_image"})


class TestImageStep:
    def test_builds_once_with_the_recipe_then_converges(self, ee_ctx, tmp_path):
        from src.posture.setup.engine import run_setup
        from src.posture.setup.steps import STEPS

        fake = FakeRuntime()
        report = run_setup(ee_ctx(fake), STEPS, only=EE_STEPS)
        step = next(s for s in report["steps"] if s["id"] == "ee_image")
        assert step["status"] == "changed", json.dumps(report, indent=1)
        assert [c["action"] for c in step["changes"]] == ["write_containers_conf", "build_image"]
        build = next(argv for argv, _ in fake.calls if argv[1] == "build")
        assert build[:4] == ["/usr/bin/podman", "build", "--no-cache", "--tag"]
        assert all(
            env and env.get("CONTAINERS_CONF") for argv, env in fake.calls if argv[1] in {"build", "image", "run"}
        )
        assert not (tmp_path / "ph" / "cache" / "ee-build").exists() or not any(
            (tmp_path / "ph" / "cache" / "ee-build").iterdir()
        )
        again = run_setup(ee_ctx(fake), STEPS, only=EE_STEPS)
        assert again["changed"] == 0

    def test_a_failed_build_fails_the_step(self, ee_ctx):
        from src.posture.setup.engine import run_setup
        from src.posture.setup.steps import STEPS

        report = run_setup(ee_ctx(FakeRuntime(build_rc=1)), STEPS, only=EE_STEPS)
        step = next(s for s in report["steps"] if s["id"] == "ee_image")
        assert step["status"] == "failed" and "build failed" in step["detail"]

    def test_auto_without_podman_skips_and_docker_needs_no_engine_config(self, ee_ctx):
        from src.posture.setup.engine import run_setup
        from src.posture.setup.steps import STEPS

        fake = FakeRuntime()
        report = run_setup(ee_ctx(fake, runtime="docker"), STEPS, only=EE_STEPS)
        step = next(s for s in report["steps"] if s["id"] == "ee_image")
        assert [c["action"] for c in step["changes"]] == ["build_image"]
        assert all(env is None or "CONTAINERS_CONF" not in env for _, env in fake.calls)


def test_runs_refuse_a_missing_image(tmp_path, monkeypatch):
    from src.posture.config.models import AnsibleRunnerConfig
    from src.posture.errors import ExecutorError
    from src.posture.service import ServiceContext, _ee_run

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/podman" if name == "podman" else None)
    monkeypatch.setattr("src.posture.setup.engine.run_command", FakeRuntime().run)  # no image at all
    ctx = ServiceContext(home=PostureHome(tmp_path))
    with pytest.raises(ExecutorError, match="not built"):
        _ee_run(ctx, AnsibleRunnerConfig(ee=EeConfig(mode="on")))
    assert _ee_run(ctx, AnsibleRunnerConfig(ee=EeConfig(mode="off"))) is None


@pytest.mark.container_runtime
@pytest.mark.skipif(os.environ.get("CROWDSENTINEL_POSTURE_EE_TESTS") != "1", reason="builds a real image")
class TestRealImage:
    def test_build_and_run_ansible_in_the_image(self, tmp_path):
        import shutil

        runtime = shutil.which("podman") or shutil.which("docker")
        if runtime is None:
            pytest.skip("no container runtime")
        lock = load_lockfile()
        from src.posture.config.models import ToolStoreConfig
        from src.posture.toolstore import galaxy

        home = PostureHome(tmp_path / "ph")
        tarballs = {
            c.filename: galaxy.fetch(home, name, c, ToolStoreConfig()).read_bytes()
            for name, c in lock.collections.items()
        }
        context = ee.build_files(lock, tarballs)
        for name, content in context.files.items():
            (tmp_path / "ctx" / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / "ctx" / name).write_bytes(content)
        subprocess.run(
            [
                runtime,
                "build",
                "--tag",
                context.reference,
                "--file",
                str(tmp_path / "ctx" / "Containerfile"),
                str(tmp_path / "ctx"),
            ],
            check=True,
            capture_output=True,
            timeout=1800,
        )
        from src.posture.setup.engine import run_command

        assert ee.image_label(run_command, runtime, context.reference) == context.digest
        out = subprocess.run(
            [
                runtime,
                "run",
                "--rm",
                f"--user={os.getuid()}",
                "--cap-drop=ALL",
                context.reference,
                "sh",
                "-c",
                "whoami; ansible-galaxy collection list ansible.windows",
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert "posture" in out.stdout and "ansible.windows" in out.stdout


class TestReviewFindings:
    LOCK = load_lockfile()

    def _verify(self, fake, recorded):
        target = ee.expected(self.LOCK)
        return ee.verify_image(fake.run, "/usr/bin/podman", target.reference, target.digest, recorded, {})

    def test_an_image_is_trusted_only_with_the_label_and_the_recorded_id(self):
        digest = ee.expected(self.LOCK).digest
        assert self._verify(FakeRuntime(), []).state == "missing"
        good = FakeRuntime(built_label=digest)
        recorded = [{"digest": digest, "image_id": good.image}]
        assert self._verify(good, recorded).state == "ok"
        retagged = FakeRuntime(built_label=digest)  # same label text, another image under the tag
        retagged.image = "sha256:" + "e" * 64
        assert self._verify(retagged, recorded).state == "mismatch"
        assert self._verify(good, []).state == "mismatch", "an image setup never recorded is not trusted"
        assert self._verify(FakeRuntime(built_label="0" * 64), recorded).state == "mismatch"

    def test_runs_use_the_image_id_and_refuse_to_fall_back_silently(self, tmp_path, monkeypatch):
        from src.posture.config.models import AnsibleRunnerConfig
        from src.posture.errors import ExecutorError
        from src.posture.ledger import append_entry
        from src.posture.service import ServiceContext, _ee_run

        home = PostureHome(tmp_path / "ph")
        home.state_dir.mkdir(parents=True)
        digest = ee.expected(self.LOCK).digest
        fake = FakeRuntime(built_label=digest)
        append_entry(
            home.ledger_file,
            actor="t",
            action=ee.EE_IMAGE_BUILT,
            subject="x",
            detail={"digest": digest, "image_id": fake.image},
        )
        monkeypatch.setattr("src.posture.setup.engine.run_command", fake.run)
        monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/podman" if name == "podman" else None)
        ctx = ServiceContext(home=home, lock=self.LOCK)
        run = _ee_run(ctx, AnsibleRunnerConfig(ee=EeConfig(mode="auto")))
        assert run is not None and run.image == fake.image and run.runtime == "/usr/bin/podman"
        monkeypatch.setattr("shutil.which", lambda name: None)
        with pytest.raises(ExecutorError, match="refusing to fall back"):
            _ee_run(ctx, AnsibleRunnerConfig(ee=EeConfig(mode="auto")))

    def test_newer_podman_layers_posture_s_config_over_the_administrator_s(self, tmp_path):
        home = PostureHome(tmp_path)
        assert "CONTAINERS_CONF_OVERRIDE" in ee.runtime_env(
            "/usr/bin/podman", home, FakeRuntime(version="podman version 5.2.1").run
        )
        assert "CONTAINERS_CONF" in ee.runtime_env(
            "/usr/bin/podman", home, FakeRuntime(version="podman version 3.4.4").run
        )

    @pytest.mark.parametrize("name", ["inv:rw", "a,b", "with space"])
    def test_mount_specs_cannot_be_injected(self, tmp_path, name):
        from src.posture.errors import ConfigError

        source = tmp_path / name
        source.write_text("all: {}\n")
        with pytest.raises(ConfigError, match="cannot be mounted"):
            ee.inventory_mounts([str(source)], tmp_path / "inventory")

    def test_a_tarball_that_changed_after_the_check_is_refused(self):
        from src.posture.errors import ConfigError

        name = self.LOCK.collections["ansible.windows"].filename
        with pytest.raises(ConfigError, match="does not match the lockfile"):
            ee.build_files(self.LOCK, {name: b"swapped"})

    def test_container_options_and_read_only_playbooks(self, tmp_path):
        from src.posture.executors.runner import EeRun, RunRequest, _ee_options

        home = PostureHome(tmp_path / "ph")
        (home.root / "ssh").mkdir(parents=True)
        source = tmp_path / "hosts.yml"
        source.write_text("all: {}\n")
        request = RunRequest(
            "20261114T000000Z-0000abcd", "check_access_posix.yml", ("h",), (str(source),), 60, 60, pins={"h": {}}
        )
        data_dir = tmp_path / "run"
        data_dir.mkdir()
        options = _ee_options(request, home, data_dir, EeRun("/usr/bin/podman", "sha256:" + "a" * 64))
        assert options["process_isolation_executable"] == "podman" and options["container_image"].startswith("sha256:")
        assert {"--cap-drop=ALL", "--security-opt=no-new-privileges", "--pull=never", "--network=bridge"} <= set(
            options["container_options"]
        )
        mounts = options["container_volume_mounts"]
        assert f"{data_dir / 'project'}:/runner/project:ro" in mounts and f"{data_dir / 'env'}:/runner/env:ro" in mounts
        assert all(m.endswith(":ro") for m in mounts)
        assert oct((data_dir / "project" / "check_access_posix.yml").stat().st_mode & 0o777) == "0o444"

    def test_the_lockfile_python_matches_the_base_image_tag(self):
        assert self.LOCK.ee.base_tag.startswith(self.LOCK.ee.python + "-")


class TestDoctor:
    def test_doctor_reports_missing_mismatch_docker_and_lost_runtime(self, tmp_path, monkeypatch):
        from src.posture.doctor import _execution_environment
        from src.posture.ledger import append_entry
        from src.posture.service import ServiceContext

        home = PostureHome(tmp_path / "ph")
        (home.root / "config").mkdir(parents=True)
        home.state_dir.mkdir()
        lock = load_lockfile()
        digest = ee.expected(lock).digest

        def doctor(mode="on", runtime="podman", fake=None, which=("podman", "docker")):
            home.posture_file.write_text(
                f"config_version: 1\nexecutor: {{ansible_runner: {{ee: {{mode: '{mode}', runtime: {runtime}}}}}}}\n"
            )
            monkeypatch.setattr("shutil.which", lambda n: f"/usr/bin/{n}" if n in which else None)
            monkeypatch.setattr("src.posture.setup.engine.run_command", (fake or FakeRuntime()).run)
            return _execution_environment(ServiceContext(home=home, lock=lock))

        assert doctor().status == "warn"  # not built yet
        fake = FakeRuntime(built_label=digest)
        assert doctor(fake=fake).status == "fail"  # never recorded by setup
        append_entry(
            home.ledger_file,
            actor="t",
            action=ee.EE_IMAGE_BUILT,
            subject="x",
            detail={"digest": digest, "image_id": fake.image},
        )
        assert doctor(fake=fake).status == "ok"
        docker = doctor(runtime="docker", fake=fake)
        assert docker.status == "warn" and "root-equivalent" in docker.detail
        lost = doctor(mode="auto", fake=fake, which=())
        assert lost.status == "fail" and "runs refuse" in lost.detail

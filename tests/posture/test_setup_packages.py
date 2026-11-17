"""Setup steps for packages and removal.

Collections are real: a small collection is built with `ansible-galaxy collection build`, served by
the local mirror and installed offline by the real ansible-galaxy. Nothing here reaches the internet.
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
import yaml
from tests.posture.test_setup_steps import _only, _statuses, _step, env  # noqa: F401
from tests.posture.test_toolstore import BINARY, _lock_all_platforms, _publish, _tarball, mirror  # noqa: F401

from src.posture.config.loader import load_posture_config
from src.posture.errors import ConfigError
from src.posture.home import PostureHome
from src.posture.setup.engine import EXIT_CHECK_PENDING, EXIT_MANUAL, EXIT_OK, run_setup
from src.posture.setup.steps import STEPS, UNINSTALL_STEPS
from src.posture.setup.steps import packages as packages_module
from src.posture.setup.steps.packages import environment_drift, pinned_requirements
from src.posture.tooling import ansible_tool
from src.posture.toolstore.galaxy import collection_dir, collection_problem
from src.posture.toolstore.lockfile import Lockfile, load_lockfile

REPO_ROOT = Path(__file__).resolve().parents[2]
NAME, VERSION = "posturetest.pinned", "1.0.0"


@pytest.fixture(scope="module")
def built_collection(tmp_path_factory) -> bytes:
    """A real collection artefact, built by ansible-galaxy from a minimal source tree."""
    galaxy = ansible_tool("ansible-galaxy")
    if galaxy is None:
        pytest.skip("ansible-galaxy not installed")
    source = tmp_path_factory.mktemp("collection-src")
    (source / "galaxy.yml").write_text(
        yaml.safe_dump(
            {
                "namespace": "posturetest",
                "name": "pinned",
                "version": VERSION,
                "readme": "README.md",
                "authors": ["CrowdSentinel tests"],
                "license": ["GPL-3.0-or-later"],
            }
        )
    )
    (source / "README.md").write_text("test collection\n")
    (source / "plugins" / "modules").mkdir(parents=True)
    (source / "plugins" / "modules" / "noop.py").write_text("# a module\n")
    out = tmp_path_factory.mktemp("collection-out")
    subprocess.run(
        [galaxy, "collection", "build", "--output-path", str(out), str(source)], check=True, capture_output=True
    )
    return next(out.glob("*.tar.gz")).read_bytes()


def _manifest_sha(tarball: bytes) -> str:
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as archive:
        return hashlib.sha256(archive.extractfile("MANIFEST.json").read()).hexdigest()  # type: ignore[union-attr]


@pytest.fixture
def collection_lock(built_collection, mirror):  # noqa: F811
    filename = f"posturetest-pinned-{VERSION}.tar.gz"
    path = mirror.root / "collections" / NAME / VERSION / filename
    path.parent.mkdir(parents=True)
    path.write_bytes(built_collection)
    sha = _publish(mirror, "scanner-a", "1.2.3", "scanner-a.tar.gz", _tarball({"scanner": BINARY}))
    base = _lock_all_platforms({"scanner-a": ("scanner-a.tar.gz", sha)}).model_dump()
    base["collections"] = {
        NAME: {
            "version": VERSION,
            "license": "GPL-3.0-or-later",
            "url": f"https://galaxy.example/artifacts/{filename}",
            "sha256": hashlib.sha256(built_collection).hexdigest(),
            "manifest_sha256": _manifest_sha(built_collection),
        }
    }
    return Lockfile.model_validate(base)


def _collections_only():
    return _only("config", "ansible_config", "collections")


class TestCollections:
    def test_pinned_collection_is_installed_verified_and_recorded(self, env, collection_lock):  # noqa: F811
        report = run_setup(env.ctx(lock_override=collection_lock), STEPS, only=_collections_only())
        step = _step(report, "collections")
        assert step["status"] == "changed", step
        assert step["changes"][0]["detail"] == f"{VERSION}: not installed"
        home = PostureHome(env.home)
        assert collection_problem(home, NAME, collection_lock.collections[NAME]) is None
        assert (collection_dir(home, NAME) / "plugins" / "modules" / "noop.py").is_file()
        ledger = [json.loads(line) for line in (env.home / "state" / "ledger.jsonl").read_text().splitlines()]
        assert any(e["action"] == "collection_installed" and e["subject"] == f"{NAME} {VERSION}" for e in ledger)
        again = run_setup(env.ctx(lock_override=collection_lock), STEPS, only=_collections_only())
        assert _step(again, "collections")["status"] == "ok" and again["changed"] == 0

    @pytest.mark.parametrize(
        ("tamper", "problem"),
        [
            (
                lambda d: (d / "plugins" / "modules" / "noop.py").write_text("import os  # planted\n"),
                "modified plugins",
            ),
            (lambda d: (d / "plugins" / "modules" / "extra.py").write_text("# planted\n"), "unexpected file"),
            (lambda d: (d / "plugins" / "modules" / "noop.py").unlink(), "missing plugins"),
            (lambda d: (d / "FILES.json").write_text("{}"), "FILES.json was modified"),
            (lambda d: (d / "MANIFEST.json").write_text("{}"), "MANIFEST.json differs"),
        ],
    )
    def test_tampering_is_detected_and_repaired(self, env, collection_lock, tamper, problem):  # noqa: F811
        run_setup(env.ctx(lock_override=collection_lock), STEPS, only=_collections_only())
        directory = collection_dir(PostureHome(env.home), NAME)
        tamper(directory)
        check = run_setup(env.ctx(check=True, lock_override=collection_lock), STEPS, only=_collections_only())
        assert problem in _step(check, "collections")["changes"][0]["detail"]
        report = run_setup(env.ctx(lock_override=collection_lock), STEPS, only=_collections_only())
        assert _step(report, "collections")["status"] == "changed"
        assert collection_problem(PostureHome(env.home), NAME, collection_lock.collections[NAME]) is None

    def test_a_corrupted_artefact_installs_nothing(self, env, collection_lock, mirror):  # noqa: F811
        artefact = next((mirror.root / "collections").rglob("*.tar.gz"))
        artefact.write_bytes(artefact.read_bytes()[:-10] + b"0123456789")
        report = run_setup(env.ctx(lock_override=collection_lock), STEPS, only=_collections_only())
        step = _step(report, "collections")
        assert step["status"] == "failed" and "does not match the lockfile sha256" in step["detail"]
        assert not collection_dir(PostureHome(env.home), NAME).exists()
        assert not list((env.home / "cache" / "collections").glob("*"))

    def test_ansible_cfg_puts_the_pinned_collections_first(self, env, collection_lock):  # noqa: F811
        run_setup(env.ctx(lock_override=collection_lock), STEPS, only=_collections_only())
        cfg = (env.home / "ansible" / "ansible.cfg").read_text()
        assert f"collections_path = {env.home / 'ansible' / 'collections'}:~/.ansible/collections:" in cfg

    def test_doctor_shares_the_verification(self, env, collection_lock, monkeypatch):  # noqa: F811
        from src.posture.doctor import _ansible_collections
        from src.posture.service import ServiceContext

        ctx = ServiceContext(home=PostureHome(env.home), lock=collection_lock)
        assert _ansible_collections(ctx).status == "warn"
        run_setup(env.ctx(lock_override=collection_lock), STEPS, only=_collections_only())
        assert _ansible_collections(ctx).status == "ok"
        (collection_dir(PostureHome(env.home), NAME) / "README.md").write_text("changed\n")
        check = _ansible_collections(ctx)
        assert check.status == "fail" and "modified README.md" in check.detail

    def test_packaged_lockfile_pins_ansible_windows(self):
        windows = load_lockfile().collections["ansible.windows"]
        assert windows.url.startswith("https://galaxy.ansible.com/") and len(windows.manifest_sha256) == 64

    @pytest.mark.parametrize(
        ("name", "field", "value"),
        [
            ("Bad Name", None, None),
            (NAME, "url", "http://galaxy.example/x.tar.gz"),
            (NAME, "url", "https://galaxy.example/x.zip"),
            (NAME, "sha256", "ABC"),
        ],
    )
    def test_unsafe_collection_pins_are_refused(self, name, field, value):
        entry = {"version": "1.0.0", "license": "GPL-3.0-or-later", "url": "https://g.example/a-b-1.0.0.tar.gz"}
        entry |= {"sha256": "a" * 64, "manifest_sha256": "b" * 64}
        if field:
            entry[field] = value
        with pytest.raises(ConfigError):
            load_lockfile(text=yaml.safe_dump({"lock_version": 1, "tools": {}, "collections": {name: entry}}))


class TestPythonEnv:
    def test_requirements_parse_with_markers_and_hashes(self):
        text = (
            "# header\npyyaml==6.0.3 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n"
            "ansible-core==2.22.0 ; python_full_version >= '3.13' \\\n    --hash=sha256:cc\n"
        )
        assert pinned_requirements(text) == [
            ("pyyaml", "6.0.3", None),
            ("ansible-core", "2.22.0", "python_full_version >= '3.13'"),
        ]

    def test_this_environment_matches_the_release_lock(self):
        assert environment_drift(packages_module.REQUIREMENTS) == []

    @pytest.mark.skipif(shutil.which("uv") is None, reason="needs uv")
    def test_requirements_lock_is_exported_from_uv_lock(self):
        exported = subprocess.run(
            [
                "uv",
                "export",
                "--frozen",
                "--no-dev",
                "--extra",
                "posture",
                "--no-emit-project",
                "--format",
                "requirements-txt",
            ],
            capture_output=True,
            text=True,
            check=True,
            cwd=REPO_ROOT,
        ).stdout
        committed = packages_module.REQUIREMENTS.read_text()
        assert pinned_requirements(exported) == pinned_requirements(committed), (
            "src/posture/setup/requirements-posture.lock.txt is stale: regenerate it with "
            "uv export --frozen --no-dev --extra posture --no-emit-project --format requirements-txt -q"
        )
        assert sorted(line.strip() for line in exported.splitlines() if "--hash" in line) == sorted(
            line.strip() for line in committed.splitlines() if "--hash" in line
        )

    def _drifting(self, tmp_path, monkeypatch) -> None:
        requirements = tmp_path / "requirements.txt"
        requirements.write_text(
            "pyyaml==0.0.1\nnot-installed-anywhere==1.0 ; python_version >= '3'\nskipped==1 ; sys_platform == 'nope'\n"
        )
        monkeypatch.setattr(packages_module, "REQUIREMENTS", requirements)

    def test_drift_in_a_checkout_is_synced_with_uv(self, env, tmp_path, monkeypatch):  # noqa: F811
        self._drifting(tmp_path, monkeypatch)
        calls = []

        def fake_run(argv, timeout=120):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, "", "")

        ctx = env.ctx()
        ctx = type(ctx)(**{**ctx.__dict__, "run": fake_run, "which": lambda name: f"/usr/bin/{name}"})
        check = run_setup(type(ctx)(**{**ctx.__dict__, "check": True}), STEPS, only=frozenset({"python_env"}))
        detail = _step(check, "python_env")["changes"][0]["detail"]
        assert (
            "2 distribution(s) differ" in detail and "pyyaml" in detail and "not-installed-anywhere missing" in detail
        )
        report = run_setup(ctx, STEPS, only=frozenset({"python_env"}))
        assert calls == [
            [
                "/usr/bin/uv",
                "sync",
                "--frozen",
                "--inexact",
                "--no-dev",
                "--extra",
                "posture",
                "--project",
                str(REPO_ROOT),
            ]
        ]
        assert _step(report, "python_env")["status"] == "failed", "fake sync changes nothing, so it must not converge"

    def test_drift_outside_a_checkout_is_a_manual_action(self, env, tmp_path, monkeypatch):  # noqa: F811
        self._drifting(tmp_path, monkeypatch)
        monkeypatch.setattr(packages_module, "checkout_root", lambda: None)
        report = run_setup(env.ctx(), STEPS, only=frozenset({"python_env"}))
        change = _step(report, "python_env")["changes"][0]
        assert change["manual"] and "./setup.sh --only posture" in change["detail"]
        assert report["exit_code"] == EXIT_MANUAL


class TestUninstall:
    def _installed(self, env, claude=True):  # noqa: F811
        config = env.user / ".claude.json"
        ir_entry = {"type": "stdio", "command": "uv", "args": ["run", "crowdsentinel-mcp-server"], "env": {}}
        config.write_text(json.dumps({"mcpServers": {"crowdsentinel": ir_entry}}))
        report = run_setup(
            env.ctx(claude=claude, mcp_clients=["claude-code"]), STEPS, only=_only("config", "mcp_clients")
        )
        assert report["exit_code"] == EXIT_OK, report
        return config, ir_entry

    def test_uninstall_removes_only_our_entry_and_keeps_the_home(self, env):  # noqa: F811
        config, ir_entry = self._installed(env)
        report = run_setup(env.ctx(claude=True), UNINSTALL_STEPS, uninstall=True)
        assert _statuses(report) == {
            "unregister_clients": "changed",
            "remove_service": "ok",
            "remove_timers": "ok",
            "purge_home": "skipped",
        }
        assert json.loads(config.read_text())["mcpServers"] == {"crowdsentinel": ir_entry}
        assert (env.home / "config" / "posture.yaml").is_file() and report["operation"] == "uninstall"
        again = run_setup(env.ctx(claude=True), UNINSTALL_STEPS, uninstall=True)
        assert again["exit_code"] == EXIT_OK and again["changed"] == 0

    def test_check_mode_lists_what_uninstall_would_remove(self, env):  # noqa: F811
        self._installed(env)
        report = run_setup(env.ctx(check=True, claude=True), UNINSTALL_STEPS, uninstall=True)
        assert report["exit_code"] == EXIT_CHECK_PENDING
        assert "crowdsentinel-posture" in json.loads((env.user / ".claude.json").read_text())["mcpServers"]

    def test_purge_removes_the_home(self, env):  # noqa: F811
        self._installed(env)
        ctx = env.ctx(claude=True)
        purge = type(ctx)(
            **{**ctx.__dict__, "settings": type(ctx.settings)(**{**ctx.settings.__dict__, "purge": True})}
        )
        report = run_setup(purge, UNINSTALL_STEPS, uninstall=True)
        assert _statuses(report) == {
            "unregister_clients": "changed",
            "remove_service": "ok",
            "remove_timers": "ok",
            "purge_home": "changed",
        }
        assert "posture.yaml" not in _step(report, "purge_home")["changes"][0]["detail"]  # top-level names only
        assert not env.home.exists() and report["log"] is None
        again = run_setup(purge, UNINSTALL_STEPS, uninstall=True)
        assert again["exit_code"] == EXIT_OK and again["changed"] == 0 and not env.home.exists()

    def test_purge_refuses_something_that_is_not_a_posture_home(self, env, tmp_path):  # noqa: F811
        stranger = tmp_path / "stranger"
        (stranger / "documents").mkdir(parents=True)
        ctx = env.ctx()
        settings = type(ctx.settings)(**{**ctx.settings.__dict__, "purge": True, "home": PostureHome(stranger)})
        report = run_setup(type(ctx)(**{**ctx.__dict__, "settings": settings}), UNINSTALL_STEPS, uninstall=True)
        assert _step(report, "purge_home")["status"] == "failed" and (stranger / "documents").is_dir()
        assert "no .posture-home marker" in _step(report, "purge_home")["detail"]

    def test_purge_refuses_a_home_that_holds_teams(self, env):  # noqa: F811 - review of d04e250
        self._installed(env)
        (env.home / "tenants" / "blue1" / "state").mkdir(parents=True)
        ctx = env.ctx(claude=True)
        settings = type(ctx.settings)(**{**ctx.settings.__dict__, "purge": True})
        report = run_setup(type(ctx)(**{**ctx.__dict__, "settings": settings}), UNINSTALL_STEPS, uninstall=True)
        assert "holds the homes of team(s) blue1" in _step(report, "purge_home")["detail"]
        assert (env.home / "tenants" / "blue1" / "state").is_dir() and (env.home / "config").is_dir()

    def test_purge_refuses_the_users_home(self, env):  # noqa: F811
        (env.user / "state").mkdir()
        (env.user / "state" / "ledger.jsonl").write_text("")
        ctx = env.ctx()
        settings = type(ctx.settings)(**{**ctx.settings.__dict__, "purge": True, "home": PostureHome(env.user)})
        report = run_setup(type(ctx)(**{**ctx.__dict__, "settings": settings}), UNINSTALL_STEPS, uninstall=True)
        assert "home directory" in _step(report, "purge_home")["detail"] and env.user.is_dir()

    def test_uninstall_without_an_install_creates_nothing(self, env):  # noqa: F811
        report = run_setup(env.ctx(), UNINSTALL_STEPS, uninstall=True)
        assert report["exit_code"] == EXIT_OK and not env.home.exists()


def _cli(tmp_path: Path, *args: str) -> subprocess.CompletedProcess:
    script = f"import sys; sys.argv = ['crowdsentinel'] + {list(args)!r}; from src.cli.main import main; main()"
    environ = {
        "HOME": str(tmp_path / "user"),
        "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph"),
        "PATH": "/usr/bin:/bin",
    }
    return subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=120, env=environ, cwd=REPO_ROOT
    )


@pytest.mark.parametrize("args", [("--purge",), ("--uninstall", "--purge"), ("--purge", "--yes")])
def test_purge_needs_uninstall_and_yes(tmp_path, args):
    (tmp_path / "ph").mkdir()
    result = _cli(tmp_path, "posture", "setup", *args)
    assert result.returncode == 2 and "--purge needs --uninstall and --yes" in result.stderr
    assert (tmp_path / "ph").is_dir()


def test_config_still_loads_after_setup(env):  # noqa: F811
    run_setup(env.ctx(), STEPS, only=_only("config"))
    assert load_posture_config(PostureHome(env.home)).source == "file"


class TestReviewFixes:
    def _installed(self, env, collection_lock):  # noqa: F811
        run_setup(env.ctx(lock_override=collection_lock), STEPS, only=_collections_only())
        return collection_dir(PostureHome(env.home), NAME)

    def test_bytecode_caches_hold_only_regular_pyc_files(self, env, collection_lock, tmp_path):  # noqa: F811
        directory = self._installed(env, collection_lock)
        pinned = collection_lock.collections[NAME]
        cache = directory / "plugins" / "modules" / "__pycache__"
        cache.mkdir()
        (cache / "noop.cpython-313.pyc").write_bytes(b"\x00" * 16)
        assert collection_problem(PostureHome(env.home), NAME, pinned) is None
        (cache / "notes.txt").write_text("planted")
        assert "unexpected file" in collection_problem(PostureHome(env.home), NAME, pinned)
        (cache / "notes.txt").unlink()
        (cache / "evil").symlink_to(tmp_path)
        assert "unexpected symlink" in collection_problem(PostureHome(env.home), NAME, pinned)

    def test_a_symlinked_cache_directory_is_caught(self, env, collection_lock, tmp_path):  # noqa: F811
        directory = self._installed(env, collection_lock)
        (directory / "plugins" / "__pycache__").symlink_to(tmp_path)
        problem = collection_problem(PostureHome(env.home), NAME, collection_lock.collections[NAME])
        assert problem == "unexpected symlink plugins/__pycache__"

    def test_install_never_deletes_through_a_symlinked_parent(self, env, collection_lock, tmp_path):  # noqa: F811
        from src.posture.errors import ToolStoreError
        from src.posture.toolstore import galaxy

        directory = self._installed(env, collection_lock)
        outside = tmp_path / "outside"
        shutil.move(str(directory.parent), outside)
        directory.parent.symlink_to(outside)
        tarball = next((env.home / "cache" / "collections").glob("*.tar.gz"))
        with pytest.raises(ToolStoreError, match="symlinked parent"):
            galaxy.install(PostureHome(env.home), NAME, collection_lock.collections[NAME], tarball)
        assert (outside / "pinned" / "MANIFEST.json").is_file()

    def test_runs_and_listings_use_the_pinned_path_whatever_the_environment_says(
        self,
        env,  # noqa: F811
        collection_lock,
        tmp_path,
        monkeypatch,
    ):
        from src.posture.executors.collections import installed_collections
        from src.posture.executors.settings import run_envvars
        from src.posture.toolstore.galaxy import ansible_env

        self._installed(env, collection_lock)
        home = PostureHome(env.home)
        monkeypatch.setenv("ANSIBLE_COLLECTIONS_PATH", str(tmp_path / "operator-collections"))
        assert NAME not in installed_collections()
        assert NAME in installed_collections(overrides=ansible_env(home))
        envvars = run_envvars(home.known_hosts, home.ansible_config, ansible_env(home))
        assert envvars["ANSIBLE_COLLECTIONS_PATH"].startswith(f"{env.home}/ansible/collections:")
        assert envvars["PYTHONDONTWRITEBYTECODE"] == "1"

    def test_purge_needs_the_marker_that_setup_writes(self, env):  # noqa: F811
        run_setup(env.ctx(), STEPS, only=_only("config"))
        marker = env.home / ".posture-home"
        assert marker.is_file()
        marker.unlink()
        ctx = env.ctx()
        purge = type(ctx)(
            **{**ctx.__dict__, "settings": type(ctx.settings)(**{**ctx.settings.__dict__, "purge": True})}
        )
        report = run_setup(purge, UNINSTALL_STEPS, uninstall=True)
        assert _step(report, "purge_home")["status"] == "failed" and env.home.is_dir()

    def test_purge_refuses_a_home_under_a_symlinked_parent(self, env, tmp_path):  # noqa: F811
        real = tmp_path / "real"
        real.mkdir()
        (tmp_path / "linked").symlink_to(real)
        ctx = env.ctx()
        settings = type(ctx.settings)(
            **{**ctx.settings.__dict__, "home": PostureHome(tmp_path / "linked" / "ph"), "purge": False}
        )
        run_setup(type(ctx)(**{**ctx.__dict__, "settings": settings}), STEPS, only=_only())
        fresh = env.ctx()  # a new run id, as every CLI run has
        settings = type(settings)(**{**settings.__dict__, "purge": True})
        report = run_setup(type(fresh)(**{**fresh.__dict__, "settings": settings}), UNINSTALL_STEPS, uninstall=True)
        assert "symlinked parent" in _step(report, "purge_home")["detail"] and (real / "ph").is_dir()

    @pytest.mark.skipif(sys.platform == "darwin", reason="Linux config path")
    def test_desktop_uninstall_keeps_other_entries_and_non_ascii(self, env):  # noqa: F811
        path = env.user / ".config" / "Claude" / "claude_desktop_config.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"mcpServers": {"café": {"command": "x"}}}, ensure_ascii=False))
        run_setup(env.ctx(mcp_clients=["claude-desktop"]), STEPS, only=_only("mcp_clients"))
        report = run_setup(env.ctx(), UNINSTALL_STEPS, uninstall=True)
        assert _step(report, "unregister_clients")["status"] == "changed"
        assert "café" in path.read_text() and "crowdsentinel-posture" not in path.read_text()
        assert list(path.parent.glob("claude_desktop_config.json.posture-backup-*"))

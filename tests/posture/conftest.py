"""Shared fixtures for posture tests.

Every address and name here is documentation-only (RFC 5737 / RFC 2606). Nothing is taken from
the CrowdSentinel range, so these fixtures also act as an example of real-life configuration.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

try:
    import yaml
except ModuleNotFoundError:  # the posture extra is not installed (a plain `uv sync`)
    yaml = None  # type: ignore[assignment]

# Without the posture extra (`uv sync --extra posture`) nothing here can run: no posture test is
# collected (CI installs the extra; a plain dev environment skips posture instead of erroring).
collect_ignore_glob = [] if yaml is not None else ["test_*.py"]

# Posture needs Python >= 3.11: ansible-core's controller floor (the posture extra installs without
# Ansible on 3.10, and `crowdsentinel posture doctor` says why). On an older Python the posture tests
# are skipped, except those that check what posture reports there.
POSTURE_PYTHON = (3, 11)
RUN_ON_OLDER_PYTHON = frozenset({"test_platform.py"})


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    import sys

    if sys.version_info >= POSTURE_PYTHON:
        return
    skip = pytest.mark.skip(reason="posture needs Python >= 3.11 (ansible-core's controller floor)")
    here = Path(__file__).resolve().parent
    for item in items:
        path = Path(str(item.fspath)).resolve()
        if path.parent == here and path.name not in RUN_ON_OLDER_PYTHON:
            item.add_marker(skip)


@pytest.fixture(autouse=True, scope="session")
def _ansible_temp(tmp_path_factory: pytest.TempPathFactory) -> Any:
    """Ansible's temporary files go under pytest's tmp, not the real ~/.ansible/tmp."""
    base = tmp_path_factory.mktemp("ansible-tmp")
    patch = pytest.MonkeyPatch()
    patch.setenv("ANSIBLE_LOCAL_TEMP", str(base / "local"))
    patch.setenv("ANSIBLE_REMOTE_TEMP", str(base / "remote"))
    yield
    patch.undo()


@pytest.fixture(autouse=True)
def _no_container_runtime(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Posture picks the execution environment when podman is installed (ee.mode auto), so tests
    would differ between a machine without it and one with it (GitHub's runners have podman and
    docker). Unless a test is marked `container_runtime`, posture finds neither, in this process
    and in the CLI processes tests start (their PATH leaves out directories holding them)."""
    if request.node.get_closest_marker("container_runtime"):
        return
    import os
    import shutil

    real = shutil.which
    hidden = {"podman", "docker"}
    monkeypatch.setattr(
        shutil, "which", lambda name, *a, **k: None if Path(str(name)).name in hidden else real(name, *a, **k)
    )
    monkeypatch.setenv("PATH", os.pathsep.join(_without_runtimes(os.environ.get("PATH", ""), hidden)))


def _without_runtimes(path: str, hidden: set[str]) -> list[str]:
    """PATH entries, those holding podman or docker replaced by a directory of links to the rest."""
    import hashlib
    import os
    import tempfile

    kept = []
    for entry in path.split(os.pathsep):
        folder = Path(entry or ".")
        if not any((folder / name).exists() for name in hidden):
            kept.append(entry)
            continue
        digest = hashlib.sha256(str(folder.resolve()).encode()).hexdigest()[:16]  # stable across runs
        shadow = Path(tempfile.gettempdir()) / f"posture-tests-path-{os.getuid()}" / digest
        if not shadow.is_dir():
            shadow.mkdir(parents=True, exist_ok=True)
            for item in folder.iterdir():
                if item.name not in hidden and not (shadow / item.name).exists():
                    try:
                        (shadow / item.name).symlink_to(item)
                    except OSError:
                        continue
        kept.append(str(shadow))
    return kept


FIXED_NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)

INVENTORY: dict[str, Any] = {
    "all": {
        "children": {
            "linux": {
                "hosts": {
                    "web01.corp.example": {"ansible_host": "192.0.2.10", "posture_asset_class": "server_general"},
                    "db01.corp.example": {"ansible_host": "192.0.2.200"},
                    "plc01.corp.example": {"ansible_host": "192.0.2.20", "posture_asset_class": "ot_ics"},
                    "ext01.example.net": {"ansible_host": "198.51.100.7"},
                    "drift01.corp.example": {"ansible_host": "198.51.100.9"},
                },
            },
            "windows": {
                "hosts": {"ws01.corp.example": {"ansible_host": "192.0.2.30", "posture_asset_class": "workstation"}},
                "vars": {"ansible_connection": "psrp", "ansible_password": "never-exposed-fixture-value"},
            },
        }
    }
}


def _scope(base: datetime, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "version": 1,
        "authorised_by": "Head of Security Operations (test fixture)",
        "valid_from": (base - timedelta(days=1)).isoformat(),
        "valid_until": (base + timedelta(days=30)).isoformat(),
        "include": {"cidrs": ["192.0.2.0/24"], "fqdn_suffixes": ["corp.example"]},
        "exclude": {"cidrs": ["192.0.2.128/25"], "hosts": ["legacy01.corp.example"], "asset_classes": ["appliance"]},
    }
    return {**data, **overrides}


@pytest.fixture
def now() -> datetime:
    return FIXED_NOW


@pytest.fixture
def make_scope() -> Callable[..., dict[str, Any]]:
    """Factory: make_scope(base=<datetime>, **overrides) -> scope.yaml content."""

    def factory(base: datetime = FIXED_NOW, **overrides: Any) -> dict[str, Any]:
        return _scope(base, **overrides)

    return factory


@pytest.fixture
def write_yaml() -> Callable[[Path, Any], Path]:
    def writer(path: Path, data: Any) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(data, sort_keys=False))
        return path

    return writer


@pytest.fixture
def posture_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty posture home created 0700, as `posture scope import` and setup create it.

    Created explicitly because a umask such as 002 would otherwise leave it group-writable,
    which doctor rightly reports as a failure.
    """
    home = tmp_path / "posture-home"
    home.mkdir(mode=0o700)
    home.chmod(0o700)
    monkeypatch.setenv("CROWDSENTINEL_POSTURE_HOME", str(home))
    return home


@pytest.fixture
def inventory_file(tmp_path: Path, write_yaml) -> Path:
    return write_yaml(tmp_path / "inventory" / "hosts.yml", INVENTORY)


@pytest.fixture
def configured_home(posture_home: Path, inventory_file: Path, write_yaml, make_scope, tmp_path: Path) -> Path:
    """A posture home with posture.yaml (inventory source) and a scope valid *now* (wall clock),
    installed through the real import path so it is recorded in the ledger."""
    from src.posture.service import ServiceContext, scope_import

    write_yaml(
        posture_home / "config" / "posture.yaml", {"config_version": 1, "inventory": {"sources": [str(inventory_file)]}}
    )
    incoming = write_yaml(tmp_path / "incoming-scope.yaml", make_scope(datetime.now(timezone.utc)))
    scope_import(ServiceContext.from_env(), incoming, actor="fixture@test")
    return posture_home


def _approver_keypair(folder: Path, name: str) -> tuple[Path, str]:
    import subprocess

    key = folder / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return key, (folder / f"{name}.pub").read_text().strip()


@pytest.fixture
def approver(configured_home: Path, tmp_path: Path) -> tuple[Any, Path, Path]:
    """A configured home whose posture.yaml names alice's key as the approver; also mallory's key."""
    from src.posture.service import ServiceContext

    alice, alice_pub = _approver_keypair(tmp_path, "alice")
    mallory, _ = _approver_keypair(tmp_path, "mallory")
    config_file = configured_home / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0,
                               "approver_keys": [{"identity": "alice@corp", "key": alice_pub}]}  # fmt: skip
    config_file.write_text(yaml.safe_dump(document))
    return ServiceContext.from_env(), alice, mallory

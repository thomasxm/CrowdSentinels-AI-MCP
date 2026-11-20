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
except ModuleNotFoundError:  # no PyYAML at all
    yaml = None  # type: ignore[assignment]


def _posture_extra_installed() -> bool:
    """The posture extra: PyYAML, and on Python >= 3.11 ansible-runner (PyYAML alone also comes with
    the dev tools, so it proves nothing). Below 3.11 the extra has no Ansible at all."""
    import importlib.util
    import sys

    if yaml is None:
        return False
    return sys.version_info < (3, 11) or importlib.util.find_spec("ansible_runner") is not None


# Without the posture extra (`uv sync --extra posture`) the posture tests are not collected (CI
# installs it; a plain dev environment skips posture instead of erroring).
collect_ignore_glob = [] if _posture_extra_installed() else ["test_*.py"]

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


@pytest.fixture(scope="session")
def _path_without_runtimes(tmp_path_factory: pytest.TempPathFactory) -> str:
    """PATH with the directories that hold podman or docker replaced by private directories of links
    to everything else in them: made once per session under pytest's own tmp (never a shared,
    predictable path another user or an interrupted run could have prepared)."""
    import os

    hidden = {"podman", "docker"}
    kept = []
    for n, entry in enumerate(os.environ.get("PATH", "").split(os.pathsep)):
        folder = Path(entry or ".")
        if not any((folder / name).exists() for name in hidden):
            kept.append(entry)
            continue
        shadow = tmp_path_factory.mktemp(f"path-{n}")
        for item in folder.iterdir():
            if item.name not in hidden:
                try:
                    (shadow / item.name).symlink_to(item)
                except OSError:
                    continue
        kept.append(str(shadow))
    return os.pathsep.join(kept)


@pytest.fixture(autouse=True)
def _no_container_runtime(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Posture picks the execution environment when podman is installed (ee.mode auto), so tests
    would differ between a machine without it and one with it (GitHub's runners have podman and
    docker). Unless a test is marked `container_runtime`, posture finds neither, in this process
    and in the CLI processes tests start."""
    if request.node.get_closest_marker("container_runtime"):
        return
    import shutil

    real = shutil.which
    hidden = {"podman", "docker"}
    monkeypatch.setattr(
        shutil, "which", lambda name, *a, **k: None if Path(str(name)).name in hidden else real(name, *a, **k)
    )
    monkeypatch.setenv("PATH", request.getfixturevalue("_path_without_runtimes"))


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


@pytest.fixture
def ad_home(configured_home: Path, write_yaml, tmp_path: Path) -> Path:
    """The configured home, its inventory naming corp.example as ws01's domain (posture_ad_domain):
    the domain a PingCastle or Locksmith report may be imported for."""
    import json

    inventory = json.loads(json.dumps(INVENTORY))
    inventory["all"]["children"]["windows"]["hosts"]["ws01.corp.example"]["posture_ad_domain"] = "corp.example"
    source = write_yaml(tmp_path / "inventory" / "ad-hosts.yml", inventory)
    config_file = configured_home / "config" / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["inventory"]["sources"] = [str(source)]
    config_file.write_text(yaml.safe_dump(document))
    return configured_home

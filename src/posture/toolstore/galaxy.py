"""Pinned Ansible collections: fetch the lockfile artefact, install it offline
under `<home>/ansible/collections`, and verify the installed copy.

Verification needs no network and no tarball. The installed MANIFEST.json must have the digest the
lockfile records, FILES.json must have the digest that MANIFEST.json records, and every file must
match its FILES.json digest. Files the collection did not ship are reported too (bytecode caches
excepted). Setup and doctor share `collection_problem`, so they cannot disagree.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

from src.posture.config.models import ToolStoreConfig
from src.posture.errors import ToolStoreError
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.tooling import ansible_tool, path_with_posture_first
from src.posture.toolstore import sources
from src.posture.toolstore.lockfile import Collection
from src.shared.download import DownloadError

INSTALL_TIMEOUT = 300
_SHIPPED_BY_GALAXY = frozenset({"MANIFEST.json", "FILES.json"})


def collections_root(home: PostureHome) -> Path:
    return home.root / "ansible" / "collections"


def collections_path_value(home: PostureHome) -> str:
    """Ansible's collection search path for posture: the pinned tree first, then Ansible's own
    defaults, so inventory plugins the operator installed keep working."""
    return f"{collections_root(home)}:~/.ansible/collections:/usr/share/ansible/collections"


def ansible_env(home: PostureHome) -> dict[str, str]:
    """Environment for every posture Ansible process. An operator's ANSIBLE_COLLECTIONS_PATH would
    otherwise override ansible.cfg and run collections other than the verified ones."""
    value = collections_path_value(home)
    return {"ANSIBLE_COLLECTIONS_PATH": value, "ANSIBLE_COLLECTIONS_PATHS": value, "PYTHONDONTWRITEBYTECODE": "1"}


def collection_dir(home: PostureHome, name: str) -> Path:
    namespace, short = name.split(".")
    return collections_root(home) / "ansible_collections" / namespace / short


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _listed_files(files_json: bytes) -> tuple[dict[str, str], str | None]:
    """{relative path: sha256} from FILES.json, or a problem."""
    try:
        entries = json.loads(files_json)["files"]
    except (ValueError, KeyError, TypeError):
        return {}, "FILES.json is not a collection file manifest"
    listed = {}
    for entry in entries:
        name = str(entry.get("name", ""))
        if PurePosixPath(name).is_absolute() or ".." in PurePosixPath(name).parts:
            return {}, "FILES.json names a path outside the collection"
        if entry.get("ftype") == "file":
            listed[name] = str(entry.get("chksum_sha256"))
    return listed, None


def _bytecode(relative: str) -> bool:
    """A bytecode cache file: a regular *.pyc directly inside a __pycache__ directory."""
    parts = PurePosixPath(relative).parts
    return len(parts) >= 2 and parts[-2] == "__pycache__" and parts[-1].endswith(".pyc")


def _unexpected(directory: Path, listed: dict[str, str]) -> str | None:
    """Anything the collection did not ship. Bytecode caches are tolerated only as regular .pyc
    files (posture runs Ansible with PYTHONDONTWRITEBYTECODE, so they should not appear at all)."""
    for root, dirnames, filenames in os.walk(directory, followlinks=False):
        for name in [*dirnames, *filenames]:
            path = Path(root) / name
            relative = path.relative_to(directory).as_posix()
            if path.is_symlink():
                return f"unexpected symlink {relative}"
            if path.is_dir():
                continue
            if not path.is_file():
                return f"unexpected special file {relative}"
            if relative not in listed and relative not in _SHIPPED_BY_GALAXY and not _bytecode(relative):
                return f"unexpected file {relative}"
    return None


def collection_problem(home: PostureHome, name: str, pinned: Collection) -> str | None:
    """None if the pinned version is installed and every file is intact, else what is wrong."""
    directory = collection_dir(home, name)
    if not directory.is_dir() or directory.is_symlink():
        return "not installed"
    try:
        manifest = (directory / "MANIFEST.json").read_bytes()
        if hashlib.sha256(manifest).hexdigest() != pinned.manifest_sha256:
            return f"not the pinned {pinned.version} (MANIFEST.json differs)"
        files_json = (directory / "FILES.json").read_bytes()
        expected = json.loads(manifest)["file_manifest_file"]["chksum_sha256"]
        if hashlib.sha256(files_json).hexdigest() != expected:
            return "FILES.json was modified"
        listed, problem = _listed_files(files_json)
        if problem:
            return problem
        for relative, digest in sorted(listed.items()):
            path = directory / relative
            if path.is_symlink() or not path.is_file():
                return f"missing {relative}"
            if _sha256_file(path) != digest:
                return f"modified {relative}"
        return _unexpected(directory, listed)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return f"cannot verify ({exc.__class__.__name__})"


def _source_url(name: str, pinned: Collection, settings: ToolStoreConfig) -> str:
    relative = f"collections/{name}/{pinned.version}/{pinned.filename}"
    return sources.location(settings.local_mirror, settings.mirror, relative, pinned.url)


def fetch(home: PostureHome, name: str, pinned: Collection, settings: ToolStoreConfig) -> Path:
    """The artefact in `<home>/cache/collections`, downloaded only if absent or wrong."""
    cache = ensure_private_dir(home.root / "cache" / "collections")
    target = cache / pinned.filename
    if target.is_file() and not target.is_symlink() and _sha256_file(target) == pinned.sha256:
        return target
    part = target.with_name(target.name + ".part")
    part.unlink(missing_ok=True)  # left by a killed run
    try:
        result = sources.fetch(
            _source_url(name, pinned, settings),
            part,
            max_bytes=settings.max_download_mb * 1024 * 1024,
            timeout=settings.timeout_seconds,
            ca_bundle=settings.ca_bundle,
        )
    except DownloadError as exc:
        raise ToolStoreError(f"{name} {pinned.version}: download failed: {exc}") from exc
    if result.sha256 != pinned.sha256:
        part.unlink(missing_ok=True)
        raise ToolStoreError(f"{name} {pinned.version}: artefact does not match the lockfile sha256; nothing installed")
    os.replace(part, target)
    return target


def install(home: PostureHome, name: str, pinned: Collection, tarball: Path) -> None:
    """`ansible-galaxy collection install --offline` of a verified artefact into the posture tree."""
    galaxy = ansible_tool("ansible-galaxy")
    if galaxy is None:
        raise ToolStoreError("ansible-galaxy not found: install the posture extra")
    root = ensure_private_dir(collections_root(home))
    existing = collection_dir(home, name)
    if existing.is_symlink():
        existing.unlink()
    elif existing.exists():
        if not existing.resolve().is_relative_to(root.resolve()):
            raise ToolStoreError(f"{existing} resolves outside {root}: a symlinked parent; fix it by hand")
        shutil.rmtree(existing)  # it failed verification: never let ansible-galaxy reuse any of it
    argv = [galaxy, "collection", "install", "--offline", "--no-deps", "--force", "-p", str(root), str(tarball)]
    with tempfile.TemporaryDirectory(prefix="posture-galaxy-") as scratch:
        env = {
            **os.environ,
            "ANSIBLE_LOCAL_TEMP": f"{scratch}/tmp",  # noqa: S108  # inside the TemporaryDirectory above, not /tmp
            "ANSIBLE_GALAXY_CACHE_DIR": f"{scratch}/cache",
            **ansible_env(home),
            "ANSIBLE_COLLECTIONS_PATH": str(root),
            "PATH": path_with_posture_first(),
        }
        try:
            completed = subprocess.run(  # fixed argv, no shell
                argv, capture_output=True, text=True, timeout=INSTALL_TIMEOUT, check=False, env=env
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ToolStoreError(f"{name}: ansible-galaxy failed to run ({exc.__class__.__name__})") from exc
    if completed.returncode != 0:
        raise ToolStoreError(f"{name}: ansible-galaxy install failed: {completed.stderr.strip()[-300:]}")
    problem = collection_problem(home, name, pinned)
    if problem:
        raise ToolStoreError(f"{name}: installed copy does not verify ({problem})")

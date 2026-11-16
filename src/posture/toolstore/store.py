"""Content-addressed tool store.

Layout:  <home>/tool-store/<tool>/<version>/<artefact sha256>/{<binary>, manifest.json}
         <home>/tool-store/<tool>/current -> <version>/<artefact sha256>   (flipped atomically)

Integrity rules:
- The store must be private to the posture user: every path from `tool-store` down to the binary
  must be owned by the posture user, not group- or world-writable, and not a symlink. Otherwise
  nothing is trusted or written.
- An artefact is downloaded into private staging and checked against the lockfile SHA-256. The
  binary is extracted (regular file only, size-capped) and the slot is moved into place in one
  rename, so a slot is either complete or absent.
- Raw-binary artefacts are re-verified against the lockfile itself. Extracted binaries are
  verified against the hash recorded at install time, inside the private store.
- Installs are serialised by a store lock and re-checked once it is held.
- Consumers execute or push a `materialize()`d copy, hashed from the same bytes it was written
  from. `binary()` is advisory (status display).
- A slot that fails verification is quarantined, not deleted: a modified scanner may be evidence.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import platform as platform_module
import secrets
import shutil
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.posture.config.models import ToolStoreConfig
from src.posture.errors import ToolStoreError
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.toolstore import sources
from src.posture.toolstore.archive import extract_member
from src.posture.toolstore.lockfile import Artifact, Lockfile, Tool
from src.shared.download import DownloadError

MACHINE_PLATFORMS = {
    "x86_64": "linux-x86_64",
    "amd64": "linux-x86_64",
    "aarch64": "linux-aarch64",
    "arm64": "linux-aarch64",
}
MANIFEST = "manifest.json"
CHUNK = 1024 * 1024


def controller_platform(machine: str | None = None) -> str:
    name = (machine or platform_module.machine()).lower()
    if name not in MACHINE_PLATFORMS:
        raise ToolStoreError(f"unsupported controller architecture {name!r}")
    return MACHINE_PLATFORMS[name]


def _private_problem(path: Path) -> str | None:
    """Why `path` is not private to the posture user, or None."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return "missing"
    if stat.S_ISLNK(info.st_mode):
        return f"{path} is a symlink"
    if info.st_uid != os.geteuid():
        return f"{path} is not owned by the posture user"
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"{path} is group/world-writable"
    return None


def _hash_open_file(fd: int) -> str:
    digest = hashlib.sha256()
    with os.fdopen(os.dup(fd), "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class InstalledTool:
    tool_id: str
    version: str
    platform: str
    path: Path
    artifact_sha256: str
    binary_sha256: str
    source_url: str


@dataclass(frozen=True)
class ToolStatus:
    tool_id: str
    version: str
    distribution: str
    state: str  # installed | missing | tampered | untrusted | byo_required | not_for_platform | error
    path: str | None = None
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool_id,
            "version": self.version,
            "distribution": self.distribution,
            "state": self.state,
            "path": self.path,
            "detail": self.detail,
        }


class ToolStore:
    def __init__(self, home: PostureHome, lock: Lockfile, settings: ToolStoreConfig) -> None:
        self._root = home.tool_store_dir
        self._lock = lock
        self._settings = settings

    @property
    def max_bytes(self) -> int:
        return self._settings.max_download_mb * 1024 * 1024

    def version(self, tool_id: str) -> str:
        """The pinned version this store's lockfile (possibly a rollback generation) names."""
        return self._tool(tool_id).version

    def _tool(self, tool_id: str) -> Tool:
        if tool_id not in self._lock.tools:
            raise ToolStoreError(f"unknown tool {tool_id!r} (lockfile: {', '.join(sorted(self._lock.tools))})")
        return self._lock.tools[tool_id]

    def _slot(self, tool_id: str, tool: Tool, artifact: Artifact) -> Path:
        return self._root / tool_id / tool.version / artifact.sha256

    def _chain_problem(self, slot: Path, tool: Tool) -> str | None:
        chain = (
            self._root.parent,
            self._root,
            slot.parent.parent,
            slot.parent,
            slot,
            slot / tool.binary,
            slot / MANIFEST,
        )
        for path in chain:
            problem = _private_problem(path)
            if problem:
                return problem
        return None

    def _expected_binary_sha(self, slot: Path, artifact: Artifact) -> str | None:
        if artifact.format == "binary":
            return artifact.sha256  # anchored in the lockfile itself
        try:
            manifest = json.loads((slot / MANIFEST).read_text())
        except (OSError, ValueError):
            return None
        return manifest.get("binary_sha256") if manifest.get("artifact_sha256") == artifact.sha256 else None

    def _check_slot(self, tool_id: str, tool: Tool, artifact: Artifact) -> tuple[str, str | None]:
        """("installed", None) | ("missing", None) | ("untrusted"|"tampered", why)."""
        slot = self._slot(tool_id, tool, artifact)
        if not os.path.lexists(slot):
            return "missing", None
        problem = self._chain_problem(slot, tool)
        if problem:
            return ("tampered", "incomplete slot") if problem == "missing" else ("untrusted", problem)
        expected = self._expected_binary_sha(slot, artifact)
        fd = os.open(slot / tool.binary, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            actual = _hash_open_file(fd)
        finally:
            os.close(fd)
        return (
            ("installed", None)
            if expected and actual == expected
            else ("tampered", "binary does not match its pinned hash")
        )

    def binary(self, tool_id: str, platform: str | None = None) -> Path | None:
        """Advisory: the verified binary's path, or None. Execute or push `materialize()` copies only."""
        tool, platform = self._tool(tool_id), platform or controller_platform()
        artifact = tool.artifacts.get(platform)
        if artifact is None:
            return None
        try:
            state, _ = self._check_slot(tool_id, tool, artifact)
        except OSError:
            return None
        return self._slot(tool_id, tool, artifact) / tool.binary if state == "installed" else None

    def materialize(self, tool_id: str, destination_dir: Path, platform: str | None = None) -> Path:
        """Copy the installed binary into `destination_dir` (0700) while hashing the same bytes, and
        return the copy only if it matches the pinned hash. Closes the verify-then-use gap."""
        tool, platform = self._tool(tool_id), platform or controller_platform()
        artifact = tool.artifacts.get(platform)
        if artifact is None:
            raise ToolStoreError(f"no artefact for {tool_id} on {platform}")
        slot = self._slot(tool_id, tool, artifact)
        problem = self._chain_problem(slot, tool)
        expected = None if problem else self._expected_binary_sha(slot, artifact)
        if expected is None:
            raise ToolStoreError(f"{tool_id} is not installed and verified ({problem or 'no pinned hash'})")
        copy = destination_dir / tool.binary
        digest = hashlib.sha256()
        source_fd = os.open(slot / tool.binary, os.O_RDONLY | os.O_NOFOLLOW)
        target_fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
        with os.fdopen(source_fd, "rb") as source, os.fdopen(target_fd, "wb") as target:
            for chunk in iter(lambda: source.read(CHUNK), b""):
                digest.update(chunk)
                target.write(chunk)
        if digest.hexdigest() != expected:
            copy.unlink(missing_ok=True)
            raise ToolStoreError(f"{tool_id}: installed binary no longer matches its pinned hash")
        return copy

    def status(self, platform: str | None = None) -> tuple[ToolStatus, ...]:
        platform = platform or controller_platform()
        return tuple(self._status(tool_id, tool, platform) for tool_id, tool in sorted(self._lock.tools.items()))

    def _status(self, tool_id: str, tool: Tool, platform: str) -> ToolStatus:
        base = {"tool_id": tool_id, "version": tool.version, "distribution": tool.distribution}
        if tool.distribution == "byo":
            return ToolStatus(**base, state="byo_required", detail="bring your own file")
        artifact = tool.artifacts.get(platform)
        if artifact is None:
            return ToolStatus(**base, state="not_for_platform", detail=platform)
        try:
            state, detail = self._check_slot(tool_id, tool, artifact)
        except OSError as exc:
            return ToolStatus(**base, state="error", detail=f"cannot verify: {exc.strerror or exc}")
        path = str(self._slot(tool_id, tool, artifact) / tool.binary) if state == "installed" else None
        return ToolStatus(**base, state=state, path=path, detail=detail)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        """Serialise installs. The store root must exist and be private before anything is written."""
        ensure_private_dir(self._root)
        problem = _private_problem(self._root.parent) or _private_problem(self._root)
        if problem:
            raise ToolStoreError(f"tool store refused: {problem} (it must be private to the posture user)")
        fd = os.open(self._root / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            staging = self._root / ".staging"
            if staging.is_dir() and not staging.is_symlink():
                shutil.rmtree(staging)  # left by a killed run; nobody else installs while we hold the lock
            yield
        finally:
            os.close(fd)

    def install(self, tool_id: str, platform: str | None = None) -> tuple[str, InstalledTool]:
        """("installed" | "already_installed", tool). Idempotent; downloads only when needed."""
        tool = self._tool(tool_id)
        if tool.distribution == "byo":
            raise ToolStoreError(f"{tool_id} is bring-your-own: posture never downloads it")
        platform = platform or controller_platform()
        artifact = tool.artifacts.get(platform)
        if artifact is None:
            raise ToolStoreError(f"no artefact for {tool_id} {tool.version} on {platform}")
        try:
            with self._locked():
                return self._install_locked(tool_id, tool, artifact, platform)
        except OSError as exc:
            raise ToolStoreError(f"{tool_id}: tool store I/O error: {exc}") from exc

    def _install_locked(self, tool_id: str, tool: Tool, artifact: Artifact, platform: str) -> tuple[str, InstalledTool]:
        slot = self._slot(tool_id, tool, artifact)
        state, _ = self._check_slot(tool_id, tool, artifact)
        if state == "installed":
            self._point_current(tool_id, tool, artifact)
            return "already_installed", self._describe(tool_id, tool, artifact, platform, slot)
        staging_root = ensure_private_dir(self._root / ".staging")  # makedirs would apply the umask to it
        staging = staging_root / secrets.token_hex(8)
        os.mkdir(staging, mode=0o700)
        try:
            installed = self._stage(tool_id, tool, artifact, platform, staging)
            for directory in (self._root / tool_id, slot.parent):
                os.makedirs(directory, mode=0o700, exist_ok=True)
                if _private_problem(directory):
                    self._quarantine(directory, tool_id)
                    os.makedirs(directory, mode=0o700)
            if os.path.lexists(slot):
                self._quarantine(slot, tool_id)  # only now that a verified replacement is staged
            os.replace(staging, slot)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
            with contextlib.suppress(OSError):
                staging_root.rmdir()  # only if empty: nothing is left behind after an install
        self._point_current(tool_id, tool, artifact)
        return "installed", replace(installed, path=slot / tool.binary)

    def _describe(self, tool_id: str, tool: Tool, artifact: Artifact, platform: str, slot: Path) -> InstalledTool:
        manifest = json.loads((slot / MANIFEST).read_text())
        return InstalledTool(
            tool_id,
            tool.version,
            platform,
            slot / tool.binary,
            artifact.sha256,
            manifest["binary_sha256"],
            manifest["source_url"],
        )

    def _source_url(self, tool_id: str, tool: Tool, artifact: Artifact) -> str:
        relative = f"{tool_id}/{tool.version}/{artifact.filename}"
        return sources.location(self._settings.local_mirror, self._settings.mirror, relative, artifact.url)

    def _stage(self, tool_id: str, tool: Tool, artifact: Artifact, platform: str, staging: Path) -> InstalledTool:
        try:
            url = self._source_url(tool_id, tool, artifact)
            fetched = sources.fetch(
                url,
                staging / f"{artifact.filename}.part",
                max_bytes=self.max_bytes,
                timeout=self._settings.timeout_seconds,
                ca_bundle=self._settings.ca_bundle,
            )
        except DownloadError as exc:
            raise ToolStoreError(str(exc)) from exc
        if fetched.sha256 != artifact.sha256:
            raise ToolStoreError(
                f"{tool_id} {tool.version}: sha256 mismatch for {artifact.filename} "
                f"(lockfile {artifact.sha256}, received {fetched.sha256})"
            )
        binary = staging / tool.binary
        if artifact.format == "binary":
            os.replace(fetched.path, binary)
        else:
            extract_member(fetched.path, artifact.format, artifact.member or "", binary, self.max_bytes)
            fetched.path.unlink()
        os.chmod(binary, 0o700)
        fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            binary_sha = _hash_open_file(fd)
        finally:
            os.close(fd)
        manifest = {
            "tool": tool_id,
            "version": tool.version,
            "platform": platform,
            "artifact_sha256": artifact.sha256,
            "binary_sha256": binary_sha,
            "source_url": url,
            "verified_with": "sha256",
            "installed_at": datetime.now(timezone.utc).isoformat(),
        }
        manifest_fd = os.open(staging / MANIFEST, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(manifest_fd, "w") as handle:
            json.dump(manifest, handle, indent=2)
        return InstalledTool(tool_id, tool.version, platform, binary, artifact.sha256, binary_sha, url)

    def current_matches(self, tool_id: str, platform: str | None = None) -> bool:
        """Whether `<tool>/current` names this lockfile's version (it moves on upgrade and rollback)."""
        tool, platform = self._tool(tool_id), platform or controller_platform()
        artifact = tool.artifacts.get(platform)
        link = self._root / tool_id / "current"
        if artifact is None or not link.is_symlink():
            return False
        return Path(os.readlink(link)) == Path(tool.version) / artifact.sha256

    def _point_current(self, tool_id: str, tool: Tool, artifact: Artifact) -> None:
        link = self._root / tool_id / "current"
        target = Path(tool.version) / artifact.sha256
        if link.is_symlink() and Path(os.readlink(link)) == target:
            return
        if os.path.lexists(link) and not link.is_symlink():
            self._quarantine(link, tool_id)  # something that is not our symlink sits at `current`
        temporary = link.with_name(f".current-{secrets.token_hex(4)}")
        try:
            os.symlink(target, temporary)
            os.replace(temporary, link)
        finally:
            if os.path.lexists(temporary):
                temporary.unlink()

    def _quarantine(self, path: Path, tool_id: str) -> Path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        quarantine = self._root / ".quarantine"
        os.makedirs(quarantine, mode=0o700, exist_ok=True)
        destination = quarantine / f"{tool_id}-{path.name[:16]}-{stamp}-{secrets.token_hex(3)}"
        os.replace(path, destination)
        return destination

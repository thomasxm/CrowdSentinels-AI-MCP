"""Pinned content packs (lockfile `content`): archives such as scanner templates or a scanner
written in a scripting language.

The archive is the only thing kept and trusted: `<home>/tool-store/content/<id>/<version>/<sha256>/
archive.tar.gz` (the name whatever the format: a tarball, or a zip of loose files), its SHA-256
equal to the lockfile's (checked at download and on every use, with
the slot's directory chain private to the posture user). Install also extracts it once to prove
every member is acceptable (regular files and directories under the declared root; links that stay
inside the pack are skipped; links leaving it, devices, absolute or `..` paths are refused; file
count and size capped). A run gets its own copy: `materialize()` reads the archive once, checks
those bytes against the lockfile and extracts them into the run's private directory, so nothing
between the check and the use can change what the scanner reads.

A pack too large to unpack whole (lockfile `members`: a zip of benchmark content, 2 GB unpacked)
is kept only as its verified archive. Install checks every member's name and decompresses each
member the pack names to prove it within the caps; a use hashes the whole archive through one
open handle and reads the member it needs from that same handle (`member()`).
"""

from __future__ import annotations

import fcntl
import fnmatch
import hashlib
import io
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO, Any, Literal

from src.posture.errors import ToolStoreError
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.toolstore import sources
from src.posture.toolstore.lockfile import ContentPack, Lockfile
from src.posture.toolstore.store import _private_problem
from src.shared.download import DownloadError

MAX_FILES = 100_000
MAX_TOTAL_BYTES = 1 << 30
MAX_ARCHIVE_BYTES = 64 << 20  # the lockfile generator's cap too (a pack's `max_bytes` raises it)
MAX_MEMBER_BYTES = 128 << 20  # one member of a pack read member by member, decompressed
MARKER = ".posture-content.json"
ARCHIVE = "archive.tar.gz"


@dataclass(frozen=True)
class ContentStatus:
    content_id: str
    version: str
    state: str  # installed | missing | tampered
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"content": self.content_id, "version": self.version, "state": self.state, "detail": self.detail}


def _member_path(name: str, root: str) -> PurePosixPath | None:
    """The member's path below the pack's root, or None for the root itself."""
    parts = PurePosixPath(name).parts
    if not parts or parts[0] != root or any(p in {"..", ""} for p in parts) or name.startswith("/"):
        raise ToolStoreError(f"archive member {name[:120]!r} is outside {root}/")
    return PurePosixPath(*parts[1:]) if len(parts) > 1 else None


def _inside(link_name: str, target: str, root: str) -> bool:
    """Whether a link inside the pack points at something inside the pack too."""
    if target.startswith("/"):
        return False
    resolved = PurePosixPath(link_name).parent / target
    parts: list[str] = []
    for part in resolved.parts:
        if part == "..":
            if not parts:
                return False
            parts.pop()
        elif part not in {".", ""}:
            parts.append(part)
    return bool(parts) and parts[0] == root


def _hard_inside(target: str, root: str) -> bool:
    """A hard link's target is stored relative to the archive's top, not to the member."""
    parts = PurePosixPath(target).parts
    return bool(parts) and not target.startswith("/") and parts[0] == root and ".." not in parts


def extract(archive: Path | IO[bytes], root: str | None, destination: Path, fmt: str = "tar.gz") -> tuple[int, int]:
    """Every failure is a ToolStoreError: a refused member, a damaged archive or one of the wrong
    format, a duplicate member, a full disk."""
    try:
        if fmt == "zip":
            return _extract_zip(archive, root, destination)
        if root is None:
            raise ToolStoreError("a tarball content pack names its top-level directory")
        return _extract(archive, root, destination, "r:bz2" if fmt == "tar.bz2" else "r:gz")
    except ToolStoreError:
        raise
    except (
        OSError,
        EOFError,
        tarfile.TarError,
        zlib.error,
        zipfile.BadZipFile,
        RuntimeError,
        NotImplementedError,
    ) as exc:
        raise ToolStoreError(f"archive refused: {exc}") from exc


_DRIVE = re.compile(r"^[A-Za-z]:")


def _zip_member_path(name: str, root: str | None) -> PurePosixPath | None:
    """A zip member's path below the pack's root (or the archive's top when it has none), or None
    for the root itself. Windows forms (backslashes, a drive) are refused as well."""
    if "\\" in name or _DRIVE.match(name):
        raise ToolStoreError(f"archive member {name[:120]!r} is outside the pack")
    name = name.rstrip("/")
    if root is not None:
        return _member_path(name, root)
    parts = PurePosixPath(name).parts
    if not parts or any(p in {"..", ""} for p in parts) or name.startswith("/"):
        raise ToolStoreError(f"archive member {name[:120]!r} is outside the pack")
    return PurePosixPath(*parts)


def _extract_zip(archive: Path | IO[bytes], root: str | None, destination: Path) -> tuple[int, int]:
    """(files written, 0): regular files and directories of a zip into `destination`. Links and
    other special members are refused (a zip pack holds none); the byte cap counts what is really
    decompressed, not what the archive claims."""
    files = total = 0
    with zipfile.ZipFile(archive) as bundle:
        for info in bundle.infolist():
            relative = _zip_member_path(info.filename, root)
            mode = info.external_attr >> 16
            if info.is_dir():
                if relative is not None:
                    (destination / relative).mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            kind = stat.S_IFMT(mode)  # 0: no type recorded (Windows tools), regular
            if relative is None or (kind and kind != stat.S_IFREG):
                raise ToolStoreError(f"archive member {info.filename[:120]!r} is not a regular file: refused")
            files += 1
            if files > MAX_FILES:
                raise ToolStoreError("archive holds more files or bytes than a content pack may")
            target = destination / relative
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with bundle.open(info) as source, os.fdopen(fd, "wb") as out:
                while chunk := source.read(1 << 16):
                    total += len(chunk)
                    if total > MAX_TOTAL_BYTES:
                        raise ToolStoreError("archive holds more files or bytes than a content pack may")
                    out.write(chunk)
    return files, 0


def _extract(
    archive: Path | IO[bytes], root: str, destination: Path, mode: Literal["r:gz", "r:bz2"] = "r:gz"
) -> tuple[int, int]:
    """(files written, links skipped): regular files and directories under `root/` into
    `destination`. Links that stay inside the pack are skipped (the tree never holds a link; packs
    pushed to hosts go as the verified archive); links leaving it, devices and paths outside `root/`
    are refused."""
    files = total = skipped = 0
    opened = tarfile.open(archive, mode) if isinstance(archive, Path) else tarfile.open(fileobj=archive, mode=mode)
    with opened as bundle:
        for member in bundle:
            relative = _member_path(member.name, root)
            if member.isdir():
                if relative is not None:
                    (destination / relative).mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            inside = member.issym() and _inside(member.name, member.linkname, root)
            if inside or (member.islnk() and _hard_inside(member.linkname, root)):
                skipped += 1
                continue
            if not member.isreg() or relative is None:
                raise ToolStoreError(f"archive member {member.name[:120]!r} is not a regular file: refused")
            files, total = files + 1, total + member.size
            if files > MAX_FILES or total > MAX_TOTAL_BYTES:
                raise ToolStoreError("archive holds more files or bytes than a content pack may")
            target = destination / relative
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            source = bundle.extractfile(member)
            if source is None:
                raise ToolStoreError(f"cannot read {member.name[:120]!r}")
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(source, out)
    return files, skipped


class ContentStore:
    def __init__(
        self, home: PostureHome, lock: Lockfile, max_download_mb: int, timeout: int, ca_bundle: str | None,
        mirror: str | None = None, local_mirror: str | None = None,
    ) -> None:  # fmt: skip
        self.home, self.lock, self.mirror, self.local_mirror = home, lock, mirror, local_mirror
        self.max_bytes, self.timeout, self.ca_bundle = max_download_mb << 20, timeout, ca_bundle
        self._root = home.root / "tool-store" / "content"

    def _source(self, content_id: str, pack: ContentPack) -> str:
        """Upstream, or `<mirror>/<id>/<version>/<file>` like the tool store (the hash decides either way)."""
        relative = f"{content_id}/{pack.version}/{pack.filename}"
        return sources.location(self.local_mirror, self.mirror, relative, pack.url)

    def _pack(self, content_id: str) -> ContentPack:
        pack = self.lock.content.get(content_id)
        if pack is None:
            raise ToolStoreError(f"no content {content_id!r} in the lockfile")
        return pack

    def version(self, content_id: str) -> str:
        return self._pack(content_id).version

    def _slot(self, content_id: str, pack: ContentPack) -> Path:
        return self._root / content_id / pack.version / pack.sha256

    def _open_verified(self, content_id: str) -> tuple[ContentPack, IO[bytes]]:
        """The stored archive opened once, the whole of it equal to the lockfile's digest (read
        through this handle, which is then rewound); the chain to it private."""
        pack = self._pack(content_id)
        slot = self._slot(content_id, pack)
        if not (slot / ARCHIVE).is_file():
            raise ToolStoreError(f"{content_id} {pack.version} is not installed (`posture tools install {content_id}`)")
        for path in (self.home.root, self._root, slot.parent.parent, slot.parent, slot, slot / ARCHIVE):
            problem = _private_problem(path)
            if problem:
                raise ToolStoreError(f"{content_id}: refused, {problem} (it must be private to the posture user)")
        limit, digest, size = pack.max_bytes or MAX_ARCHIVE_BYTES, hashlib.sha256(), 0
        try:
            handle = os.fdopen(os.open(slot / ARCHIVE, os.O_RDONLY | os.O_NOFOLLOW), "rb")
        except OSError as exc:
            raise ToolStoreError(
                f"{content_id}: the stored archive cannot be read ({exc.strerror}): reinstall"
            ) from exc
        try:
            while size <= limit and (chunk := handle.read(1 << 20)):
                size += len(chunk)
                digest.update(chunk)
            if size > limit or digest.hexdigest() != pack.sha256:
                raise ToolStoreError(f"{content_id}: the stored archive does not match the lockfile: reinstall")
            handle.seek(0)
        except BaseException:
            handle.close()
            raise
        return pack, handle

    def _verified_bytes(self, content_id: str) -> tuple[ContentPack, bytes]:
        """The archive's bytes, read once, equal to the lockfile's digest; the chain to it private."""
        pack, handle = self._open_verified(content_id)
        with handle:
            if pack.members is not None:
                raise ToolStoreError(f"{content_id} is read one member at a time, never whole")
            data = handle.read()
        if hashlib.sha256(data).hexdigest() != pack.sha256:  # what is returned is what was checked
            raise ToolStoreError(f"{content_id}: the stored archive changed while it was read: reinstall")
        return pack, data

    def _check(self, content_id: str) -> None:
        """Installed and intact (the whole archive hashed, nothing kept in memory)."""
        self._open_verified(content_id)[1].close()

    def archive_bytes(self, content_id: str) -> bytes:
        """The verified archive's bytes (for packs pushed to hosts as they were published)."""
        return self._verified_bytes(content_id)[1]

    def materialize(self, content_id: str, destination: Path) -> Path:
        """Extract the verified archive into `destination` (a new, private, empty directory the caller
        owns and removes); returns the pack's root directory there."""
        pack, data = self._verified_bytes(content_id)
        tree = ensure_private_dir(destination / content_id)
        if any(tree.iterdir()):
            raise ToolStoreError(f"{content_id}: {tree} is not empty")
        extract(io.BytesIO(data), pack.root, tree, pack.format)
        return tree

    def member_names(self, content_id: str) -> list[str]:
        """The members a member-read pack offers (paths below its root that match its pattern)."""
        pack, handle = self._open_verified(content_id)
        with handle:
            return sorted(_offered(handle, pack))

    def member(self, content_id: str, name: str) -> bytes:
        """One member of a member-read pack, from the archive verified through the same handle."""
        pack, handle = self._open_verified(content_id)
        with handle:
            offered = _offered(handle, pack)
            if name not in offered:
                raise ToolStoreError(f"{content_id} has no member {name[:120]!r}")
            try:
                return _read_member(handle, offered[name])
            except (OSError, EOFError, zlib.error, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
                raise ToolStoreError(f"{content_id}: {name[:120]} cannot be read ({exc})") from exc

    def status(self) -> list[ContentStatus]:
        rows = []
        for content_id, pack in sorted(self.lock.content.items()):
            try:
                self._check(content_id)
                rows.append(ContentStatus(content_id, pack.version, "installed"))
            except ToolStoreError as exc:
                state = "missing" if "not installed" in str(exc) else "tampered"
                rows.append(ContentStatus(content_id, pack.version, state, str(exc)))
        return rows

    @contextmanager
    def _locked(self) -> Iterator[None]:
        ensure_private_dir(self._root)
        problem = _private_problem(self._root.parent) or _private_problem(self._root)
        if problem:
            raise ToolStoreError(f"content store refused: {problem} (it must be private to the posture user)")
        fd = os.open(self._root / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def install(self, content_id: str) -> tuple[str, dict[str, Any]]:
        """("installed" | "already installed", record) for the ledger; serialised by a lock."""
        pack = self._pack(content_id)
        with self._locked():
            try:
                self._check(content_id)
                return "already installed", self._record(content_id, pack)
            except ToolStoreError:
                pass
            slot = self._slot(content_id, pack)
            parent = self._repair_chain(slot)
            if slot.is_symlink() or slot.is_file():
                slot.unlink()
            shutil.rmtree(slot, ignore_errors=True)  # a damaged or partial slot is replaced, never patched
            with tempfile.TemporaryDirectory(prefix=f".{content_id}-", dir=parent) as staging:
                self._stage(content_id, pack, Path(staging))
                os.rename(Path(staging) / "slot", slot)
            self._check(content_id)  # what is reported installed must pass the same check as every use
        return "installed", self._record(content_id, pack)

    def _repair_chain(self, slot: Path) -> Path:
        """The directories between the store and the slot made private again: a link is removed,
        group/world write taken away; anything not the posture user's is refused, never adopted."""
        for directory in (slot.parent.parent, slot.parent):
            if directory.is_symlink():
                directory.unlink()
            ensure_private_dir(directory)
            info = directory.lstat()
            if info.st_uid != os.geteuid():
                raise ToolStoreError(f"content store refused: {directory} is not owned by the posture user")
            if info.st_mode & 0o077:
                os.chmod(directory, 0o700)
        return slot.parent

    def _stage(self, content_id: str, pack: ContentPack, staging: Path) -> None:
        stage = ensure_private_dir(staging / "slot")
        try:
            limit = min(self.max_bytes, pack.max_bytes or self.max_bytes)
            fetched = sources.fetch(self._source(content_id, pack), stage / ARCHIVE, max_bytes=limit,
                                    timeout=self.timeout, ca_bundle=self.ca_bundle)  # fmt: skip
        except DownloadError as exc:
            raise ToolStoreError(f"{content_id}: download failed ({exc})") from exc
        if fetched.sha256 != pack.sha256:
            raise ToolStoreError(f"{content_id}: downloaded sha256 {fetched.sha256} is not the pinned {pack.sha256}")
        if pack.members is not None:
            files, skipped = _prove_members(stage / ARCHIVE, pack), 0
        else:
            trial = ensure_private_dir(staging / "trial")
            files, skipped = extract(
                stage / ARCHIVE, pack.root, trial, pack.format
            )  # proves every member is acceptable
        marker = {"content": content_id, "version": pack.version, "archive_sha256": pack.sha256, "files": files,
                  "links_skipped": skipped}  # fmt: skip
        (stage / MARKER).write_text(json.dumps(marker, sort_keys=True))
        os.chmod(stage / ARCHIVE, 0o600)

    def _record(self, content_id: str, pack: ContentPack) -> dict[str, Any]:
        try:
            marker = json.loads((self._slot(content_id, pack) / MARKER).read_text())
        except (OSError, ValueError):
            marker = {}
        return {"content": content_id, "version": pack.version, "archive_sha256": pack.sha256,
                "files": marker.get("files"), "source_url": pack.url, "pinned": pack.pinned}  # fmt: skip


def _offered(handle: IO[bytes], pack: ContentPack) -> dict[str, zipfile.ZipInfo]:
    """{path below the root: its entry} for the members a member-read pack offers. Every member's
    name must be acceptable, offered or not."""
    found: dict[str, zipfile.ZipInfo] = {}
    with zipfile.ZipFile(handle) as bundle:
        entries = bundle.infolist()
        if len(entries) > MAX_FILES:
            raise ToolStoreError("archive holds more files or bytes than a content pack may")
        for info in entries:
            relative = _zip_member_path(info.filename, pack.root)
            kind = stat.S_IFMT(info.external_attr >> 16)
            if relative is None or info.is_dir() or not fnmatch.fnmatchcase(str(relative), pack.members or ""):
                continue
            if (kind and kind != stat.S_IFREG) or str(relative) in found:
                raise ToolStoreError(f"archive member {info.filename[:120]!r} is not one regular file: refused")
            found[str(relative)] = info
    return found


def _read_member(handle: IO[bytes], info: zipfile.ZipInfo) -> bytes:
    """A member's bytes, the cap counting what is really decompressed (not what the archive claims)."""
    out = io.BytesIO()
    with zipfile.ZipFile(handle) as bundle, bundle.open(info) as source:
        while chunk := source.read(1 << 20):
            if out.tell() + len(chunk) > MAX_MEMBER_BYTES:
                raise ToolStoreError(f"archive member {info.filename[:120]!r} is larger than posture reads")
            out.write(chunk)
    return out.getvalue()


def _prove_members(archive: Path, pack: ContentPack) -> int:
    """Install's check of a member-read pack: every name acceptable, at least one member offered,
    and each offered member decompresses within the cap (its CRC checked by the zip reader)."""
    try:
        with archive.open("rb") as handle:
            offered = _offered(handle, pack)
            if not offered:
                raise ToolStoreError(f"the archive holds no member matching {pack.members!r}")
            for info in offered.values():
                _read_member(handle, info)
    except ToolStoreError:
        raise
    except (OSError, EOFError, zlib.error, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise ToolStoreError(f"archive refused: {exc}") from exc
    return len(offered)

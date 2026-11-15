"""Extract one named binary from a pinned archive, refusing anything ambiguous.

The member is never used as a path, so traversal is impossible. Names are compared after
dropping `./` segments, so upstream packing either way works. A name that appears twice is
refused (otherwise the last copy would silently win), as are links, devices and directories. Total
declared content is bounded, so even a pinned archive cannot become a decompression bomb.
"""

from __future__ import annotations

import os
import stat
import tarfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import IO

from src.posture.errors import ToolStoreError

MAX_EXPANSION = 8  # declared archive content may be at most this multiple of the size cap
CHUNK = 1024 * 1024


def normalise(name: str) -> str:
    return "/".join(part for part in PurePosixPath(name).parts if part not in {".", ""})


def copy_capped(source: IO[bytes], destination: Path, max_bytes: int) -> None:
    written = 0
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        while chunk := source.read(CHUNK):
            written += len(chunk)
            if written > max_bytes:
                raise ToolStoreError(f"{destination.name} is larger than {max_bytes} bytes")
            out.write(chunk)


def _check_budget(total: int, max_bytes: int, archive: Path) -> None:
    if total > max_bytes * MAX_EXPANSION:
        raise ToolStoreError(f"{archive.name} expands beyond {MAX_EXPANSION}x the {max_bytes}-byte size cap")


def _from_tar(archive: Path, member: str, destination: Path, max_bytes: int) -> None:
    wanted, match, total = normalise(member), None, 0
    with tarfile.open(archive, "r:gz") as tar:
        for entry in tar:
            total += max(entry.size, 0)
            _check_budget(total, max_bytes, archive)
            if normalise(entry.name) != wanted:
                continue
            if match is not None:
                raise ToolStoreError(f"{member} appears more than once in {archive.name}")
            match = entry
        if match is None:
            raise ToolStoreError(f"{member} not found in {archive.name}")
        if not match.isreg():
            raise ToolStoreError(f"{member} is not a regular file in {archive.name}")
        if match.size > max_bytes:
            raise ToolStoreError(f"{member} is larger than {max_bytes} bytes")
        source = tar.extractfile(match)
        if source is None:
            raise ToolStoreError(f"{member} cannot be read from {archive.name}")
        with source:
            copy_capped(source, destination, max_bytes)


def _from_zip(archive: Path, member: str, destination: Path, max_bytes: int) -> None:
    wanted = normalise(member)
    with zipfile.ZipFile(archive) as bundle:
        infos = bundle.infolist()
        _check_budget(sum(info.file_size for info in infos), max_bytes, archive)
        matches = [info for info in infos if normalise(info.filename) == wanted]
        if not matches:
            raise ToolStoreError(f"{member} not found in {archive.name}")
        if len(matches) > 1:
            raise ToolStoreError(f"{member} appears more than once in {archive.name}")
        (info,) = matches
        file_type = (info.external_attr >> 16) & 0o170000
        if info.is_dir() or (file_type and file_type != stat.S_IFREG):
            raise ToolStoreError(f"{member} is not a regular file in {archive.name}")
        if info.file_size > max_bytes:
            raise ToolStoreError(f"{member} is larger than {max_bytes} bytes")
        with bundle.open(info) as source:
            copy_capped(source, destination, max_bytes)


def extract_member(archive: Path, fmt: str, member: str, destination: Path, max_bytes: int) -> None:
    """Write archive member `member` to `destination` (new file, 0600). ToolStoreError on any problem."""
    extract = _from_tar if fmt == "tar.gz" else _from_zip
    try:
        extract(archive, member, destination, max_bytes)
    except ToolStoreError:
        raise
    except (tarfile.TarError, zipfile.BadZipFile, OSError, EOFError, zlib.error) as exc:
        raise ToolStoreError(f"cannot read {archive.name}: {exc}") from exc

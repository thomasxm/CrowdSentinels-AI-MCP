"""Where a pinned artefact comes from: a local mirror directory (`tool_store.local_mirror`: a
verified offline bundle's `mirror/`, or a mirror on a file share), an HTTP(S) mirror
(`tool_store.mirror`), or upstream. Mirrors lay files out as `<tool>/<version>/<file>` and
`collections/<name>/<version>/<file>`. A mirror of either kind is transport only: the caller
checks the lockfile's SHA-256 whichever it was.
"""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

from src.shared.download import CHUNK, Downloaded, DownloadError, download


def location(local_mirror: str | None, mirror: str | None, relative: str, upstream: str) -> str:
    """The local file, the mirror URL, or the upstream URL for `relative` (a lockfile-derived
    `<id>/<version>/<file>`). A local location is an absolute path; a URL never is."""
    if not relative or any(part in ("", ".", "..") for part in relative.split("/")):  # as written, not normalised
        raise DownloadError(f"{relative!r}: not a mirror path")
    if local_mirror:
        return str(Path(local_mirror) / relative)
    if mirror:
        return f"{mirror.rstrip('/')}/{relative}"
    return upstream


def fetch(source: str, destination: Path, *, max_bytes: int, timeout: int, ca_bundle: str | None) -> Downloaded:
    """`source` (a location()) into `destination` (created 0600; must not exist): copied from a
    local mirror, else downloaded. Raises DownloadError, and leaves no partial file."""
    if not source.startswith("/"):
        return download(source, destination, max_bytes=max_bytes, timeout=timeout, ca_bundle=ca_bundle)
    if os.path.lexists(destination):  # never written over, and never removed on a failure: not ours
        raise DownloadError(f"{destination}: already exists")
    try:
        return _copy(Path(source), destination, max_bytes)
    except DownloadError:
        destination.unlink(missing_ok=True)
        raise
    except OSError as exc:
        destination.unlink(missing_ok=True)
        raise DownloadError(f"{source}: cannot copy from the local mirror ({exc.strerror or exc})") from exc


def _copy(source: Path, destination: Path, max_bytes: int) -> Downloaded:
    try:
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)  # a FIFO never blocks it
    except OSError as exc:
        raise DownloadError(f"{source}: not in the local mirror ({exc.strerror})") from None
    digest, size = hashlib.sha256(), 0
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise DownloadError(f"{source}: not a regular file")
        out = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(out, "wb") as target:
            for block in iter(lambda: handle.read(CHUNK), b""):
                size += len(block)
                if size > max_bytes:
                    raise DownloadError(f"{source}: larger than {max_bytes} bytes")
                digest.update(block)
                target.write(block)
    return Downloaded(path=destination, sha256=digest.hexdigest(), size=size)

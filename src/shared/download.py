"""Streaming downloads with a size cap, an overall deadline and a SHA-256 computed on the fly.

- TLS verification is always on, and a custom CA bundle applies to every hop, including after a
  redirect from http to https.
- Redirects must stay within http(s) and may never downgrade from https to http.
- Proxy environment variables are honoured.
- A declared Content-Length must match what arrives.

Callers decide what a digest must be; this module only reports it. Any failure removes the
partial file and raises DownloadError.
"""

from __future__ import annotations

import hashlib
import http.client
import os
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

ALLOWED_SCHEMES = frozenset({"https", "http"})
CHUNK = 1024 * 1024
PER_READ_TIMEOUT = 60  # seconds without any data before a read fails; the overall deadline is separate
USER_AGENT = "crowdsentinel-downloader"


class DownloadError(Exception):
    """The download failed, was refused, timed out, or was larger than allowed."""


@dataclass(frozen=True)
class Downloaded:
    path: Path
    sha256: str
    size: int


def _scheme(url: str) -> str:
    scheme = urlsplit(url).scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise DownloadError(f"refusing {scheme or 'scheme-less'} URL: only http(s) is allowed")
    return scheme


class _SafeRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: PLR0913 - urllib signature
        old, new = urlsplit(req.full_url).scheme.lower(), urlsplit(newurl).scheme.lower()
        if new not in ALLOWED_SCHEMES or (old == "https" and new != "https"):
            raise DownloadError(f"refusing redirect from {old} to {new or 'scheme-less'} URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener(ca_bundle: str | None) -> urllib.request.OpenerDirector:
    try:  # ~/ is the operator's home, as in every other path setting
        context = ssl.create_default_context(cafile=str(Path(ca_bundle).expanduser()) if ca_bundle else None)
    except (OSError, ssl.SSLError, RuntimeError) as exc:  # RuntimeError: ~name/ for a user that does not exist
        raise DownloadError(f"cannot load CA bundle {ca_bundle}: {exc}") from exc
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _SafeRedirects())


def _declared_length(response) -> int | None:
    value = response.headers.get("Content-Length")
    return int(value) if value and value.isdigit() else None


def _stream(response, destination: Path, *, max_bytes: int, deadline: float, url: str) -> tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    declared = _declared_length(response)
    if declared is not None and declared > max_bytes:
        raise DownloadError(f"{url} is larger than {max_bytes} bytes")
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        while chunk := response.read(CHUNK):
            size += len(chunk)
            if size > max_bytes:
                raise DownloadError(f"{url} is larger than {max_bytes} bytes")
            if time.monotonic() > deadline:
                raise DownloadError(f"{url} did not finish within the time limit")
            digest.update(chunk)
            out.write(chunk)
    if declared is not None and size != declared:
        raise DownloadError(f"{url} was truncated ({size} of {declared} bytes)")
    return digest.hexdigest(), size


def download(
    url: str,
    destination: Path,
    *,
    max_bytes: int,
    timeout: int,
    ca_bundle: str | None = None,
    accept: str | None = None,
) -> Downloaded:
    """Stream `url` into `destination` (created 0600; must not exist). Raises DownloadError.
    `accept`: an Accept header, for APIs that pick the format from it (the MSRC CVRF API)."""
    _scheme(url)
    deadline = time.monotonic() + timeout
    headers = {"User-Agent": USER_AGENT, **({"Accept": accept} if accept else {})}
    request = urllib.request.Request(url, headers=headers)
    try:
        with _opener(ca_bundle).open(request, timeout=min(timeout, PER_READ_TIMEOUT)) as response:
            sha256, size = _stream(response, destination, max_bytes=max_bytes, deadline=deadline, url=url)
    except DownloadError:
        destination.unlink(missing_ok=True)
        raise
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
        destination.unlink(missing_ok=True)
        raise DownloadError(f"cannot fetch {url}: {getattr(exc, 'reason', exc)}") from exc
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    return Downloaded(path=destination, sha256=sha256, size=size)

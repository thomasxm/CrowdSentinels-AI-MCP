"""A small Elasticsearch REST client: JSON over HTTPS, the standard library only.

- TLS verification is always on: the configured CA bundle, else the system trust store. Plain
  http is accepted only for loopback URLs (config validation enforces it).
- Credentials are an API key read from a private file when the client is built; neither the key
  nor any request or response body appears in an error.
- Hosts are tried in order; a connection failure moves to the next, an HTTP status does not.
- Redirects are never followed: urllib would re-send the Authorization header to wherever a
  3xx points, including another host or plain http. A redirect is an error.
- Responses are size-capped and parsed as JSON. Elasticsearch's error reasons can quote document
  values (from scanned hosts), so control characters are replaced before they are shown.
"""

from __future__ import annotations

import base64
import binascii
import http.client
import json
import os
import re
import ssl
import stat
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from src.posture.config.models import ElasticsearchStoreConfig, _store_url
from src.posture.errors import StoreError
from src.posture.regular import SAFE_READ, fdopen_regular

MAX_RESPONSE_BYTES = 32 * 1024 * 1024
MAX_KEY_BYTES = 4096
_ENCODED_KEY = re.compile(r"^[A-Za-z0-9+/=_-]{16,2048}$")


def read_api_key(path: str | Path) -> str:
    """The encoded API key (base64 of `id:key`) from a file only the posture user can read."""
    target = Path(path).expanduser()
    try:
        fd = os.open(target, SAFE_READ)
    except OSError as exc:
        raise StoreError(f"API key file {target}: {exc.strerror or exc}") from None
    opened = fdopen_regular(fd)
    if opened is None:
        raise StoreError(f"API key file {target} is not a regular file")
    handle, info = opened
    with handle:
        if info.st_uid != os.geteuid():
            raise StoreError(f"API key file {target} is not owned by the posture user")
        if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise StoreError(f"API key file {target} is readable by others: chmod 600 it")
        raw = handle.read(MAX_KEY_BYTES + 1)
    if len(raw) > MAX_KEY_BYTES:
        raise StoreError(f"API key file {target} is too large to be an API key")
    text = raw.decode("ascii", errors="replace").strip()
    if ":" in text and " " not in text:  # "id:api_key" as Elasticsearch prints it; encode it
        text = base64.b64encode(text.encode()).decode()
    if not _ENCODED_KEY.match(text):
        raise StoreError(f"API key file {target} does not hold an encoded API key")
    try:
        if b":" not in base64.b64decode(text, validate=True):
            raise ValueError
    except (binascii.Error, ValueError):
        raise StoreError(f"API key file {target} does not hold an encoded API key") from None
    return text


def resolve_hosts(config: ElasticsearchStoreConfig, environ: dict[str, str] | None = None) -> tuple[str, ...]:
    """Configured hosts, else those in the named environment variable (validated the same way)."""
    if config.hosts:
        return config.hosts
    env = os.environ if environ is None else environ
    raw = env.get(config.hosts_env or "", "")
    try:  # a StoreError, like every store problem: doctor and the MCP tools report it, never crash on it
        hosts = tuple(_store_url(part.strip()) for part in raw.split(",") if part.strip())
    except ValueError as exc:
        raise StoreError(f"${config.hosts_env}: {exc}") from exc
    if not hosts:
        where = f" or ${config.hosts_env}" if config.hosts_env else ""
        raise StoreError(f"no Elasticsearch hosts: set posture.yaml stores.elasticsearch.hosts{where}")
    return hosts


@dataclass(frozen=True)
class Response:
    status: int
    body: Any

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def reason(self) -> str:
        """Elasticsearch's own error type and reason, shortened and printable; never the request."""
        error = self.body.get("error") if isinstance(self.body, dict) else None
        if isinstance(error, dict):
            return printable(f"{error.get('type', 'error')}: {str(error.get('reason', ''))[:200]}")
        return f"HTTP {self.status}"


def printable(text: str) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in text)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None  # the 3xx surfaces as an HTTPError; the key never follows it


@dataclass(frozen=True)
class EsClient:
    hosts: Sequence[str]
    api_key: str = field(repr=False)
    ca_cert: str | None = None
    timeout: float = 30.0

    @classmethod
    def from_config(cls, config: ElasticsearchStoreConfig, api_key: str) -> EsClient:
        ca = str(Path(config.ca_cert).expanduser()) if config.ca_cert else None
        return cls(resolve_hosts(config), api_key, ca, config.timeout_seconds)

    def _context(self) -> ssl.SSLContext:
        try:
            return ssl.create_default_context(cafile=self.ca_cert)
        except (OSError, ssl.SSLError) as exc:
            raise StoreError(f"CA bundle {self.ca_cert}: {exc}") from None

    def request(self, method: str, path: str, body: Any = None, *, ndjson: bytes | None = None) -> Response:
        data = ndjson if ndjson is not None else (json.dumps(body).encode() if body is not None else None)
        content_type = "application/x-ndjson" if ndjson is not None else "application/json"
        headers = {
            "Authorization": f"ApiKey {self.api_key}",
            "Content-Type": content_type,
            "Accept": "application/json",
        }
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self._context()), _NoRedirect)
        failures = []
        for host in self.hosts:
            if urlsplit(host).scheme not in {"https", "http"}:  # urllib would open file: and ftp: URLs too
                raise StoreError(f"Elasticsearch host {printable(host)[:200]} is not an http(s) URL")
            request = urllib.request.Request(host + path, data=data, method=method, headers=headers)  # noqa: S310 - http(s) only, checked above
            try:
                with opener.open(request, timeout=self.timeout) as reply:
                    return Response(reply.status, _json(reply.read(MAX_RESPONSE_BYTES + 1)))
            except urllib.error.HTTPError as exc:
                if 300 <= exc.code < 400:
                    raise StoreError(
                        f"{host} answered with a redirect (HTTP {exc.code}); posture never follows one"
                    ) from None
                return Response(exc.code, _json(exc.read(MAX_RESPONSE_BYTES + 1)))
            except (OSError, http.client.HTTPException, ValueError) as exc:  # URLError, timeouts, TLS, resets
                reason = getattr(exc, "reason", None) or type(exc).__name__
                failures.append(f"{host}: {printable(str(reason))[:200]}")
        raise StoreError("Elasticsearch unreachable: " + "; ".join(failures))


def _json(raw: bytes) -> Any:
    if len(raw) > MAX_RESPONSE_BYTES:
        raise StoreError("Elasticsearch response too large")
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}


def path(*parts: str) -> str:
    """A URL path from fixed segments and names, each percent-encoded."""
    return "/" + "/".join(quote(part, safe="_,*") for part in parts)

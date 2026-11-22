"""BloodHound CE, the organisation's own: posture talks to its API with BloodHound's
signed requests (an HMAC chain over the method and path, the hour, and the body: no session, no
password), using the least-privilege tokens posture.yaml `bloodhound` names, each read from a
0600 file at use. `check` confirms the server answers and that each token's user holds exactly the
role posture expects, Read-Only for queries and Upload-Only for collections: a token with any
other role is refused, never used. Replies are data from another service: size-capped and parsed
defensively; errors carry the status and BloodHound's message, never a token.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import ssl
import stat
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError
from src.posture.regular import SAFE_READ, fdopen_regular

MAX_REPLY_BYTES = 32 * 1024 * 1024
MAX_TOKEN_BYTES = 1024
ROLES = {"read": "Read-Only", "upload": "Upload-Only"}
_TOKEN = re.compile(
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}):([A-Za-z0-9+/=_-]{16,512})"
)


class BloodHoundError(PostureError):
    """BloodHound unreachable, a token unusable, or a reply posture cannot use. `status`: the HTTP
    status when BloodHound answered with one (its Cypher endpoint answers no result with 404)."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Token:
    id: str
    key: str  # never logged, never in an error or a result

    def __repr__(self) -> str:
        return f"Token(id={self.id!r}, key=<hidden>)"


def read_token(path: str) -> Token:
    """`<token id>:<token key>` from a file only the posture user can read."""
    target = Path(path).expanduser()
    try:
        fd = os.open(target, SAFE_READ)
    except OSError as exc:
        raise BloodHoundError(f"token file {target}: {exc.strerror or exc}") from None
    opened = fdopen_regular(fd)
    if opened is None:
        raise BloodHoundError(f"token file {target} is not a regular file")
    handle, info = opened
    with handle:
        if info.st_uid != os.geteuid():
            raise BloodHoundError(f"token file {target} is not owned by the posture user")
        if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise BloodHoundError(f"token file {target} is readable by others: chmod 600 it")
        raw = handle.read(MAX_TOKEN_BYTES + 1)
    match = _TOKEN.fullmatch(raw.decode("ascii", errors="replace").strip()) if len(raw) <= MAX_TOKEN_BYTES else None
    if match is None:
        raise BloodHoundError(f"token file {target} does not hold <token id>:<token key>")
    return Token(match.group(1).lower(), match.group(2))


def signature(key: str, method: str, path: str, when: str, body: bytes) -> str:
    """BloodHound's request signature: HMAC-SHA256 over method + path, keyed by the token key; then
    over the request date to the hour (its first 13 characters); then over the body."""
    digest = hmac.new(key.encode(), f"{method}{path}".encode(), hashlib.sha256).digest()
    digest = hmac.new(digest, when[:13].encode(), hashlib.sha256).digest()
    return base64.b64encode(hmac.new(digest, body, hashlib.sha256).digest()).decode()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:  # a signed request is never replayed elsewhere
        return None


def _message(raw: bytes) -> str:
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        body = None
    errors = body.get("errors") if isinstance(body, dict) else None
    listed = errors if isinstance(errors, list) else []
    text = "; ".join(str(e.get("message", "")) for e in listed if isinstance(e, dict))
    return "".join(c for c in text if c.isprintable())[:200] or "no message"


class Client:
    def __init__(self, url: str, token: Token, ca_cert: str | None, timeout: int) -> None:
        if urllib.parse.urlsplit(url).scheme not in ("https", "http"):  # the opener would read file: and ftp: too
            raise BloodHoundError("the BloodHound URL is not an http(s) URL")
        self.base = url.rstrip("/")
        self.token = token
        self.timeout = timeout
        try:
            context = ssl.create_default_context(cafile=str(Path(ca_cert).expanduser()) if ca_cert else None)
        except (OSError, ssl.SSLError) as exc:
            raise BloodHoundError(f"CA bundle {ca_cert}: {exc}") from None
        self._opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))

    def request(
        self, method: str, path: str, body: Any = None, *, raw: bytes | None = None, content_type: str = "application/json",
        headers: dict[str, str] | None = None,
    ) -> Any:  # fmt: skip
        """The reply's JSON (None for an empty reply); BloodHoundError for any failure. `raw`: bytes
        sent as they are (a collection), instead of `body` as JSON."""
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else b"")
        when = datetime.now(timezone.utc).isoformat()
        headers = {
            **(headers or {}),
            "Authorization": f"bhesignature {self.token.id}",
            "RequestDate": when,
            "Signature": signature(self.token.key, method, path, when, data),
            "Content-Type": content_type,
            "Accept": "application/json",
        }
        request = urllib.request.Request(self.base + path, data=data or None, method=method, headers=headers)  # noqa: S310 - http(s) only (__init__)
        try:
            with self._opener.open(request, timeout=self.timeout) as reply:
                raw = reply.read(MAX_REPLY_BYTES + 1)
        except urllib.error.HTTPError as exc:
            try:
                said = _message(exc.read(4096))
            except (OSError, http.client.HTTPException):  # an error reply that broke off or stalled
                said = "(its reply broke off)"
            raise BloodHoundError(f"BloodHound {method} {path}: HTTP {exc.code}: {said}", exc.code) from None
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise BloodHoundError(f"BloodHound unreachable at {self.base}: {reason}") from None
        except http.client.HTTPException as exc:  # a reply that broke off (IncompleteRead), a bad status line
            raise BloodHoundError(f"BloodHound {method} {path}: the reply broke off ({type(exc).__name__})") from None
        if len(raw) > MAX_REPLY_BYTES:
            raise BloodHoundError(f"BloodHound {method} {path}: reply larger than {MAX_REPLY_BYTES} bytes")
        try:
            return json.loads(raw) if raw else None
        except (ValueError, RecursionError):  # RecursionError: nesting deeper than Python's parser goes
            raise BloodHoundError(f"BloodHound {method} {path}: reply is not JSON") from None


def _config(ctx: Any) -> Any:
    from src.posture.config.loader import load_posture_config

    config = load_posture_config(ctx.home).config.bloodhound
    if not config.enabled:
        raise BloodHoundError("BloodHound is not enabled (posture.yaml bloodhound.enabled)")
    return config


def _who(api: Client) -> tuple[str, list[str]]:
    """(principal, roles) of the token's user, as BloodHound says."""
    reply = api.request("GET", "/api/v2/self")
    me = reply.get("data") if isinstance(reply, dict) else None
    me = me if isinstance(me, dict) else {}  # a reply of another shape names no role: refused
    listed = me.get("roles")
    roles = sorted(str(r.get("name", "")) for r in listed if isinstance(r, dict)) if isinstance(listed, list) else []
    return "".join(c for c in str(me.get("principal_name", "")) if c.isprintable())[:128], roles


def client(ctx: Any, use: str, *, verify: bool = True) -> Client:
    """A client with the `read` or `upload` token; with `verify` (always, but for `check`, which
    reports instead), only once BloodHound says the token's user holds exactly that role."""
    config = _config(ctx)
    path = config.read_token_file if use == "read" else config.upload_token_file
    if path is None:
        raise BloodHoundError(f"no {use} token configured (posture.yaml bloodhound.{use}_token_file)")
    api = Client(config.url, read_token(path), config.ca_cert, config.timeout_seconds)
    if verify:
        _, roles = _who(api)
        if roles != [ROLES[use]]:
            raise BloodHoundError(f"the {use} token's user has {', '.join(roles) or 'no role'}: posture uses a "
                                  f"{ROLES[use]} user only (not used)")  # fmt: skip
    return api


def _token_status(ctx: Any, use: str, path: str | None) -> dict[str, Any]:
    row: dict[str, Any] = {"use": use, "expected_role": ROLES[use], "file": path, "principal": None, "roles": []}
    if path is None:
        return {**row, "status": "not_configured", "detail": f"bloodhound.{use}_token_file is not set"}
    try:
        principal, roles = _who(client(ctx, use, verify=False))
    except BloodHoundError as exc:
        return {**row, "status": "error", "detail": str(exc)}
    if roles != [ROLES[use]]:
        detail = f"its user has {', '.join(roles) or 'no role'}: posture uses a {ROLES[use]} user only"
        return {**row, "principal": principal, "roles": roles, "status": "refused", "detail": detail}
    return {**row, "principal": principal, "roles": roles, "status": "ok", "detail": ""}


def check(ctx: Any) -> dict[str, Any]:
    """{url, version, tokens: [{use, expected_role, file, principal, roles, status, detail}], ready}:
    ready when the server answers and the read token's user is Read-Only (and the upload token's,
    when one is set, Upload-Only)."""
    config = _config(ctx)
    tokens = [_token_status(ctx, "read", config.read_token_file),
              _token_status(ctx, "upload", config.upload_token_file)]  # fmt: skip
    version = None
    if tokens[0]["status"] == "ok":
        try:
            reply = client(ctx, "read", verify=False).request("GET", "/api/version")
            answer = reply.get("data") if isinstance(reply, dict) else {}
        except BloodHoundError:
            answer = {}  # the tokens' report stands; the version is unknown
        answer = answer if isinstance(answer, dict) else {}
        version = "".join(c for c in str(answer.get("server_version", "")) if c.isprintable())[:64] or None
    ready = tokens[0]["status"] == "ok" and tokens[1]["status"] in {"ok", "not_configured"}
    return {"url": config.url, "version": version, "tokens": tokens, "ready": ready}


MAX_UPLOAD_BYTES = 256 * 1024 * 1024
_UPLOAD_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}")


def upload(ctx: Any, data: bytes, name: str) -> dict[str, Any]:
    """Send one collection (a SharpHound or bloodhound.py zip) to BloodHound with the Upload-Only
    token: a file-upload job started, the zip posted, the job ended (BloodHound ingests it then).
    A failed post still ends the job, so none is left open. {job_id, bytes}."""
    if len(data) > MAX_UPLOAD_BYTES:
        raise BloodHoundError(f"collection larger than {MAX_UPLOAD_BYTES} bytes: not uploaded")
    if not data.startswith(b"PK\x03\x04"):
        raise BloodHoundError("not a zip: BloodHound collections are uploaded as the collector's zip")
    upload_name = name if _UPLOAD_NAME.fullmatch(name) else "posture-collection.zip"
    api = client(ctx, "upload")
    answer = api.request("POST", "/api/v2/file-upload/start", {})
    started = answer.get("data") if isinstance(answer, dict) else None
    job = started.get("id") if isinstance(started, dict) else None
    if not isinstance(job, int) or isinstance(job, bool) or job < 0:
        raise BloodHoundError("BloodHound started no upload job (no job id in its answer)")
    try:
        api.request("POST", f"/api/v2/file-upload/{job}", raw=data, content_type="application/zip",
                    headers={"X-File-Upload-Name": upload_name})  # fmt: skip
    except Exception:  # any failure of the post, a broken connection too
        try:  # the job is ended all the same; a failure to end it must not hide why the post failed
            api.request("POST", f"/api/v2/file-upload/{job}/end", {})
        except BloodHoundError:
            pass
        raise
    api.request("POST", f"/api/v2/file-upload/{job}/end", {})
    return {"job_id": job, "bytes": len(data)}

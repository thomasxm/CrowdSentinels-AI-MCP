"""JWT bearer authentication for the posture MCP server's HTTP transport.

Tokens are RS256 JWTs. They come from the organisation's identity provider (posture.yaml
`service.auth.jwks_uri` or `public_key_file`), or, by default, from
`crowdsentinel posture token create`, which signs them with a key setup generates in
`<home>/secrets` (an administrator action; system mode keeps it in the service account's home).

Every request's token must:
- verify with RS256 against the configured key (no other algorithm is accepted);
- carry the configured issuer and audience;
- carry `exp`, not be expired, and not stay valid for longer than `max_token_lifetime_hours` from
  now (fastmcp's own check accepts a token with no `exp` at all, so posture does its own);
- not be used before its `nbf`;
- hold every required scope (default `posture:read`; else 403, checked by RequireToken);
- not be revoked (`crowdsentinel posture token revoke <jti>`; `state/revoked-tokens.json`).

Every HTTP request is authenticated, including the GET of an SSE stream; a stream that is already
open is not cut when its token is revoked or expires (each tool call is a new, checked POST).
Refusals are logged with the client address; the token never is.
"""

from __future__ import annotations

import json
import logging
import math
import re
import secrets
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from authlib.jose import JsonWebToken
from authlib.jose.errors import JoseError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastmcp.server.auth.providers.bearer import BearerAuthProvider
from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser, BearerAuthBackend
from mcp.server.auth.provider import AccessToken
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.types import ASGIApp, Receive, Scope, Send

from src.posture.config.models import ServiceAuthConfig
from src.posture.errors import ConfigError, PostureError
from src.posture.home import PostureHome
from src.posture.setup.files import read_regular
from src.transport_audit import sanitise_field

RSA_BITS = 3072
CLOCK_SKEW_SECONDS = 60
JWKS_MIN_INTERVAL = 60.0  # seconds between JWKS fetches triggered by unknown key ids
MAX_KEY_BYTES = 64 * 1024
logger = logging.getLogger("crowdsentinel-posture.auth")
SUBJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._-]{0,127}")
SCOPE = re.compile(r"[a-z][a-z0-9:_.-]{0,63}")


class AuthError(PostureError, RuntimeError):
    """Token material is missing or unusable (never carries a token or a key)."""


def signing_key_path(home: PostureHome) -> Path:
    return home.root / "secrets" / "service-signing.key"


def signing_public_path(home: PostureHome) -> Path:
    return home.root / "secrets" / "service-signing.pub"


def generate_signing_pair() -> tuple[bytes, bytes]:
    """(private PEM, public PEM) for a new RS256 signing key."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return private, public


def public_from_private(private_pem: bytes) -> bytes:
    key = serialization.load_pem_private_key(private_pem, password=None)
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _read_key(path: Path, what: str) -> bytes:
    try:
        content = read_regular(path, max_bytes=MAX_KEY_BYTES)
    except (OSError, PostureError) as exc:
        raise AuthError(f"{what} {path}: {exc}") from exc
    if content is None:
        raise AuthError(f"{what} {path} is missing (`crowdsentinel posture setup` creates the local one)")
    return content


def verification_key(home: PostureHome, auth: ServiceAuthConfig) -> str | None:
    """The PEM public key tokens are checked against, or None when a JWKS URI supplies it."""
    if auth.jwks_uri:
        return None
    if auth.public_key_file:
        return _read_key(Path(auth.public_key_file).expanduser(), "token issuer public key").decode()
    return _read_key(signing_public_path(home), "token signing public key").decode()


class RevocationList:
    """`state/revoked-tokens.json`: {jti: {revoked_at, expires_at}}. Re-read when it changes.
    Unreadable, or gone after it was seen, means every token is refused (fail closed): deleting
    the list must never silently un-revoke tokens."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._stamp: tuple[int, int] | None = None
        self._revoked: frozenset[str] = frozenset()

    def revoked(self, jti: str) -> bool:
        try:
            info = self._path.stat()
        except FileNotFoundError:
            if self._stamp is not None:
                raise AuthError(f"{self._path} disappeared: refusing every token until it is restored") from None
            return False
        stamp = (info.st_mtime_ns, info.st_size)
        if stamp != self._stamp:
            data = json.loads(read_regular(self._path) or b"{}")
            if not isinstance(data, dict):
                raise AuthError(f"{self._path} is not a revocation list")
            self._revoked, self._stamp = frozenset(str(key) for key in data), stamp
        return jti in self._revoked


def revocation_path(home: PostureHome) -> Path:
    return home.state_dir / "revoked-tokens.json"


def _number(value: Any) -> float | None:
    return (
        float(value)
        if isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)
        else None
    )


class PostureTokenVerifier(BearerAuthProvider):
    """fastmcp's bearer provider with posture's stricter checks (module docstring)."""

    def __init__(self, home: PostureHome, auth: ServiceAuthConfig) -> None:
        key = verification_key(home, auth)
        # fastmcp wants a URL issuer for OAuth metadata posture never publishes (it is not an
        # authorization server); the issuer claim is checked against the configured string instead.
        super().__init__(public_key=key, jwks_uri=auth.jwks_uri, audience=auth.audience)
        self.issuer = auth.issuer
        self._max_lifetime = auth.max_token_lifetime_hours * 3600
        self._revocations = RevocationList(revocation_path(home))
        self._last_jwks_fetch = -JWKS_MIN_INTERVAL

    def _acceptable(self, claims: dict[str, Any], now: float) -> bool:
        exp, nbf, iat = _number(claims.get("exp")), _number(claims.get("nbf")), _number(claims.get("iat"))
        jti = claims.get("jti")
        if exp is None or exp <= now:
            return False
        start = iat if iat is not None and iat <= now + CLOCK_SKEW_SECONDS else now  # whole lifetime when known
        if exp - start > self._max_lifetime + CLOCK_SKEW_SECONDS:
            return False
        if nbf is not None and nbf > now + CLOCK_SKEW_SECONDS:
            return False
        audience = claims.get("aud")
        audiences = audience if isinstance(audience, list) else [audience]
        if claims.get("iss") != self.issuer or self.audience not in audiences:
            return False
        return not (isinstance(jti, str) and self._revocations.revoked(jti))

    async def _get_jwks_key(self, kid: str | None) -> str:
        """fastmcp refetches the JWKS for every unknown `kid`, so a stream of forged tokens would
        hammer the identity provider: refetch at most once per JWKS_MIN_INTERVAL."""
        fresh = time.time() - self._jwks_cache_time < self._cache_ttl
        known = (kid in self._jwks_cache) if kid else len(self._jwks_cache) == 1
        if not (fresh and known):
            if time.monotonic() - self._last_jwks_fetch < JWKS_MIN_INTERVAL:
                raise ValueError("unknown key id; the JWKS was fetched moments ago")
            self._last_jwks_fetch = time.monotonic()
        return await super()._get_jwks_key(kid)

    async def load_access_token(self, token: str) -> AccessToken | None:
        try:
            claims = dict(self.jwt.decode(token, await self._get_verification_key(token)))
            if not self._acceptable(claims, time.time()):
                return None
        except (JoseError, ValueError):
            return None
        except (AuthError, PostureError, OSError) as exc:  # fail closed, and say why in the log
            logger.error("token refused: %s", sanitise_field(str(exc)))  # noqa: TRY400 - the sanitised reason only: a traceback would log the raw text
            return None
        return AccessToken(
            token=token,
            client_id=str(claims.get("sub") or "unknown"),
            scopes=self._extract_scopes(claims),
            expires_at=int(claims["exp"]),
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        """The mcp SDK's bearer backend (`TokenVerifier`, mcp >= 1.10) calls this name."""
        return await self.load_access_token(token)


def issue_token(
    home: PostureHome,
    auth: ServiceAuthConfig,
    subject: str,
    ttl: timedelta,
    scopes: tuple[str, ...],
    now: datetime,
) -> dict[str, Any]:
    """A token signed with the local signing key: {token, subject, jti, scopes, expires_at}."""
    if not auth.local_issuer:
        raise ConfigError("tokens come from your identity provider (service.auth.jwks_uri/public_key_file)")
    if not SUBJECT.fullmatch(subject):
        raise ConfigError("subject: letters, digits and @._- only, up to 128 characters")
    if not scopes or not all(SCOPE.fullmatch(scope) for scope in scopes):
        raise ConfigError("scopes: one or more of [a-z0-9:_.-]")
    seconds = int(ttl.total_seconds())
    if not 60 <= seconds <= auth.max_token_lifetime_hours * 3600:
        raise ConfigError(f"lifetime must be between 1 minute and {auth.max_token_lifetime_hours} hours")
    private = _read_key(signing_key_path(home), "token signing key")
    issued = int(now.timestamp())
    jti = secrets.token_hex(16)
    payload = {
        "iss": auth.issuer,
        "aud": auth.audience,
        "sub": subject,
        "iat": issued,
        "nbf": issued,
        "exp": issued + seconds,
        "jti": jti,
        "scope": " ".join(scopes),
    }
    token = JsonWebToken(["RS256"]).encode({"alg": "RS256", "typ": "JWT"}, payload, private).decode()
    return {
        "token": token,
        "subject": subject,
        "jti": jti,
        "scopes": list(scopes),
        "expires_at": datetime.fromtimestamp(issued + seconds, tz=now.tzinfo).isoformat(),
    }


def parse_ttl(value: str) -> timedelta:
    """'30m', '8h', '2d' -> timedelta (ConfigError otherwise)."""
    match = re.fullmatch(r"([1-9][0-9]{0,4})([mhd])", value.strip())
    if not match:
        raise ConfigError("lifetime: a number followed by m, h or d (e.g. 8h)")
    amount, unit = int(match.group(1)), match.group(2)
    return timedelta(minutes=amount) if unit == "m" else timedelta(hours=amount if unit == "h" else amount * 24)


class RequireToken:
    """ASGI middleware after Starlette's AuthenticationMiddleware: every HTTP request needs a valid
    token (401) holding the required scopes (403). Logs who called (the verified subject)."""

    def __init__(self, app: ASGIApp, required_scopes: tuple[str, ...]) -> None:
        self.app = app
        self.required = frozenset(required_scopes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        user = scope.get("user")
        if not isinstance(user, AuthenticatedUser):
            await _deny(send, 401, "invalid_token", "a valid bearer token is required", scope.get("client"))
            return
        if not self.required <= set(user.scopes):
            await _deny(
                send, 403, "insufficient_scope", f"needs scope {' '.join(sorted(self.required))}", scope.get("client")
            )
            return
        logger.info("MCP caller: sub=%s", sanitise_field(user.username))
        await self.app(scope, receive, send)


async def _deny(send: Send, status: int, error: str, description: str, client: Any = None) -> None:
    address = (
        sanitise_field(f"{client[0]}:{client[1]}") if isinstance(client, list | tuple) and len(client) == 2 else "-"
    )
    logger.warning("MCP request refused: %s %s from %s", status, error, address)
    body = json.dumps({"error": error, "error_description": description}).encode()
    challenge = f'Bearer error="{error}", error_description="{description}"'
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"www-authenticate", challenge.encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


def auth_middleware(verifier: PostureTokenVerifier, required_scopes: tuple[str, ...]) -> list[Middleware]:
    """Authenticate (verify the bearer token), then require it; in this order, innermost last."""
    return [
        Middleware(AuthenticationMiddleware, backend=BearerAuthBackend(token_verifier=verifier)),
        Middleware(AuthContextMiddleware),
        Middleware(RequireToken, required_scopes=required_scopes),
    ]


__all__ = [
    "AuthError",
    "PostureTokenVerifier",
    "RequireToken",
    "auth_middleware",
    "generate_signing_pair",
    "issue_token",
    "parse_ttl",
    "public_from_private",
    "revocation_path",
    "signing_key_path",
    "signing_public_path",
    "verification_key",
]

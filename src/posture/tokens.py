"""Bearer tokens for the HTTP transport: issue and revoke (src/posture/auth.py checks them)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from src.posture.config.loader import load_posture_config, read_limited
from src.posture.errors import ConfigError
from src.posture.ledger import append_entry, locked_ledger
from src.posture.service import ServiceContext, _write_private

TOKEN_ISSUED, TOKEN_REVOKED = "token_issued", "token_revoked"


def token_create(
    ctx: ServiceContext, subject: str, lifetime: str, scopes: tuple[str, ...], actor: str
) -> dict[str, Any]:
    """Issue a bearer token for the HTTP transport, signed with setup's key. The ledger records
    who got which token (never the token); the token is returned only once that is recorded."""
    from src.posture.auth import issue_token, parse_ttl

    auth = load_posture_config(ctx.home).config.service.auth
    issued = issue_token(ctx.home, auth, subject, parse_ttl(lifetime), scopes or auth.required_scopes, ctx.now())
    append_entry(
        ctx.home.ledger_file,
        actor=actor,
        action=TOKEN_ISSUED,
        subject=subject,
        detail={k: issued[k] for k in ("subject", "jti", "scopes", "expires_at")},
    )
    return issued


def _token_expiry(entries: tuple[dict[str, Any], ...], jti: str) -> str | None:
    issued = [e for e in entries if e.get("action") == TOKEN_ISSUED and (e.get("detail") or {}).get("jti") == jti]
    return str(issued[-1]["detail"].get("expires_at")) if issued else None


def token_revoke(ctx: ServiceContext, jti: str, actor: str, expires_at: str | None = None) -> dict[str, Any]:
    """Refuse a token from now on (the server re-reads the list on change). An entry is dropped
    only once its token has expired: known from the ledger for tokens posture issued, from
    `expires_at` for an identity provider's; otherwise it is kept for good."""
    from src.posture.auth import revocation_path

    if not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", jti):
        raise ConfigError("jti: 8-128 characters of letters, digits and ._:- (as the token carries it)")
    path, now = revocation_path(ctx.home), ctx.now()
    with locked_ledger(ctx.home.ledger_file) as ledger:
        expiry = _token_expiry(ledger.entries(), jti) or (_iso(expires_at) if expires_at else None)
        raw = read_limited(path) if path.exists() else b"{}"
        try:
            current = json.loads(raw)
        except ValueError as exc:
            raise ConfigError(f"{path} is damaged: fix it (deleting it would un-revoke every token)") from exc
        if not isinstance(current, dict):
            raise ConfigError(f"{path} is not a revocation list")
        kept = {
            key: value
            for key, value in current.items()
            if not (isinstance(value, dict) and value.get("expires_at") and value["expires_at"] < now.isoformat())
        }
        entry = {"revoked_at": now.isoformat(), "expires_at": expiry}
        _write_private(path, json.dumps({**kept, jti: entry}, indent=2, sort_keys=True).encode() + b"\n")
        ledger.append(actor=actor, action=TOKEN_REVOKED, subject=jti, detail={"jti": jti, "expires_at": expiry})
    return {"jti": jti, "revoked_at": entry["revoked_at"], "expires_at": expiry, "revoked": len(kept) + 1}


def _iso(value: str) -> str:
    try:
        moment = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ConfigError("--expires-at: an ISO 8601 time with a zone, e.g. 2026-12-01T00:00:00+00:00") from exc
    if moment.tzinfo is None:
        raise ConfigError("--expires-at needs a time zone")
    return moment.astimezone(timezone.utc).isoformat()

"""Operations shared by the CLI and the MCP tools, so both paths behave identically."""

from __future__ import annotations

import hashlib
import os
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config, parse_scope, read_limited
from src.posture.config.models import ScopeFile
from src.posture.doctor import run_doctor
from src.posture.errors import ConfigError, LedgerError, PostureError
from src.posture.home import PostureHome, ensure_private_dir, resolve_home
from src.posture.inventory.ansible_source import load_inventory
from src.posture.inventory.resolve import Resolver, dns_resolver, parse_selector, resolve
from src.posture.ledger import SCOPE_IMPORTED, locked_ledger, read_entries, recorded_scope_sha
from src.posture.scope import ALWAYS_EXCLUDED_ASSET_CLASSES, ScopeGuard, ScopeStatus, utc_now

__all__ = [
    "LedgerError",
    "PostureError",
    "ServiceContext",
    "doctor",
    "inventory_resolve",
    "scope_import",
    "scope_summary",
]


@dataclass(frozen=True)
class ServiceContext:
    home: PostureHome
    now: Callable[[], datetime] = utc_now
    resolver: Resolver | None = dns_resolver

    @classmethod
    def from_env(
        cls, now: Callable[[], datetime] = utc_now, resolver: Resolver | None = dns_resolver
    ) -> ServiceContext:
        return cls(home=resolve_home(), now=now, resolver=resolver)


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _installed_scope(ctx: ServiceContext) -> ScopeFile | None:
    """The installed scope, only if it is exactly the last one recorded in the ledger."""
    path = ctx.home.scope_file
    if not path.exists():
        return None
    content = read_limited(path)
    scope = parse_scope(content, path)
    if recorded_scope_sha(read_entries(ctx.home.ledger_file)) != _sha256(content):
        raise ConfigError(
            f"{path} is not the scope recorded in the ledger (edited outside `posture scope import`?); "
            "re-import it with `crowdsentinel posture scope import <file>`"
        )
    return scope


def doctor(ctx: ServiceContext) -> dict[str, Any]:
    return run_doctor(ctx)


def scope_summary(ctx: ServiceContext) -> dict[str, Any]:
    path = ctx.home.scope_file
    scope = _installed_scope(ctx)
    if scope is None:
        return {
            "status": ScopeStatus.MISSING.value,
            "path": str(path),
            "detail": "no scope imported: every target is refused",
        }
    return {
        "status": ScopeGuard(scope, now=ctx.now).status().value,
        "path": str(path),
        "sha256": _sha256(read_limited(path)),
        "authorised_by": scope.authorised_by,
        "valid_from": scope.valid_from.isoformat(),
        "valid_until": scope.valid_until.isoformat(),
        "include": {
            "cidrs": list(scope.include.cidrs),
            "fqdn_suffixes": list(scope.include.fqdn_suffixes),
            "ad_ous": list(scope.include.ad_ous),
        },
        "exclude": {
            "cidrs": list(scope.exclude.cidrs),
            "fqdn_suffixes": list(scope.exclude.fqdn_suffixes),
            "hosts": list(scope.exclude.hosts),
            "asset_classes": sorted(ALWAYS_EXCLUDED_ASSET_CLASSES | set(scope.exclude.asset_classes)),
        },
        "scan_windows": len(scope.windows),
        "network_scanning_allowed": scope.network_scanning.allowed,
    }


def _write_private(target: Path, content: bytes) -> None:
    ensure_private_dir(target.parent)
    fd, temp_name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise


def _restore(target: Path, previous: bytes | None) -> None:
    if previous is None:
        target.unlink(missing_ok=True)
    else:
        _write_private(target, previous)


def scope_import(ctx: ServiceContext, source: Path, actor: str) -> dict[str, Any]:
    """Validate and install a scope (0600) and record it, atomically with respect to the ledger.

    Holds the ledger lock throughout. If recording fails, the previous scope is restored, so a
    scope is never live without its ledger entry. Re-importing identical, already recorded content
    changes nothing.
    """
    content = read_limited(source)
    scope = parse_scope(content, source)
    status = ScopeGuard(scope, now=ctx.now).status()
    if status is ScopeStatus.EXPIRED:
        raise ConfigError(f"{source}: scope expired at {scope.valid_until.isoformat()}; nothing imported")
    digest, target = _sha256(content), ctx.home.scope_file
    result = {"path": str(target), "sha256": digest, "scope_status": status.value}
    with locked_ledger(ctx.home.ledger_file) as ledger:
        recorded = recorded_scope_sha(ledger.entries())  # LedgerError if damaged: nothing installed
        previous = read_limited(target) if target.exists() else None
        if previous is not None and _sha256(previous) == digest and recorded == digest:
            return {"status": "unchanged", **result}
        _write_private(target, content)
        try:
            entry = ledger.append(
                actor=actor,
                action=SCOPE_IMPORTED,
                subject=str(target),
                detail={
                    "sha256": digest,
                    "source": str(source),
                    "authorised_by": scope.authorised_by,
                    "valid_from": scope.valid_from.isoformat(),
                    "valid_until": scope.valid_until.isoformat(),
                },
            )
        except BaseException:
            _restore(target, previous)
            raise
    return {"status": "imported", **result, "ledger_entry": entry.sha256}


def inventory_resolve(ctx: ServiceContext, selector_text: str) -> dict[str, Any]:
    """Selector -> hosts, each admitted or refused by the scope guard with its reasons."""
    selector = parse_selector(selector_text)
    config = load_posture_config(ctx.home).config
    guard = ScopeGuard(_installed_scope(ctx), now=ctx.now)
    managed_cfg = ctx.home.ansible_config
    hosts = load_inventory(
        config.inventory.sources,
        config.inventory.timeout_seconds,
        workdir=ctx.home.root if ctx.home.root.is_dir() else None,
        ansible_config=managed_cfg if managed_cfg.is_file() else None,
    )
    result = resolve(selector, hosts, guard, resolver=ctx.resolver)
    return {
        "selector": selector.raw,
        "scope_status": guard.status().value,
        "matched": result.matched,
        "in_scope": [{**a.host.to_dict(), "matched_rules": list(a.matched)} for a in result.admitted],
        "refused": [{**r.host.to_dict(), "reasons": list(r.reasons)} for r in result.refused],
    }

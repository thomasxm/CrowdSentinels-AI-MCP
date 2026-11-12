"""Operations shared by the CLI and the MCP tools, so both paths behave identically."""

from __future__ import annotations

import hashlib
import os
import secrets
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config, parse_scope, read_limited
from src.posture.config.models import PostureConfig, ScopeFile
from src.posture.doctor import run_doctor
from src.posture.errors import ConfigError, ExecutorError, LedgerError, PostureError
from src.posture.executors import collections as executor_collections
from src.posture.executors import eligibility
from src.posture.executors.collections import WINDOWS_COLLECTION
from src.posture.executors.limits import group_names
from src.posture.executors.runner import PLAYBOOK_DIR, HostResult, RunOutcome, RunRequest, run_playbook
from src.posture.home import PostureHome, ensure_private_dir, resolve_home
from src.posture.inventory.ansible_source import load_inventory
from src.posture.inventory.models import Host
from src.posture.inventory.resolve import Resolution, Resolver, dns_resolver, parse_selector, resolve
from src.posture.ledger import (
    SCOPE_IMPORTED,
    append_entry,
    locked_ledger,
    read_entries,
    recorded_scope_sha,
)
from src.posture.scope import ALWAYS_EXCLUDED_ASSET_CLASSES, ScopeGuard, ScopeStatus, utc_now
from src.posture.toolstore.lockfile import Lockfile, load_lockfile
from src.posture.toolstore.store import ToolStore, controller_platform

__all__ = [
    "LedgerError",
    "PostureError",
    "ServiceContext",
    "check_access",
    "doctor",
    "inventory_resolve",
    "scope_import",
    "scope_summary",
    "tools_install",
    "tools_status",
]


@dataclass(frozen=True)
class ServiceContext:
    home: PostureHome
    now: Callable[[], datetime] = utc_now
    resolver: Resolver | None = dns_resolver
    lock: Lockfile | None = None  # None = the packaged lockfile; tests inject their own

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


@dataclass(frozen=True)
class Selection:
    """A selector resolved now: fresh config, scope, inventory and DNS."""

    config: PostureConfig
    guard: ScopeGuard
    hosts: tuple[Host, ...]
    result: Resolution


def _managed_cfg(ctx: ServiceContext) -> Path | None:
    return ctx.home.ansible_config if ctx.home.ansible_config.is_file() else None


def _absolute_sources(config: PostureConfig) -> tuple[str, ...]:
    return tuple(str(Path(source).expanduser().resolve()) for source in config.inventory.sources)


def _select(ctx: ServiceContext, selector_text: str) -> Selection:
    """Resolve with the same sources, working directory and ansible.cfg a run will use."""
    selector = parse_selector(selector_text)
    config = load_posture_config(ctx.home).config
    guard = ScopeGuard(_installed_scope(ctx), now=ctx.now)
    hosts = load_inventory(
        _absolute_sources(config),
        config.inventory.timeout_seconds,
        workdir=PLAYBOOK_DIR,
        ansible_config=_managed_cfg(ctx),
    )
    return Selection(config, guard, hosts, resolve(selector, hosts, guard, resolver=ctx.resolver))


def _refused(result: Resolution) -> list[dict[str, Any]]:
    return [{**r.host.to_dict(), "reasons": list(r.reasons)} for r in result.refused]


def inventory_resolve(ctx: ServiceContext, selector_text: str) -> dict[str, Any]:
    """Selector -> hosts, each admitted or refused by the scope guard with its reasons."""
    selection = _select(ctx, selector_text)
    result = selection.result
    return {
        "selector": result.selector.raw,
        "scope_status": selection.guard.status().value,
        "matched": result.matched,
        "in_scope": [{**a.host.to_dict(), "matched_rules": list(a.matched)} for a in result.admitted],
        "refused": _refused(result),
    }


def _new_run_id(ctx: ServiceContext) -> str:
    return f"{ctx.now().strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"


def _pins(hosts: tuple[Host, ...]) -> dict[str, dict[str, str]]:
    return {h.name: {"target": h.connect_target or h.name, "connection": h.connection or "ssh"} for h in hosts}


def _recorded_run(
    ctx: ServiceContext, selection: Selection, playbook: str, hosts: tuple[Host, ...], actor: str
) -> tuple[RunOutcome, str | None]:
    """One playbook run, bracketed by ledger entries; returns (outcome, warning).

    A damaged ledger stops the run before it starts. A run that cannot be carried out is still
    closed in the ledger (`run_finished`, status error). If only the closing entry cannot be
    written, the results are returned with a warning instead of being lost.
    """
    run_id, settings = _new_run_id(ctx), selection.config.executor.ansible_runner
    names = tuple(h.name for h in hosts)
    append_entry(
        ctx.home.ledger_file,
        actor=actor,
        action="run_started",
        subject=run_id,
        detail={
            "playbook": playbook,
            "selector": selection.result.selector.raw,
            "hosts": list(names),
            "scope_sha256": _sha256(read_limited(ctx.home.scope_file)),
        },
    )
    request = RunRequest(
        run_id=run_id,
        playbook=playbook,
        hosts=names,
        sources=_absolute_sources(selection.config),
        job_timeout=settings.job_timeout_seconds,
        idle_timeout=settings.idle_timeout_seconds,
        forks=settings.forks,
        pins=_pins(hosts),
    )
    try:
        outcome = run_playbook(request, ctx.home)
    except Exception as exc:
        error = f"{type(exc).__name__}: {' '.join(str(exc).split())[:300]}"
        append_entry(
            ctx.home.ledger_file,
            actor=actor,
            action="run_finished",
            subject=run_id,
            detail={"run_id": run_id, "playbook": playbook, "status": "error", "error": error},
        )
        raise ExecutorError(f"run {run_id} ({playbook}) failed to execute: {error}") from exc
    finished = {key: value for key, value in outcome.summary().items() if key != "hosts"}
    try:
        append_entry(ctx.home.ledger_file, actor=actor, action="run_finished", subject=run_id, detail=finished)
    except (PostureError, OSError) as exc:
        return outcome, f"run {run_id} finished but its ledger entry could not be written: {exc}"
    return outcome, None


def check_access(ctx: ServiceContext, selector_text: str, actor: str) -> dict[str, Any]:
    """Can posture reach and authenticate to the in-scope hosts? Read-only ping per host.

    Scope is re-checked now (fresh inventory, DNS and scope), only admitted, safely addressable
    hosts are run, and every run is recorded in the ledger.
    """
    selection = _select(ctx, selector_text)
    groups = group_names(selection.hosts)
    problems = [(host, eligibility.run_problem(host, groups)) for host in selection.result.in_scope]
    results = [HostResult(host.name, "not_run", problem) for host, problem in problems if problem]
    runnable = [host for host, problem in problems if problem is None]
    posix = tuple(h for h in runnable if not h.is_windows)
    windows = tuple(h for h in runnable if h.is_windows)
    plan = [("check_access_posix.yml", posix)]
    if windows and WINDOWS_COLLECTION in executor_collections.installed_collections(ansible_config=_managed_cfg(ctx)):
        plan.append(("check_access_windows.yml", windows))
    else:
        results += [HostResult(h.name, "not_run", f"collection_missing:{WINDOWS_COLLECTION}") for h in windows]
    runs, warnings = [], []
    for playbook, hosts in plan:
        if hosts:
            outcome, warning = _recorded_run(ctx, selection, playbook, hosts, actor)
            runs.append(outcome.summary())
            results += outcome.hosts
            warnings += [warning] if warning else []
    return {
        "selector": selection.result.selector.raw,
        "scope_status": selection.guard.status().value,
        "runs": runs,
        "results": [r.to_dict() for r in sorted(results, key=lambda r: r.host)],
        "refused": _refused(selection.result),
        "warnings": warnings,
    }


def _tool_store(ctx: ServiceContext) -> tuple[ToolStore, Lockfile]:
    lock = ctx.lock or load_lockfile()
    return ToolStore(ctx.home, lock, load_posture_config(ctx.home).config.tool_store), lock


def tools_status(ctx: ServiceContext) -> dict[str, Any]:
    """Every lockfile tool with its state: installed (re-hashed now), missing, tampered, ..."""
    store, _ = _tool_store(ctx)
    return {"platform": controller_platform(), "tools": [status.to_dict() for status in store.status()]}


TOOL_INSTALLED = "tool_installed"


def _record_tool(ctx: ServiceContext, installed, actor: str, late: bool) -> None:
    append_entry(
        ctx.home.ledger_file,
        actor=actor,
        action=TOOL_INSTALLED,
        subject=f"{installed.tool_id} {installed.version}",
        detail={
            "tool": installed.tool_id,
            "version": installed.version,
            "platform": installed.platform,
            "artifact_sha256": installed.artifact_sha256,
            "binary_sha256": installed.binary_sha256,
            "source_url": installed.source_url,
            **({"recorded_late": True} if late else {}),
        },
    )


def tools_install(ctx: ServiceContext, tool_ids: tuple[str, ...], actor: str) -> dict[str, Any]:
    """Install pinned tools (default: every bundled one), each recorded in the ledger.

    A damaged ledger stops the command before anything is downloaded. A tool that fails does not
    stop the others. An installed tool with no ledger record (e.g. the append failed last time) is
    recorded now, so every tool in use has an entry.
    """
    store, lock = _tool_store(ctx)
    entries = read_entries(ctx.home.ledger_file)  # LedgerError if damaged: nothing is downloaded
    recorded = {
        (e["detail"].get("tool"), e["detail"].get("artifact_sha256"))
        for e in entries
        if e.get("action") == TOOL_INSTALLED
    }
    wanted = tool_ids or tuple(sorted(t for t, tool in lock.tools.items() if tool.distribution == "bundled"))
    results = []
    for tool_id in wanted:
        try:
            outcome, installed = store.install(tool_id)
        except (PostureError, OSError) as exc:
            results.append({"tool": tool_id, "version": None, "result": "failed", "path": None, "detail": str(exc)})
            continue
        row = {
            "tool": tool_id,
            "version": installed.version,
            "result": outcome,
            "path": str(installed.path),
            "detail": None,
        }
        if outcome == "installed" or (tool_id, installed.artifact_sha256) not in recorded:
            try:
                _record_tool(ctx, installed, actor, late=outcome != "installed")
            except (PostureError, OSError) as exc:
                row = {**row, "result": "installed_unrecorded", "detail": f"ledger entry not written: {exc}"}
        results.append(row)
    return {"platform": controller_platform(), "results": results}

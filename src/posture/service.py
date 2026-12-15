"""Operations shared by the CLI and the MCP tools, so both paths behave identically."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from src.posture import segments
from src.posture.config.loader import load_posture_config, parse_scope, read_limited
from src.posture.config.models import AnsibleRunnerConfig, PostureConfig, ScopeFile
from src.posture.doctor import run_doctor
from src.posture.ee import SSH_IN_IMAGE
from src.posture.errors import ConfigError, ExecutorError, FindingsError, HoldsError, LedgerError, PostureError
from src.posture.executors import collections as executor_collections
from src.posture.executors import eligibility
from src.posture.executors.collections import WINDOWS_COLLECTION
from src.posture.executors.limits import group_names
from src.posture.executors.runner import PLAYBOOK_DIR, EeRun, HostResult, RunOutcome, RunRequest, run_playbook
from src.posture.findings.models import LAYERS, MAX_BATCH_BYTES, SEVERITIES, STATES, parse_batch
from src.posture.findings.store import Filters, FindingsStore, ts
from src.posture.generations import active_lockfile
from src.posture.holds import LoadedHolds, holds_on, load_ir_holds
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
from src.posture.store.sync import sync_findings
from src.posture.toolstore.galaxy import ansible_env, collection_problem
from src.posture.toolstore.lockfile import Lockfile
from src.posture.toolstore.store import ToolStore, controller_platform

logger = logging.getLogger(__name__)

__all__ = [
    "LedgerError",
    "PostureError",
    "ServiceContext",
    "check_access",
    "doctor",
    "findings_import",
    "findings_query",
    "findings_show",
    "findings_sync",
    "holds_list",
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


def scope_import(ctx: ServiceContext, source: Path, actor: str, content: bytes | None = None) -> dict[str, Any]:
    """Validate and install a scope (0600) and record it, atomically with respect to the ledger.
    `content`: the scope itself when it did not come from `source` (a signed request's copy; `source`
    then only names where it came from).

    Holds the ledger lock throughout. If recording fails, the previous scope is restored, so a
    scope is never live without its ledger entry. Re-importing identical, already recorded content
    changes nothing.
    """
    content = read_limited(source) if content is None else content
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
    """A selector resolved now: fresh config, scope, inventory, DNS and IR holds."""

    config: PostureConfig
    guard: ScopeGuard
    hosts: tuple[Host, ...]
    result: Resolution
    holds: LoadedHolds


def _managed_cfg(ctx: ServiceContext) -> Path | None:
    return ctx.home.ansible_config if ctx.home.ansible_config.is_file() else None


def _absolute_sources(config: PostureConfig) -> tuple[str, ...]:
    return tuple(str(Path(source).expanduser().resolve()) for source in config.inventory.sources)


def _select(ctx: ServiceContext, selector_text: str, acknowledged: frozenset[str] = frozenset()) -> Selection:
    """Resolve with the same sources, working directory and ansible.cfg a run will use.

    IR holds are read before the inventory: if they cannot be read safely, nothing is selected.
    """
    selector = parse_selector(selector_text)
    config = load_posture_config(ctx.home).config
    guard = ScopeGuard(_installed_scope(ctx), now=ctx.now)
    holds = load_ir_holds(config)
    hosts = load_inventory(
        _absolute_sources(config),
        config.inventory.timeout_seconds,
        workdir=PLAYBOOK_DIR,
        ansible_config=_managed_cfg(ctx),
    )
    if selector.kind == "handoff":  # the hosts an IR handoff names; scope and holds still decide
        from src.posture.handoff import members

        selector = replace(selector, members=members(ctx.home, selector.value or "", hosts))
    result = segments.screen(
        resolve(
            selector, hosts, guard, resolver=ctx.resolver, holds=holds.active(ctx.now()), acknowledged=acknowledged
        ),
        config.segments,
    )
    unknown = sorted(acknowledged - result.held_investigations)
    if unknown:
        raise HoldsError(
            f"acknowledged investigation(s) {', '.join(unknown)} hold none of the selected in-scope hosts; "
            "check the id (`crowdsentinel posture holds list`)"
        )
    return Selection(config, guard, hosts, result, holds)


def _holds_source(ctx: ServiceContext, selection: Selection) -> dict[str, Any]:
    loaded = selection.holds
    return {
        "path": str(loaded.path) if loaded.path else None,
        "present": loaded.present,
        "active": len(loaded.active(ctx.now())),
    }


def _refused(result: Resolution) -> list[dict[str, Any]]:
    return [{**r.host.to_dict(), "reasons": list(r.reasons)} for r in result.refused]


def inventory_resolve(ctx: ServiceContext, selector_text: str) -> dict[str, Any]:
    """Selector -> hosts, each admitted or refused (scope guard, then IR holds) with its reasons."""
    selection = _select(ctx, selector_text)
    result = selection.result
    return {
        "selector": result.selector.raw,
        "scope_status": selection.guard.status().value,
        "ir_holds": _holds_source(ctx, selection),
        "matched": result.matched,
        "in_scope": [
            {
                **a.host.to_dict(),
                "matched_rules": list(a.matched),
                "route": segments.routes((a.host,), selection.config.segments).get(a.host.name),
            }
            for a in result.admitted
        ],
        "refused": _refused(result),
    }  # fmt: skip


def holds_list(ctx: ServiceContext) -> dict[str, Any]:
    """IR's host holds as posture reads them (active first). Read-only."""
    loaded = load_ir_holds(load_posture_config(ctx.home).config)
    now = ctx.now()
    rows = [
        {
            "investigation_id": hold.investigation_id,
            "active": hold.active(now),
            "host": hold.host.model_dump(exclude_none=True),
            "reason": hold.reason,
            "held_by": hold.held_by,
            "held_at": hold.held_at.isoformat(),
            "released_at": hold.released_at.isoformat() if hold.released_at else None,
            "released_by": hold.released_by,
            "evidence_collected": hold.evidence_collected,
        }
        for hold in sorted(loaded.holds, key=lambda h: (not h.active(now), h.held_at))
    ]
    return {
        "path": str(loaded.path) if loaded.path else None,
        "configured": loaded.path is not None,
        "present": loaded.present,
        "active": sum(1 for row in rows if row["active"]),
        "holds": rows,
    }


def _new_run_id(ctx: ServiceContext) -> str:
    return f"{ctx.now().strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"


def _pins(hosts: tuple[Host, ...]) -> dict[str, dict[str, str]]:
    return {h.name: {"target": h.connect_target or h.name, "connection": h.connection or "ssh"} for h in hosts}


def _acknowledged(selection: Selection, hosts: tuple[Host, ...]) -> dict[str, list[str]]:
    by_host = {a.host.name: list(a.acknowledged_holds) for a in selection.result.admitted if a.acknowledged_holds}
    return {h.name: by_host[h.name] for h in hosts if h.name in by_host}


def _ee_run(ctx: ServiceContext, settings: AnsibleRunnerConfig) -> EeRun | None:
    """The execution environment for a run, None for in-process runs. A run stops before it starts
    when the EE is enabled and its image is missing or not the one setup built and recorded for
    the lockfile in force, and when `auto` finds no podman on a controller that used the EE."""
    from src.posture import ee as ee_module
    from src.posture.setup.engine import run_command

    choice = ee_module.resolve(settings.ee, shutil.which)
    recorded = ee_module.builds(read_entries(ctx.home.ledger_file))
    if not choice.enabled:
        if settings.ee.mode == "auto" and recorded:
            raise ExecutorError(
                "playbooks ran in the execution environment here before, but podman is not found now: refusing to "
                "fall back to in-process runs (posture.yaml ee.mode: off allows them)"
            )
        return None
    if choice.runtime is None:
        raise ExecutorError("posture.yaml ee.mode is on, but no container runtime is installed")
    env = ee_module.runtime_env(choice.runtime, ctx.home, run_command)
    target = ee_module.expected(active_lock(ctx))
    check = ee_module.verify_image(run_command, choice.runtime, target.reference, target.digest, recorded, env)
    if check.state != "ok" or check.image_id is None:
        raise ExecutorError(f"execution environment: {check.detail}; run `crowdsentinel posture setup`")
    return EeRun(choice.runtime, check.image_id, settings.ee.network, env)


def _remote_executor(executor: Any, playbook: str, inputs: dict[str, bytes] | None, routed: bool) -> str | None:
    """`semaphore <url> project <id>` when this run goes to Semaphore, else None: only a playbook
    that needs no file to or from the controller does, on hosts reached directly; the rest run here."""
    from src.posture.executors.semaphore import SUPPORTED

    if executor.default != "semaphore" or playbook not in SUPPORTED or inputs or routed:
        return None
    return f"semaphore {executor.semaphore.url} project {executor.semaphore.project_id}"


def _recorded_run(  # noqa: PLR0913 - the run helper about 20 layer modules call (positional and keyword)
    ctx: ServiceContext,
    selection: Selection,
    playbook: str,
    hosts: tuple[Host, ...],
    actor: str,
    extravars: dict[str, Any] | None = None,
    identity: str = "scan",
    inputs: dict[str, Any] | None = None,
    timeouts: tuple[int, int] | None = None,  # (whole run, silence) for runs known to go quiet for long
) -> tuple[RunOutcome, str | None]:
    """One playbook run, bracketed by ledger entries; returns (outcome, warning).

    A damaged ledger stops the run before it starts. A run that cannot be carried out is still
    closed in the ledger (`run_finished`, status error). If only the closing entry cannot be
    written, the results are returned with a warning instead of being lost.
    """
    run_id, settings = _new_run_id(ctx), selection.config.executor.ansible_runner
    names = tuple(h.name for h in hosts)
    zones = selection.config.segments
    routes = segments.routes(hosts, zones)
    remote = _remote_executor(selection.config.executor, playbook, inputs, bool(routes))
    ee = None if remote else _ee_run(ctx, settings)
    ssh = SSH_IN_IMAGE if ee else (shutil.which("ssh") or "/usr/bin/ssh")
    jumps = segments.jump_args(hosts, zones, ctx.home, ssh) if routes else {}  # a missing key stops the run here
    reuse = settings.ssh_connection_reuse and not remote and not routes  # runner._ssh_control_dir
    append_entry(
        ctx.home.ledger_file,
        actor=actor,
        action="run_started",
        subject=run_id,
        detail={
            "executor": remote or (f"ee {ee.image} ({Path(ee.runtime).name})" if ee else "process"),
            "playbook": playbook,
            "identity": identity,
            "selector": selection.result.selector.raw,
            "hosts": list(names),
            "scope_sha256": _sha256(read_limited(ctx.home.scope_file)),
            "acknowledged_holds": _acknowledged(selection, hosts),
            **({"jump_routes": routes} if routes else {}),
            **({"ssh_connection_reuse": True} if reuse else {}),
        },
    )
    request = RunRequest(
        run_id=run_id,
        playbook=playbook,
        hosts=names,
        sources=_absolute_sources(selection.config),
        job_timeout=max(settings.job_timeout_seconds, timeouts[0]) if timeouts else settings.job_timeout_seconds,
        idle_timeout=max(settings.idle_timeout_seconds, timeouts[1]) if timeouts else settings.idle_timeout_seconds,
        forks=segments.forks(settings.forks, hosts, zones),
        pins=_pins(hosts),
        extravars=extravars or {},
        identity=identity,
        inputs=inputs or {},
        jumps=jumps,
        pipelining=settings.pipelining,
        ssh_reuse=reuse,
    )
    try:
        if remote:
            from src.posture.executors import semaphore

            outcome = semaphore.run_playbook(request, ctx.home, selection.config.executor.semaphore,
                                             {h.name: h for h in hosts})  # fmt: skip
        else:
            outcome = run_playbook(request, ctx.home, ee)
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


def _still_releasable(
    ctx: ServiceContext, selection: Selection, hosts: tuple[Host, ...], acknowledged: frozenset[str]
) -> tuple[tuple[Host, ...], list[HostResult]]:
    """Re-read IR holds just before a run: a hold recorded since selection stops that host."""
    if not hosts or selection.holds.path is None:
        return hosts, []
    active = load_ir_holds(selection.config).active(ctx.now())
    keep, stopped = [], []
    for host in hosts:
        pending = [i for i in holds_on(host, active).investigations if i not in acknowledged]
        if pending:
            stopped.append(HostResult(host.name, "not_run", f"ir_hold_appeared:{','.join(pending)}"))
        else:
            keep.append(host)
    return tuple(keep), stopped


def _windows_collection_problem(ctx: ServiceContext) -> str | None:
    """Why Windows hosts cannot run now, or None. The copy in the posture home comes first on the
    collection path, so it must be the one the lockfile in force pins (after a failed rollback it
    may not be). An unpinned copy elsewhere is still accepted when the home has none; doctor warns."""
    pinned = active_lock(ctx).collections.get(WINDOWS_COLLECTION)
    problem = collection_problem(ctx.home, WINDOWS_COLLECTION, pinned) if pinned else "not installed"
    if problem is None:
        return None
    if problem != "not installed":
        return f"collection_unverified:{WINDOWS_COLLECTION}"
    installed = executor_collections.installed_collections(
        ansible_config=_managed_cfg(ctx), overrides=ansible_env(ctx.home)
    )
    return None if WINDOWS_COLLECTION in installed else f"collection_missing:{WINDOWS_COLLECTION}"


def check_access(
    ctx: ServiceContext, selector_text: str, actor: str, acknowledged: frozenset[str] = frozenset()
) -> dict[str, Any]:
    """Can posture reach and authenticate to the in-scope hosts? Read-only ping per host.

    Scope and IR holds are re-checked now (fresh inventory, DNS, scope and holds); only admitted,
    safely addressable hosts are run; acknowledged holds and every run are recorded in the ledger.
    """
    selection = _select(ctx, selector_text, acknowledged)
    groups = group_names(selection.hosts)
    problems = [(host, eligibility.run_problem(host, groups)) for host in selection.result.in_scope]
    results = [HostResult(host.name, "not_run", problem) for host, problem in problems if problem]
    runnable = [host for host, problem in problems if problem is None]
    posix = tuple(h for h in runnable if not h.is_windows and not h.is_freebsd)
    windows = tuple(h for h in runnable if h.is_windows)
    plan = [("check_access_posix.yml", posix), ("check_access_freebsd.yml", tuple(h for h in runnable if h.is_freebsd))]
    refusal = _windows_collection_problem(ctx) if windows else None
    if windows and refusal is None:
        plan.append(("check_access_windows.yml", windows))
    else:
        results += [HostResult(h.name, "not_run", refusal or "") for h in windows]
    runs, warnings = [], []
    for playbook, planned in plan:
        hosts, newly_held = _still_releasable(ctx, selection, planned, acknowledged)
        results += newly_held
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
        "acknowledged_holds": _acknowledged(selection, selection.result.in_scope),
        "warnings": warnings,
    }


def active_lock(ctx: ServiceContext) -> Lockfile:
    """The injected lockfile, else the pinned generation's after a rollback, else the release's."""
    return ctx.lock or active_lockfile(ctx.home)


def _tool_store(ctx: ServiceContext) -> tuple[ToolStore, Lockfile]:
    lock = active_lock(ctx)
    return ToolStore(ctx.home, lock, load_posture_config(ctx.home).config.tool_store), lock


def content_store(ctx: ServiceContext) -> Any:
    """Pinned content packs (src/posture/toolstore/content.py) with the tool store's download settings."""
    from src.posture.toolstore.content import ContentStore

    settings = load_posture_config(ctx.home).config.tool_store
    return ContentStore(
        ctx.home,
        active_lock(ctx),
        settings.max_download_mb,
        settings.timeout_seconds,
        settings.ca_bundle,
        settings.mirror,
        settings.local_mirror,
    )


def tools_status(ctx: ServiceContext) -> dict[str, Any]:
    """Every lockfile tool and content pack with its state: installed (re-hashed now), missing, tampered, ..."""
    store, _ = _tool_store(ctx)
    packs = [
        {"tool": row.content_id, "version": row.version, "state": row.state, "path": None, "detail": row.detail}
        for row in content_store(ctx).status()
    ]
    return {"platform": controller_platform(), "tools": [status.to_dict() for status in store.status()] + packs}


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
    packs = tuple(t for t in wanted if t in lock.content) or (() if tool_ids else tuple(sorted(lock.content)))
    wanted = tuple(t for t in wanted if t not in lock.content)
    results = _install_content(ctx, packs, actor)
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


def _install_content(ctx: ServiceContext, packs: tuple[str, ...], actor: str) -> list[dict[str, Any]]:
    store, results = content_store(ctx), []
    for content_id in packs:
        try:
            outcome, record = store.install(content_id)
            if outcome == "installed":
                append_entry(ctx.home.ledger_file, actor=actor, action="content_installed",
                             subject=f"{content_id} {record['version']}", detail=record)  # fmt: skip
        except (PostureError, OSError) as exc:
            results.append({"tool": content_id, "version": None, "result": "failed", "path": None, "detail": str(exc)})
            continue
        results.append({"tool": content_id, "version": record["version"], "result": outcome, "path": None,
                        "detail": f"archive sha256 {record['archive_sha256']}"})  # fmt: skip
    return results


FINDINGS_INGESTED = "findings_ingested"
ALL_STATES = STATES
MAX_LEDGER_HOSTS = 1000  # a ledger entry names at most this many hosts (plus the total)
MAX_PAGE, MAX_OFFSET = 500, 10_000_000
_FINGERPRINT_PREFIX = re.compile(r"[0-9a-f]{8,64}")
MAX_FILTER_CHARS = 256


def _read_batch(source: Path) -> bytes:
    try:
        if source.stat().st_size > MAX_BATCH_BYTES:
            raise FindingsError(f"{source}: batch larger than {MAX_BATCH_BYTES} bytes")
        return source.read_bytes()
    except FileNotFoundError as exc:
        raise FindingsError(f"{source}: file not found") from exc
    except OSError as exc:
        raise FindingsError(f"{source}: cannot read ({exc.strerror})") from exc


IMPORT_FORMATS = ("batch", "pingcastle", "locksmith")


def inventory_ad_domains(ctx: ServiceContext) -> frozenset[str]:
    """The AD domains the inventory names (posture_ad_domain): the only ones a report may speak for."""
    config = load_posture_config(ctx.home).config
    hosts = load_inventory(_absolute_sources(config), config.inventory.timeout_seconds, workdir=PLAYBOOK_DIR,
                           ansible_config=_managed_cfg(ctx))  # fmt: skip
    return frozenset(h.ad_domain.lower() for h in hosts if h.ad_domain)


def findings_import(
    ctx: ServiceContext,
    source: Path,
    actor: str,
    fmt: str = "batch",
    *,
    domain: str | None = None,
    complete: bool = False,
    observed_at: str | None = None,
) -> dict[str, Any]:
    """Ingest one file into the findings store and record it in the ledger: a posture batch, a
    PingCastle health-check XML, or a Locksmith CSV (both converted first, for a domain the
    inventory names). `domain`, `complete` and `observed_at` are Locksmith's: the forest the CSV
    covers, whether it was a full run (only then does it retire earlier Locksmith findings), and
    when it ran (the CSV holds no time)."""
    if fmt not in IMPORT_FORMATS:
        raise FindingsError(f"format: one of {', '.join(IMPORT_FORMATS)}")
    if fmt != "locksmith" and (domain is not None or complete or observed_at is not None):
        raise FindingsError("domain, complete and observed_at: only for the locksmith format")
    content = _read_batch(source)
    if fmt == "batch":
        _refuse_reserved_scanner(content, source)
    if fmt == "pingcastle":
        from src.posture.scanners import pingcastle

        content = pingcastle.to_batch(content, inventory_ad_domains(ctx))
    elif fmt == "locksmith":
        from src.posture.scanners import locksmith

        observed = locksmith.parse_observed(observed_at)
        content = locksmith.to_batch(
            content, inventory_ad_domains(ctx), domain=domain or "", complete=complete, observed=observed
        )
    return ingest_batch(ctx, content, str(source), actor)


# posture's own scanners and report converters (and every `posture-*`): only posture writes them;
# Trivy and Grype batches from elsewhere may be imported
RESERVED_SCANNERS = ("pingcastle", "locksmith", "bloodhound", "checksec", "hardeningkitty", "hardeningkitty-admin",
                     "kernel-hardening-checker", "lynis", "msrc", "nmap", "nmap-discovery", "nuclei", "nuclei-local", "openscap",
                     "systemd-analyze", "vuxml")  # fmt: skip


def _refuse_reserved_scanner(content: bytes, source: Path) -> None:
    """A batch file may not claim to come from posture's own scanners or its report converters:
    their findings are trusted further (AD guidance names objects from them)."""
    name = str(parse_batch(content, str(source)).scanner.name or "").lower()
    if name.startswith("posture-") or name in RESERVED_SCANNERS:
        raise FindingsError(f"scanner {name!r} is posture's own: import its reports with --format, not as a batch")


def ingest_batch(ctx: ServiceContext, content: bytes, source: str, actor: str, *, sync: bool = True) -> dict[str, Any]:
    """Ingest one batch (from a file, or from posture's own scanners) and record it in the ledger.

    A damaged ledger stops the import before the store changes. Re-importing the same batch
    changes nothing (and records it only if an earlier record was lost).
    """
    batch = parse_batch(content, source)
    tenant = load_posture_config(ctx.home).config.tenant
    digest = _sha256(content)
    hosts = sorted({c.host_id for c in batch.coverage})
    with locked_ledger(ctx.home.ledger_file) as ledger:
        entries = ledger.entries()
        result = FindingsStore(ctx.home.findings_db).ingest(tenant, batch, digest, ctx.now())
        row: dict[str, Any] = {
            "status": result["status"],
            "run_id": batch.run_id,
            "scanner": f"{batch.scanner.name} {batch.scanner.version}",
            "observed_at": ts(batch.observed_at),
            "coverage": len(batch.coverage),
            "complete_coverage": sum(1 for c in batch.coverage if c.complete),
            "batch_sha256": digest,
            "counts": result["counts"],
            "warning": None,
        }
        recorded = any(
            e.get("action") == FINDINGS_INGESTED and (e.get("detail") or {}).get("batch_sha256") == digest
            for e in entries
        )
        if result["status"] == "ingested" or not recorded:
            try:
                ledger.append(
                    actor=actor,
                    action=FINDINGS_INGESTED,
                    subject=batch.run_id,
                    detail={
                        "scanner": batch.scanner.name,
                        "scanner_version": batch.scanner.version,
                        "batch_sha256": digest,
                        "source": source,
                        "tenant": tenant,
                        "host_count": len(hosts),
                        "hosts": hosts[:MAX_LEDGER_HOSTS],
                        "counts": result["counts"],
                        **({"changed": result["changed"]} if any((result.get("changed") or {}).values()) else {}),
                        **({"recorded_late": True} if result["status"] != "ingested" else {}),
                    },
                )
            except (PostureError, OSError) as exc:
                row["warning"] = f"findings stored but the ledger entry could not be written: {exc}"
    return {**row, "store": _store_sync(ctx, actor) if sync else {"status": "deferred"}}


FINDINGS_EXPORTED = "findings_exported"
SYNC_RETRY_HINT = "stored locally; `crowdsentinel posture findings sync` retries"


def _store_sync(ctx: ServiceContext, actor: str, *, full: bool = False) -> dict[str, Any]:
    """Send changed findings to Elasticsearch when the store is enabled. Never raises: the local
    store already has the batch, and the next sync sends whatever this one could not."""
    config = load_posture_config(ctx.home).config
    store = config.stores.elasticsearch
    if not store.enabled:
        return {"status": "disabled"}
    try:
        from src.posture.enrich.risk import Enricher

        with Enricher(ctx.home, config, ctx.now()) as enricher:
            enrich = lambda document: enricher.enrich(document, for_store=True)  # noqa: E731
            result = sync_findings(ctx.home, store, config.tenant, ctx.now(), full=full, enrich=enrich)
        from src.posture.store.activity import sync_activity

        try:  # posture's own runs, for IR to tell them from an attacker's
            result = {**result, "activity": sync_activity(ctx.home, store, config.tenant)}
        except (PostureError, OSError) as exc:
            result = {**result, "activity": {"status": "failed", "errors": [str(exc)[:200]]}}
    except (PostureError, OSError) as exc:
        return {"status": "failed", "errors": [str(exc)], "hint": SYNC_RETRY_HINT}
    except Exception as exc:
        logger.exception("findings sync failed unexpectedly")
        return {"status": "failed", "errors": [f"unexpected {type(exc).__name__}"], "hint": SYNC_RETRY_HINT}
    if result["sent"]:
        try:
            append_entry(
                ctx.home.ledger_file,
                actor=actor,
                action=FINDINGS_EXPORTED,
                subject=result["stream"],
                detail={k: result[k] for k in ("stream", "cluster", "sent", "failed")},
            )
        except (PostureError, OSError) as exc:
            result = {**result, "errors": [*result["errors"], f"ledger entry not written: {exc}"]}
    return {**result, "hint": SYNC_RETRY_HINT} if result["status"] != "synced" else result


def findings_sync(ctx: ServiceContext, actor: str, *, full: bool = False) -> dict[str, Any]:
    """Send every finding Elasticsearch does not have yet (a retry after a failed import sync);
    `full` forgets what was sent and re-sends everything (a restored or emptied cluster)."""
    if not load_posture_config(ctx.home).config.stores.elasticsearch.enabled:
        raise ConfigError("the Elasticsearch store is disabled (posture.yaml stores.elasticsearch.enabled)")
    return _store_sync(ctx, actor, full=full)


def _bounded(value: str | None, what: str) -> str | None:
    if value is not None and (not value.strip() or len(value) > MAX_FILTER_CHARS):
        raise FindingsError(f"{what} filter must be 1-{MAX_FILTER_CHARS} characters")
    return value.strip() if value else None


def _known(values: tuple[str, ...], allowed: tuple[str, ...], what: str) -> tuple[str, ...]:
    unknown = sorted(set(values) - set(allowed))
    if unknown:
        raise FindingsError(f"unknown {what} {', '.join(unknown)} (known: {', '.join(allowed)})")
    return values


def make_filters(  # noqa: PLR0913 - keyword-only: one parameter per Filters field (the CLI and MCP filters)
    *,
    hosts: tuple[str, ...] = (),
    layers: tuple[str, ...] = (),
    states: tuple[str, ...] | None = None,
    severities: tuple[str, ...] = (),
    issue: str | None = None,
    scanner: str | None = None,
    package: str | None = None,
    conflict_only: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> Filters:
    """Validated query filters shared by the CLI and MCP. `states=None` = the active states."""
    return Filters(
        hosts=tuple(h for h in (_bounded(h, "host") for h in hosts) if h),
        layers=_known(layers, LAYERS, "layer"),
        states=_known(states, STATES, "state") if states is not None else Filters().states,
        severities=_known(severities, SEVERITIES, "severity"),
        issue=_bounded(issue, "issue"),
        scanner=_bounded(scanner, "scanner"),
        package=_bounded(package, "package"),
        conflict_only=conflict_only,
        limit=max(1, min(int(limit), MAX_PAGE)),
        offset=max(0, min(int(offset), MAX_OFFSET)),
    )


def findings_query(ctx: ServiceContext, filters: Filters, wanted: Any = None) -> dict[str, Any]:
    """Findings for this tenant, most severe first, paginated, each with its risk (KEV, EPSS,
    SSVC, due date); `wanted`: RiskFilters (src/posture/enrich/views.py). Read-only."""
    from src.posture.enrich import views

    config = load_posture_config(ctx.home).config
    tenant = config.tenant
    wanted = wanted or views.RiskFilters()
    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        empty: dict[str, dict[str, int]] = {"by_state": {}, "by_severity": {}}
        result = {
            "total": 0,
            "offset": filters.offset,
            "limit": filters.limit,
            "returned": 0,
            "counts": empty,
            "findings": [],
        }
    else:
        result = views.query(ctx.home, config, filters, wanted, ctx.now())
    return {"tenant": tenant, "filters": {**_filters_dict(filters), **wanted.to_dict()}, **result}


def _filters_dict(filters: Filters) -> dict[str, Any]:
    return {
        "hosts": list(filters.hosts),
        "layers": list(filters.layers),
        "states": list(filters.states),
        "severities": list(filters.severities),
        "issue": filters.issue,
        "scanner": filters.scanner,
        "package": filters.package,
        "conflict_only": filters.conflict_only,
    }


def findings_show(ctx: ServiceContext, fingerprint_prefix: str) -> dict[str, Any]:
    prefix = (fingerprint_prefix or "").strip().lower()
    if not _FINGERPRINT_PREFIX.fullmatch(prefix):
        raise FindingsError("give a fingerprint or at least its first 8 hex characters")
    store = FindingsStore(ctx.home.findings_db)
    if not store.exists():
        raise FindingsError("no findings imported yet")
    from src.posture.enrich import views

    config = load_posture_config(ctx.home).config
    return views.show(ctx.home, config, store.get(config.tenant, prefix), ctx.now())


def finding_with_fix(ctx: ServiceContext, fingerprint_prefix: str) -> dict[str, Any]:
    """`findings show`: the finding and its fix (src/posture/remediation/guidance.py)."""
    from src.posture.remediation.guidance import advise

    finding = findings_show(ctx, fingerprint_prefix)
    fix = advise(finding)
    return {**finding, "remediation": {k: fix[k] for k in ("change", "commands", "plan", "why_by_hand")}}

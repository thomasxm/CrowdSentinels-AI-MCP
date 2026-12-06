"""Readiness checks (`posture_doctor`). Later phases add checks for their components."""

from __future__ import annotations

import hashlib
import importlib.metadata
import importlib.util
import os
import shutil
import sqlite3
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from src.posture.config.loader import load_posture_config, parse_scope, read_limited
from src.posture.errors import ConfigError, FindingsError, HoldsError, LedgerError, StoreError, ToolStoreError
from src.posture.executors import collections as executor_collections
from src.posture.executors.collections import WINDOWS_COLLECTION
from src.posture.findings.store import FindingsStore
from src.posture.generations import GenerationError, active_lockfile, list_generations, pins_honoured, read_pin
from src.posture.holds import load_ir_holds
from src.posture.inventory.ansible_source import find_ansible_inventory
from src.posture.ledger import read_entries, recorded_scope_sha, verify_ledger
from src.posture.scope import ScopeGuard, ScopeStatus
from src.posture.store.client import EsClient, read_api_key
from src.posture.store.probe import asset_states, check_cluster, writer_privileges
from src.posture.toolstore.galaxy import ansible_env, collection_problem
from src.posture.toolstore.lockfile import Lockfile
from src.posture.toolstore.store import ToolStore

if TYPE_CHECKING:
    from src.posture.service import ServiceContext

OK, WARN, FAIL = "ok", "warn", "fail"
MIN_PYTHON = (3, 11)  # controller floor of the ansible-core range in the posture extra
SYSTEM_PIN_ADVICE = (
    "it is ignored (the root-owned package is the trust root); `crowdsentinel-posture-admin setup` removes it"
)
EXTRA_HINT = "pip install 'crowdsentinel-mcp-server[posture]'"


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


def _python(_ctx: ServiceContext) -> Check:
    version = ".".join(str(part) for part in sys.version_info[:3])
    if sys.version_info[:2] < MIN_PYTHON:
        return Check("python", FAIL, f"Python {version}: posture needs >= {MIN_PYTHON[0]}.{MIN_PYTHON[1]}")
    return Check("python", OK, f"Python {version}")


def _posture_extra(_ctx: ServiceContext) -> Check:
    missing = [name for name in ("yaml", "ansible_runner") if importlib.util.find_spec(name) is None]
    if missing:
        return Check("posture_extra", FAIL, f"missing {', '.join(missing)}: {EXTRA_HINT}")
    return Check("posture_extra", OK, f"ansible-runner {importlib.metadata.version('ansible-runner')}")


def _ansible_core(_ctx: ServiceContext) -> Check:
    try:
        return Check("ansible_core", OK, f"ansible-core {importlib.metadata.version('ansible-core')}")
    except importlib.metadata.PackageNotFoundError:
        return Check("ansible_core", FAIL, f"ansible-core not installed: {EXTRA_HINT}")


def _ansible_inventory(_ctx: ServiceContext) -> Check:
    binary = find_ansible_inventory()
    return Check("ansible_inventory", OK, binary) if binary else Check("ansible_inventory", FAIL, "not found")


def _home(ctx: ServiceContext) -> Check:
    root = ctx.home.root
    if not root.exists():
        return Check("home", WARN, f"{root} does not exist yet (created by `posture scope import` or setup)")
    mode = stat.S_IMODE(root.stat().st_mode)
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        return Check("home", FAIL, f"{root} is group/world-writable ({oct(mode)}): chmod 700 it")
    return Check("home", OK, f"{root} ({oct(mode)})")


def _posture_config(ctx: ServiceContext) -> Check:
    try:
        loaded = load_posture_config(ctx.home)
    except ConfigError as exc:
        return Check("posture_config", FAIL, str(exc))
    if loaded.source == "defaults":
        return Check("posture_config", WARN, f"{loaded.path} absent: built-in defaults in effect")
    return Check("posture_config", OK, f"{loaded.path} valid (tenant {loaded.config.tenant})")


def _scope(ctx: ServiceContext) -> Check:
    path = ctx.home.scope_file
    if not path.exists():
        return Check(
            "scope",
            FAIL,
            f"scope missing ({path}): every target is refused; import one with `crowdsentinel posture scope import <file>`",
        )
    try:
        content = read_limited(path)
        scope = parse_scope(content, path)
    except ConfigError as exc:
        return Check("scope", FAIL, f"scope invalid: {exc}")
    status = ScopeGuard(scope, now=ctx.now).status()
    if status is ScopeStatus.EXPIRED:
        return Check("scope", FAIL, f"scope expired at {scope.valid_until.isoformat()}: every target is refused")
    try:
        recorded = recorded_scope_sha(read_entries(ctx.home.ledger_file))
    except (LedgerError, OSError):
        return Check("scope", FAIL, "cannot confirm the scope was recorded: ledger unreadable or damaged (see ledger)")
    if recorded != hashlib.sha256(content).hexdigest():
        return Check(
            "scope", FAIL, f"{path} is not the scope recorded in the ledger (edited outside `posture scope import`?)"
        )
    if status is ScopeStatus.NOT_YET_VALID:
        return Check("scope", WARN, f"scope starts {scope.valid_from.isoformat()}: targets refused until then")
    return Check("scope", OK, f"active until {scope.valid_until.isoformat()}, authorised by {scope.authorised_by}")


def _inventory_sources(ctx: ServiceContext) -> Check:
    try:
        sources = load_posture_config(ctx.home).config.inventory.sources
    except ConfigError:
        return Check("inventory_sources", FAIL, "posture.yaml invalid (see posture_config)")
    if not sources:
        return Check("inventory_sources", WARN, "none configured (posture.yaml: inventory.sources)")
    missing = [source for source in sources if not Path(source).expanduser().exists()]
    if missing:
        return Check("inventory_sources", FAIL, f"not found: {', '.join(missing)}")
    return Check("inventory_sources", OK, f"{len(sources)} source(s)")


def _ledger(ctx: ServiceContext) -> Check:
    result = verify_ledger(ctx.home.ledger_file)
    if not result.ok:
        return Check("ledger", FAIL, f"{ctx.home.ledger_file}: {result.error}")
    return Check("ledger", OK, f"{result.entries} entr{'y' if result.entries == 1 else 'ies'}, hash chain intact")


def _ir_holds(ctx: ServiceContext) -> Check:
    try:
        loaded = load_ir_holds(load_posture_config(ctx.home).config)
    except ConfigError:
        return Check("ir_holds", FAIL, "posture.yaml invalid (see posture_config)")
    except HoldsError as exc:
        return Check("ir_holds", FAIL, f"{exc}: host selection is refused until this is fixed")
    if loaded.path is None:
        from src.posture.setup.steps.config import IR_HOLDS_FILE

        return Check(
            "ir_holds",
            WARN,
            "not configured (posture.yaml ir_bridge.holds_file): hosts IR is investigating are only protected "
            f"if the inventory marks them under_investigation. CrowdSentinel's IR side writes its holds to "
            f"{IR_HOLDS_FILE} (place_ir_hold, `crowdsentinel handoff hold`): add `ir_bridge: {{holds_file: "
            f"{IR_HOLDS_FILE}}}` to posture.yaml",
        )
    if not loaded.present:
        return Check(
            "ir_holds",
            WARN,
            f"{loaded.path} does not exist: treated as no holds. If IR should have written it, check the path "
            "(set ir_bridge.holds_required to make a missing file an error)",
        )
    active = len(loaded.active(ctx.now()))
    return Check("ir_holds", OK, f"{loaded.path}: {active} active hold(s), {len(loaded.holds) - active} released")


def _findings_store(ctx: ServiceContext) -> Check:
    path = ctx.home.findings_db
    store = FindingsStore(path)
    if not store.exists():
        return Check("findings_store", OK, f"{path}: empty (created by the first `posture findings import` or scan)")
    mode = stat.S_IMODE(path.lstat().st_mode)
    if path.is_symlink() or mode & (stat.S_IRWXG | stat.S_IRWXO):
        return Check("findings_store", FAIL, f"{path} must be a private file (0600, not a symlink); it is {oct(mode)}")
    try:
        stats = store.stats()
    except (FindingsError, sqlite3.Error, OSError) as exc:
        return Check("findings_store", FAIL, f"{path}: {exc}")
    if stats["integrity"] != "ok":
        return Check("findings_store", FAIL, f"{path}: integrity check failed ({stats['integrity']})")
    return Check(
        "findings_store",
        OK,
        f"{stats['findings']} finding(s), {stats['active']} active, from {stats['batches']} batch(es)",
    )


def _upstreams(ctx: ServiceContext) -> Check:
    from src.posture.upstreams import status

    try:
        rows = status(ctx)
    except (ConfigError, OSError):
        return Check("upstreams", WARN, "unknown: posture.yaml invalid")
    if not rows:
        return Check("upstreams", OK, "none configured (no upstream MCP server is reachable through posture)")
    parts = [f"{r['name']} ({r['preset']}, {r['mode']}{'' if r['ready'] else ', NOT INSTALLED'}): "
             f"{', '.join(r['allowed']) or 'nothing allowed'}" for r in rows]  # fmt: skip
    return Check("upstreams", OK if all(r["ready"] for r in rows) else WARN, "; ".join(parts))


def _segments(ctx: ServiceContext) -> Check:
    from src.posture import segments

    try:
        rows = segments.status(ctx)["segments"]
    except (ConfigError, OSError):
        return Check("segments", WARN, "unknown: posture.yaml invalid")
    if not rows:
        return Check("segments", OK, "none configured (every host is reached directly)")
    parts = [f"{r['name']} ({'via ' + r['jump'] if r['jump'] else 'direct'}"
             f"{': ' + '; '.join(r['problems']) if r['problems'] else ''})" for r in rows]  # fmt: skip
    return Check("segments", WARN if any(r["problems"] for r in rows) else OK, "; ".join(parts))


def _remediation(ctx: ServiceContext) -> Check:
    try:
        policy = load_posture_config(ctx.home).config.remediation
    except ConfigError:
        return Check("remediation", WARN, "unknown: posture.yaml invalid")
    if not policy.enabled:
        return Check("remediation", OK, "disabled: no plan can be made or applied")
    if policy.max_fail_percentage is None:
        return Check("remediation", WARN, "enabled, but max_fail_percentage is not set: plans are refused")
    return Check(
        "remediation",
        OK,
        f"enabled: plans via `posture remediate plan`, approval by a human on the CLI "
        f"(max_fail_percentage {policy.max_fail_percentage}, plans live {policy.plan_ttl_hours} h)",
    )


def _windows_transport(_ctx: ServiceContext) -> Check:
    if importlib.util.find_spec("pypsrp") is None:
        return Check("windows_transport", WARN, f"pypsrp missing: Windows over PSRP is not run ({EXTRA_HINT})")
    if importlib.util.find_spec("gssapi") is None and importlib.util.find_spec("krb5") is None:
        return Check(
            "windows_transport",
            WARN,
            "pypsrp without Kerberos: domain-joined Windows needs "
            "pip install 'crowdsentinel-mcp-server[posture-kerberos]' (system Kerberos headers required)",
        )
    return Check("windows_transport", OK, "pypsrp with Kerberos support")


def _known_hosts(ctx: ServiceContext) -> Check:
    path = ctx.home.known_hosts
    if not path.is_file():
        return Check(
            "known_hosts",
            WARN,
            f"{path} missing: SSH targets fail host verification unless /etc/ssh/ssh_known_hosts knows them "
            "(add host keys or an @cert-authority line; posture never accepts unknown keys)",
        )
    lines = [line.strip() for line in path.read_text(errors="replace").splitlines()]
    entries = [line for line in lines if line and not line.startswith("#")]
    authorities = sum(1 for line in entries if line.startswith("@cert-authority"))
    return Check("known_hosts", OK, f"{len(entries) - authorities} host key(s), {authorities} host CA line(s)")


def _lock(ctx: ServiceContext) -> Lockfile:
    """The lockfile in force: injected (tests), a rollback's pinned generation, or the release's."""
    return ctx.lock or active_lockfile(ctx.home)


def _generation(ctx: ServiceContext) -> Check:
    if not pins_honoured():
        try:
            planted = read_pin(ctx.home) is not None
        except GenerationError:
            planted = True
        if planted:
            return Check("generation", FAIL, f"a rollback pin is in the system-mode home: {SYSTEM_PIN_ADVICE}")
        return Check("generation", OK, "system mode: tools and collections follow the installed release")
    try:
        pin = read_pin(ctx.home)
        if pin is not None:
            active_lockfile(ctx.home)  # re-checks the pinned lockfile copy against its digest
        generations = list_generations(ctx.home)
    except GenerationError as exc:
        return Check("generation", FAIL, f"{exc} (`crowdsentinel posture setup --upgrade` clears a pin)")
    if pin is not None:
        when = pin.pinned_at.strftime("%Y-%m-%d %H:%M UTC")
        return Check(
            "generation",
            WARN,
            f"rolled back: tools and collections come from generation {pin.generation} (pinned by {pin.actor} "
            f"at {when}), not this release; `crowdsentinel posture setup --upgrade` returns to it",
        )
    if not generations:
        return Check("generation", OK, "no generation recorded yet (setup records one)")
    return Check(
        "generation",
        OK,
        f"this release's lockfile; {len(generations)} generation(s), newest {generations[-1].generation}",
    )


def _ansible_collections(ctx: ServiceContext) -> Check:
    """Pinned collections are verified file by file (the same probe setup uses)."""
    try:
        pinned = _lock(ctx).collections
    except (ConfigError, GenerationError) as exc:
        return Check("ansible_collections", FAIL, str(exc))
    managed_cfg = ctx.home.ansible_config if ctx.home.ansible_config.is_file() else None
    verified, problems, unpinned = [], [], []
    for name, collection in sorted(pinned.items()):
        problem = collection_problem(ctx.home, name, collection)
        if problem is None:
            verified.append(f"{name} {collection.version}")
        elif problem != "not installed":
            problems.append(f"{name}: {problem}")
        elif name in executor_collections.installed_collections(
            ansible_config=managed_cfg, overrides=ansible_env(ctx.home)
        ):
            unpinned.append(name)
        else:
            problems.append(f"{name}: not installed")
    if any("not installed" not in p for p in problems):
        return Check(
            "ansible_collections", FAIL, "; ".join(problems) + " (`crowdsentinel posture setup` reinstalls it)"
        )
    if problems or unpinned:
        notes = problems + [f"{name}: an unpinned copy is in use" for name in unpinned]
        return Check(
            "ansible_collections",
            WARN,
            "; ".join(notes) + f" ({WINDOWS_COLLECTION} is needed for Windows; "
            "`crowdsentinel posture setup` installs the pinned version)",
        )
    return Check("ansible_collections", OK, f"{', '.join(verified)}: pinned, every file verified")


def _tool_store(ctx: ServiceContext) -> Check:
    try:
        store = ToolStore(ctx.home, _lock(ctx), load_posture_config(ctx.home).config.tool_store)
        statuses = store.status()
    except (ConfigError, GenerationError, ToolStoreError, OSError) as exc:
        return Check("tool_store", FAIL, str(exc))
    bad = [s for s in statuses if s.state in {"tampered", "untrusted", "error"}]
    if bad:
        advice = {
            "tampered": "quarantined and replaced by `posture tools install`",
            "untrusted": "make the store private to the posture user (owner only, no symlinks)",
            "error": "check file permissions",
        }
        details = "; ".join(f"{s.tool_id}: {s.state} ({s.detail}); {advice[s.state]}" for s in bad)
        return Check("tool_store", FAIL, details)
    missing = [s.tool_id for s in statuses if s.state == "missing"]
    if missing:
        return Check("tool_store", WARN, f"not installed: {', '.join(missing)} (`crowdsentinel posture tools install`)")
    return Check("tool_store", OK, f"{len(statuses)} pinned tool(s) installed and verified")


def _elasticsearch(ctx: ServiceContext) -> Check:
    try:
        loaded = load_posture_config(ctx.home).config
        store, tenant = loaded.stores.elasticsearch, loaded.tenant
    except ConfigError as exc:
        return Check("elasticsearch", FAIL, str(exc))
    if not store.enabled:
        return Check("elasticsearch", OK, "disabled: findings stay in the local store")
    try:
        client = EsClient.from_config(store, read_api_key(store.api_key_file or ""))
        cluster = check_cluster(client)
        stale = [s.asset.name for s in asset_states(store, client, roles=False, tenant=tenant) if not s.current]
        missing = writer_privileges(store, client, tenant)
    except StoreError as exc:
        return Check("elasticsearch", FAIL, str(exc))
    if stale:
        return Check(
            "elasticsearch", FAIL, f"not at posture's version: {', '.join(stale)} (`crowdsentinel posture setup`)"
        )
    if missing:
        return Check(
            "elasticsearch", FAIL, f"the writer key lacks {', '.join(missing)} on {store.index_prefix}-findings-*"
        )
    return Check("elasticsearch", OK, f"Elasticsearch {cluster}: templates and ILM current, writer key can write")


def _service(ctx: ServiceContext) -> Check:
    try:
        service = load_posture_config(ctx.home).config.service
    except ConfigError as exc:
        return Check("service", FAIL, str(exc))
    if service.transport == "stdio":
        return Check("service", OK, "stdio: MCP clients start the server; no network listener")
    from src.posture.auth import AuthError, verification_key

    try:
        verification_key(ctx.home, service.auth)
    except AuthError as exc:
        return Check("service", FAIL, f"{exc}: the HTTP server refuses to start without it")
    for name in (service.tls_cert_file, service.tls_key_file):
        if name and not os.access(Path(name).expanduser(), os.R_OK):
            return Check("service", FAIL, f"{name} is not readable by the posture user")
    hidden = service.hidden_from_system_sandbox()
    if hidden and not pins_honoured():
        return Check(
            "service",
            FAIL,
            f"the system service's sandbox hides {', '.join(hidden)}: move them under /etc/crowdsentinel",
        )
    key = Path(service.tls_key_file).expanduser() if service.tls_key_file else None
    if key is not None and key.stat().st_mode & 0o077:
        return Check("service", WARN, f"{key} is readable by others: chmod 600 it")
    scheme = "https" if service.tls else "http"
    issuer = "local signing key (`posture token create`)" if service.auth.local_issuer else "identity provider"
    return Check(
        "service", OK, f"{scheme}://{service.host}:{service.port}{service.path}, RS256 tokens from the {issuer}"
    )


def _vulnerability_data(ctx: ServiceContext) -> Check:
    from src.posture.data.vulndb import VulnDb
    from src.posture.setup.engine import run_command

    try:
        config = load_posture_config(ctx.home).config
        lock = _lock(ctx)
        if not {"trivy", "grype"} <= set(lock.tools):
            return Check("vulnerability_data", OK, "no CVE scanners in the lockfile")
        statuses = VulnDb(ctx.home, config.data_sources, lock, config.tool_store).status(run_command)
    except (ConfigError, GenerationError) as exc:
        return Check("vulnerability_data", FAIL, str(exc))
    now = ctx.now()
    missing = [s.tool for s in statuses if s.built is None]
    stale = [s.tool for s in statuses if s.built is not None and not s.fresh(now)]
    if stale:
        return Check(
            "vulnerability_data",
            FAIL,
            f"stale: {', '.join(stale)}; scans refuse it (`crowdsentinel posture data refresh`)",
        )
    if missing:
        return Check(
            "vulnerability_data",
            WARN,
            f"not downloaded: {', '.join(missing)}; scans refuse until `crowdsentinel posture data refresh`",
        )
    ages = ", ".join(f"{s.tool} {(now - s.built).total_seconds() / 3600:.1f}h" for s in statuses if s.built)
    return Check("vulnerability_data", OK, f"fresh ({ages})")


def _prioritisation_feeds(ctx: ServiceContext) -> Check:
    from src.posture.enrich.feeds import Feeds

    try:
        config = load_posture_config(ctx.home).config
    except ConfigError as exc:
        return Check("prioritisation_feeds", FAIL, str(exc))
    now = ctx.now()
    feeds = Feeds(ctx.home, config.data_sources.feeds)
    wanted = feeds.default_feeds()  # msrc is opt-in (Windows hosts only)
    statuses = [s for s in feeds.status() if s.feed in wanted]
    problems = [f"{s.feed} {s.to_dict(now)['detail'] or 'stale'}" for s in statuses if not s.fresh(now)]
    if problems:
        hint = ("findings lack KEV/EPSS/SSVC/due dates/EOL status, and Windows hosts their OS vulnerabilities, "
                "from them (`crowdsentinel posture data refresh --only feeds`)")  # fmt: skip
        return Check("prioritisation_feeds", WARN, f"{'; '.join(problems)}: {hint}")
    ages = ", ".join(f"{s.feed} {(now - s.built).total_seconds() / 3600:.0f}h" for s in statuses if s.built)
    return Check("prioritisation_feeds", OK, f"fresh ({ages})")


def _execution_environment(ctx: ServiceContext) -> Check:
    from src.posture import ee
    from src.posture.setup.engine import run_command

    name = "execution_environment"
    try:
        config = load_posture_config(ctx.home).config.executor.ansible_runner.ee
        choice = ee.resolve(config, shutil.which)
        recorded = ee.builds(read_entries(ctx.home.ledger_file)) if ctx.home.ledger_file.exists() else []
        if not choice.enabled:
            if config.mode == "auto" and recorded:
                return Check(name, FAIL, "podman is gone but runs used the execution environment here: runs refuse")
            return Check(name, OK if config.mode == "off" else WARN, choice.reason)
        if choice.runtime is None:
            return Check(name, FAIL, "ee.mode is on, but no container runtime is installed")
        target = ee.expected(_lock(ctx))
        env = ee.runtime_env(choice.runtime, ctx.home, run_command)
        check = ee.verify_image(run_command, choice.runtime, target.reference, target.digest, recorded, env)
    except (ConfigError, GenerationError, LedgerError) as exc:
        return Check(name, FAIL, str(exc))
    if check.state == "missing":  # like a tool not installed yet: runs refuse until setup builds it
        return Check(name, WARN, f"{check.detail} yet (`crowdsentinel posture setup`)")
    if check.state != "ok":
        return Check(name, FAIL, f"{check.detail}: rebuild it with `crowdsentinel posture setup`")
    if Path(choice.runtime).name == "docker":
        return Check(
            name,
            WARN,
            f"playbooks run in {check.detail} with docker, whose access is root-equivalent; prefer rootless podman",
        )
    return Check(name, OK, f"playbooks run in {check.detail} ({choice.reason})")


CHECKS: tuple[Callable[[ServiceContext], Check], ...] = (
    _python,
    _posture_extra,
    _ansible_core,
    _ansible_inventory,
    _ansible_collections,
    _execution_environment,
    _windows_transport,
    _home,
    _posture_config,
    _scope,
    _ir_holds,
    _inventory_sources,
    _known_hosts,
    _segments,
    _tool_store,
    _vulnerability_data,
    _prioritisation_feeds,
    _generation,
    _findings_store,
    _elasticsearch,
    _service,
    _ledger,
    _remediation,
    _upstreams,
)


def run_doctor(ctx: ServiceContext) -> dict[str, Any]:
    checks = tuple(check(ctx) for check in CHECKS)
    summary = {level: sum(1 for c in checks if c.status == level) for level in (OK, WARN, FAIL)}
    return {
        "ready": summary[FAIL] == 0,
        "home": str(ctx.home.root),
        "summary": summary,
        "checks": [check.to_dict() for check in checks],
    }

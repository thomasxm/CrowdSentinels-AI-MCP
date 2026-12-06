"""`posture remediate plan`: from findings to a stored, hash-pinned package plan.

1. Hosts: the selector's in-scope, runnable POSIX hosts (scope, IR holds and identity checks as
   for a scan), that have a patch identity (`posture_patch_user`, `posture_patch_private_key_file`).
2. Packages: those of the host's active OS-package findings that have a fix (`fix.state` fixed),
   optionally narrowed (KEV, SSVC decision, due date, severity, fingerprints). Targeted mode only:
   nothing else is upgraded except what the package manager needs for them.
3. Check mode (remediate_check.yml, patch identity): metadata refresh, then the exact transaction
   simulated per host, plus pre-checks (root via sudo, reboot pending, free disk, package database).
4. The plan: per host the exact package versions to install (`name=version` / `name-version.arch`),
   the transaction, the findings it addresses and why a host is not ready; stored once with its
   SHA-256 (src/posture/remediation/plans.py) for a human to approve outside the LLM.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from src.posture import scanning
from src.posture.config.loader import load_posture_config
from src.posture.findings.store import ACTIVE_STATES, Filters
from src.posture.inventory.models import Host
from src.posture.remediation import plans, transactions
from src.posture.service import PostureError, ServiceContext, _recorded_run, _sha256, findings_query, read_limited

PLAYBOOK = "remediate_check.yml"
CHECK_TIMEOUT = 480  # per task, under the run's idle timeout
MIN_FREE_MB = 512  # on / and /var, for downloads and unpacking
MAX_INSTALLS = 25  # new packages a targeted plan may pull in (dependencies)
MAX_CHANGES = 500
APT_NEEDS_BINDINGS = "python3-apt must be installed"  # the apt module's check-mode refusal
DNF_CHECK_MODE = ("Check mode: No changes made, but would have if not in check mode", "Nothing to do")
REBOOT_PACKAGES = re.compile(r"(kernel|linux-image|linux-modules|glibc|libc6|systemd|dbus|openssl-libs|libssl)")
SEVERITIES = ("critical", "high", "medium", "low", "unknown")


@dataclass(frozen=True)
class Criteria:
    """Which findings a plan addresses (empty = all with a fix)."""

    kev_only: bool = False
    decisions: tuple[str, ...] = ()
    due_within_days: int | None = None
    severities: tuple[str, ...] = ()
    fingerprints: tuple[str, ...] = ()  # full or at least 12-character prefixes

    def __post_init__(self) -> None:
        bad = [f for f in self.fingerprints if not re.fullmatch(r"[0-9a-f]{12,64}", f)]
        if bad:
            raise PostureError(f"fingerprints: full or at least 12 hex characters, not {bad[0]!r}")
        unknown = [s for s in self.severities if s not in SEVERITIES]
        if unknown:
            raise PostureError(f"severities: {', '.join(SEVERITIES)}, not {unknown[0]!r}")
        if self.due_within_days is not None and self.due_within_days < 0:
            raise PostureError("due_within_days: 0 or more")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kev_only": self.kev_only,
            "decisions": list(self.decisions),
            "due_within_days": self.due_within_days,
            "severities": list(self.severities),
            "fingerprints": list(self.fingerprints),
        }


def require_policy(config: Any) -> None:
    policy = config.remediation
    if not policy.enabled:
        raise PostureError("remediation is disabled (posture.yaml remediation.enabled)")
    if policy.max_fail_percentage is None:
        raise PostureError("remediation.max_fail_percentage is not set: the org must choose it")


def _wanted_fingerprint(fingerprint: str, criteria: Criteria) -> bool:
    return not criteria.fingerprints or any(fingerprint.startswith(p) for p in criteria.fingerprints)


def _fixable(ctx: ServiceContext, hosts: tuple[Host, ...], criteria: Criteria) -> dict[str, dict[str, Any]]:
    """{host_id: {packages, findings}} from the active OS-package findings that have a fix."""
    from src.posture.enrich.views import risk_filters

    wanted = risk_filters(criteria.kev_only, criteria.decisions, criteria.due_within_days)
    by_id = {h.host_id.lower(): h for h in hosts}
    found: dict[str, dict[str, Any]] = {}
    offset = 0
    while by_id:
        filters = Filters(
            hosts=tuple(by_id), layers=("os_packages",), states=ACTIVE_STATES,
            severities=criteria.severities, limit=500, offset=offset,
        )  # fmt: skip
        page = findings_query(ctx, filters, wanted)
        for finding in page["findings"]:
            fix, package = (finding.get("posture") or {}).get("fix") or {}, finding.get("package") or {}
            name, fingerprint = str(package.get("name") or ""), finding["posture"]["fingerprint"]
            host_id = str((finding.get("host") or {}).get("id") or "").lower()
            usable = fix.get("available") and fix.get("state") == "fixed" and transactions.NAME.fullmatch(name)
            if usable and host_id in by_id and _wanted_fingerprint(fingerprint, criteria):
                entry = found.setdefault(host_id, {"packages": set(), "findings": [], "by_package": {}})
                entry["packages"].add(name)
                entry["findings"].append(fingerprint)
                entry["by_package"].setdefault(name, []).append(fingerprint)
        offset += page["returned"]
        if not page["returned"] or offset >= page["total"]:
            break
    return {
        k: {"packages": sorted(v["packages"]), "findings": sorted(v["findings"]),
            "by_package": {p: sorted(f) for p, f in sorted(v["by_package"].items())}}
        for k, v in found.items()
    }  # fmt: skip


def _free_mb(df_stdout: str) -> list[tuple[str, int]]:
    """`df -P -k / /var` -> [(mount point, free MB)], one per path asked about."""
    free = []
    for line in df_stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 6 and parts[3].isdigit():
            free.append((parts[5], int(parts[3]) // 1024))
    return free


def _transaction(outputs: dict[str, Any], pkg_mgr: str) -> tuple[transactions.Transaction | None, str | None]:
    simulated = outputs.get("simulate_apt" if pkg_mgr == "apt" else "simulate_dnf")
    if not simulated:
        return None, f"package manager {pkg_mgr!r} is not supported (apt, dnf)"
    failed = (None, "the simulation failed (package names unknown to the repositories, or a broken database)")
    if simulated.get("failed") or (simulated.get("rc") not in (None, 0)):
        return failed
    if pkg_mgr == "apt" and str(simulated.get("msg") or "").startswith(APT_NEEDS_BINDINGS):
        # a fixed reason: the module's message is host output and is not echoed
        return None, "python3-apt is not installed on the host (Ansible's apt module needs it to simulate)"
    if pkg_mgr == "apt":
        stdout = str(simulated.get("stdout") or "")
        return (transactions.parse_apt(stdout), None) if transactions.APT_SUMMARY.search(stdout) else failed
    if not str(simulated.get("msg") or "").startswith(DNF_CHECK_MODE):
        return failed
    return transactions.parse_dnf(list(simulated.get("lines") or [])), None


def _held_packages(outputs: dict[str, Any], pkg_mgr: str) -> list[str]:
    """Packages the host refuses to upgrade: dpkg hold, apt pin-priority < 1000, dnf versionlock."""
    key = "apt_held" if pkg_mgr == "apt" else "dnf_held" if pkg_mgr in ("dnf", "dnf5", "yum") else None
    raw = str((outputs.get(key) or {}).get("stdout") or "") if key else ""
    return sorted({line.strip() for line in raw.splitlines() if line.strip()})


def _prechecks(outputs: dict[str, Any], pkg_mgr: str) -> tuple[list[str], list[str], dict[str, Any]]:
    """(reasons the host is refused, notes, facts)."""
    refused, notes = [], []
    if str((outputs.get("become") or {}).get("stdout") or "").strip() != "0":
        refused.append("the patch identity could not become root with `sudo -n` (NOPASSWD sudo needed)")
    refresh = outputs.get("refresh")
    if refresh and refresh.get("rc") not in (0, None):
        notes.append(f"package metadata refresh failed (rc {refresh.get('rc')}): simulated against cached metadata")
    health = outputs.get("health") or {}
    if health.get("rc") != 0 or (pkg_mgr == "apt" and str(health.get("stdout") or "").strip()):
        refused.append("the package database is not healthy (`dpkg --audit` / `rpm -q rpm`): fix it first")
    free = _free_mb(str((outputs.get("disk") or {}).get("stdout") or ""))
    low = [f"{mount} {mb} MB" for mount, mb in free if mb < MIN_FREE_MB]
    if len(free) != 2:
        refused.append("free disk space on / and /var could not be read")
    elif low:
        refused.append(f"less than {MIN_FREE_MB} MB free: {', '.join(low)}")
    pending = str((outputs.get("reboot_file") or {}).get("msg")) == "True" or (
        (outputs.get("needs_restarting") or {}).get("rc") == 1
    )
    return refused, notes, {"disk_free_mb": free, "reboot_pending": pending}


def _size_problems(transaction: transactions.Transaction) -> list[str]:
    """A targeted plan that pulls in many new packages is not targeted: a person must look."""
    problems = []
    if len(transaction.installs) > MAX_INSTALLS:
        problems.append(f"the transaction installs {len(transaction.installs)} new packages (over {MAX_INSTALLS})")
    if len(transaction.upgrades) + len(transaction.installs) > MAX_CHANGES:
        problems.append(f"the transaction changes over {MAX_CHANGES} packages")
    return problems


def _apply_specs(pkg_mgr: str, transaction: transactions.Transaction) -> list[str]:
    changes = transaction.upgrades + transaction.installs
    if pkg_mgr == "apt":
        return sorted(f"{c.name}:{c.arch}={c.new}" if c.arch != "all" else f"{c.name}={c.new}" for c in changes)
    return sorted(f"{c.name}-{c.new}.{c.arch}" for c in changes)


def _host_entry(host: Host, outputs: dict[str, Any], wanted: dict[str, Any]) -> dict[str, Any]:
    reported = str((outputs.get("facts") or {}).get("msg") or "- - -").split(" ") + ["-"] * 3
    pkg_mgr, distribution, version = (re.sub(r"[^A-Za-z0-9._+-]", "", part)[:32] or "-" for part in reported[:3])
    entry: dict[str, Any] = {
        "name": host.name, "host_id": host.host_id, "connect_target": host.connect_target, "ring": host.ring,
        "pkg_mgr": pkg_mgr, "os": f"{distribution} {version}", "requested": wanted["packages"],
        "findings": wanted["findings"],
    }  # fmt: skip
    refused, notes, facts = _prechecks(outputs, pkg_mgr)
    held = _held_packages(outputs, pkg_mgr)
    held_requested = sorted(p for p in wanted["packages"] if p in held)
    if held_requested:
        notes.append(
            f"held on the host (apt-mark / pin-priority / versionlock), left alone: {', '.join(held_requested)}"
        )
    entry["held"] = held_requested
    # a request where every package is held leaves nothing for the simulator: a graceful
    # nothing-to-do beats the "not supported" error the missing-sim path would otherwise raise
    if pkg_mgr in ("apt", "dnf", "dnf5", "yum") and held_requested and len(held_requested) == len(wanted["packages"]):
        entry["notes"], entry["reasons"] = notes, refused
        entry["status"] = "refused" if refused else "nothing_to_do"
        entry.update({**facts, "disk_free_mb": dict(facts["disk_free_mb"])})
        return entry
    transaction, problem = _transaction(outputs, pkg_mgr)
    if problem:
        refused.append(problem)
    if transaction is not None:
        entry["transaction"] = transaction.to_dict()
        upgraded = {c.name for c in transaction.upgrades}
        missing = [p for p in wanted["packages"] if p not in upgraded and p not in held]
        by_package = wanted.get("by_package") or {p: [] for p in wanted["packages"]}
        # what the transaction should fix (verify checks it); the rest stays open until repositories offer a fix
        entry["findings"] = sorted(f for p in wanted["packages"] if p in upgraded for f in by_package.get(p, []))
        entry["not_offered"] = sorted(f for p in missing for f in by_package.get(p, []))
        entry["held_findings"] = sorted(f for p in held_requested for f in by_package.get(p, []))
        notes += [f"no newer version offered by the host's repositories for: {', '.join(missing)}"] if missing else []
        if transaction.removals:
            refused.append(f"the transaction would remove packages: {', '.join(c.name for c in transaction.removals)}")
        if transaction.unparsed:
            refused.append(f"{transaction.unparsed} transaction lines could not be read: review by hand")
        refused += _size_problems(transaction)
        entry["dependencies"] = sorted(
            c.name for c in transaction.upgrades + transaction.installs if c.name not in wanted["packages"]
        )
        entry["apply"] = _apply_specs(pkg_mgr, transaction)
        facts["reboot_likely"] = any(REBOOT_PACKAGES.match(c.name) for c in transaction.upgrades)
    entry.update({**facts, "disk_free_mb": dict(facts["disk_free_mb"])})
    entry["notes"], entry["reasons"] = notes, refused
    entry["status"] = "refused" if refused else ("ready" if entry.get("apply") else "nothing_to_do")
    return entry


def _unrun(host: Host, wanted: dict[str, Any], status: str, why: str) -> dict[str, Any]:
    return {"name": host.name, "host_id": host.host_id, "connect_target": host.connect_target, "status": status,
            "reasons": [why], "notes": [], "requested": wanted["packages"], "findings": wanted["findings"]}  # fmt: skip


def make_plan(
    ctx: ServiceContext, selector: str, actor: str, criteria: Criteria, acknowledged: frozenset[str] = frozenset()
) -> dict[str, Any]:
    """Plan the remediation of the selected hosts; the stored plan's id and hash, or why none."""
    config = load_posture_config(ctx.home).config
    require_policy(config)
    selection = scanning._select(ctx, selector, acknowledged)
    posix, rows = scanning.scan_plan(ctx, selection, acknowledged)
    ids = [h.host_id.lower() for h in posix]
    duplicated = {i for i in ids if ids.count(i) > 1}
    rows += [{"host": h.name, "status": "not_planned", "detail": f"host_id {h.host_id} is not unique in the inventory"}
             for h in posix if h.host_id.lower() in duplicated]  # fmt: skip
    posix = tuple(h for h in posix if h.host_id.lower() not in duplicated)
    with_identity = tuple(h for h in posix if h.patch_user and h.patch_key)
    rows += [{"host": h.name, "status": "not_planned",
              "detail": "no patch identity (posture_patch_user, posture_patch_private_key_file)"}
             for h in posix if h not in with_identity]  # fmt: skip
    fixable = _fixable(ctx, with_identity, criteria)
    hosts = tuple(h for h in with_identity if h.host_id.lower() in fixable)
    rows += [{"host": h.name, "status": "not_planned", "detail": "no selected finding with a fix available"}
             for h in with_identity if h not in hosts]  # fmt: skip
    base = {
        "selector": selection.result.selector.raw,
        "not_planned": rows,
        "refused": scanning._refused(selection.result),
    }
    if not hosts:
        return {**base, "plan_id": None, "sha256": None, "status": "nothing to plan"}
    extravars = {
        "posture_remediate_packages": {h.name: fixable[h.host_id.lower()]["packages"] for h in hosts},
        "posture_remediate_refresh": config.remediation.refresh_metadata,
        "posture_remediate_timeout": CHECK_TIMEOUT,
    }
    outcome, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars, identity="patch")
    results = {r.host: r for r in outcome.hosts}
    entries = []
    for host in hosts:
        wanted = fixable[host.host_id.lower()]
        result = results.get(host.name)
        if outcome.unexpected_hosts or outcome.status == "scope_violation":
            entries.append(_unrun(host, wanted, "refused", "the check run touched hosts outside the selection"))
        elif result is None or result.status != "ok":
            entries.append(
                _unrun(
                    host,
                    wanted,
                    result.status if result else "failed",
                    (result.detail if result else None) or "not run",
                )
            )
        else:
            entries.append(_host_entry(host, outcome.outputs.get(host.name, {}), wanted))
    now, policy = ctx.now(), config.remediation
    plan = {
        "plan_version": 1,
        "plan_id": f"plan-{outcome.run_id}",
        "kind": "packages",
        "mode": "targeted",
        "created_at": now.isoformat(),
        "created_by": actor,
        "expires_at": (now + timedelta(hours=policy.plan_ttl_hours)).isoformat(),
        "selector": selection.result.selector.raw,
        "scope_sha256": _sha256(read_limited(ctx.home.scope_file)),
        "check_run_id": outcome.run_id,
        "criteria": criteria.to_dict(),
        "policy": {"max_fail_percentage": policy.max_fail_percentage, "reboot": policy.reboot},
        "hosts": entries,
    }
    digest = plans.store(ctx.home, plan, actor)
    ready = [e["name"] for e in entries if e["status"] == "ready"]
    status = f"pending approval: {len(ready)} host(s) ready" if ready else "stored: no host is ready"
    return {**base, "plan_id": plan["plan_id"], "sha256": digest, "status": status, "warning": warning, "plan": plan}

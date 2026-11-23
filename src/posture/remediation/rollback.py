"""`posture remediate rollback <plan>`: a rollback plan for an applied plan
("remediate_rollback(plan_id) is itself a plan requiring approval").

For each host the apply may have changed (applied, failed, unknown), the packages it upgraded go
back to the versions they had (`from` in the plan's transaction), simulated in check mode with
downgrades allowed (remediate_check.yml, patch identity). The result is an ordinary plan of kind
`rollback` (exact versions, its own SHA-256, approved by a person, applied by `remediate apply`,
where only a rollback plan may downgrade). Packages the apply newly installed are kept (noted).
An earlier version the repositories no longer carry makes the host refused: apt has no
transactional rollback, so a snapshot restore is the reliable path there.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from src.posture import scanning
from src.posture.config.loader import load_posture_config
from src.posture.remediation import plans
from src.posture.remediation.apply import applied
from src.posture.remediation.planner import CHECK_TIMEOUT, PLAYBOOK, _host_entry, _unrun, require_policy
from src.posture.service import PostureError, ServiceContext, _recorded_run, _sha256, read_limited

CHANGED = ("applied", "failed", "unknown")


def _targets(entry: dict[str, Any]) -> list[str]:
    """Exact earlier versions of what the plan upgraded on this host."""
    specs = []
    for change in entry["transaction"]["upgrades"]:
        name, arch, old = change["name"], change["arch"], change["from"]
        if entry["pkg_mgr"] == "apt":
            specs.append(f"{name}={old}" if arch == "all" else f"{name}:{arch}={old}")
        else:
            specs.append(f"{name}-{old}.{arch}")
    return sorted(specs)


def _rollback_entry(host: Any, outputs: dict[str, Any], wanted: dict[str, Any], original: dict[str, Any]) -> dict:
    entry = _host_entry(host, outputs, wanted)
    entry["notes"] = [n for n in entry["notes"] if not n.startswith("no newer version offered")]
    planned_to = {c["name"]: c["to"] for c in original["transaction"]["upgrades"]}
    upgrades = (entry.get("transaction") or {}).get("upgrades", [])
    moved = [c["name"] for c in upgrades if planned_to.get(c["name"]) != c["from"]]
    if moved:
        entry["notes"].append(f"changed since that plan (a later plan?): {', '.join(moved)}: this undoes those too")
    kept = [c["name"] for c in original["transaction"]["installs"]]
    entry["notes"] += [f"kept (installed by the plan, not removed): {', '.join(kept)}"] if kept else []
    if entry["status"] == "refused" and any("simulation failed" in r for r in entry["reasons"]):
        entry["reasons"].append("an earlier version is no longer in the repositories: restore from a snapshot")
    return entry


SCRIPTED = ("hostfix", "winfix", "pfsensefix")  # plans that carry their own undo script


def _undo(ctx: ServiceContext, plan_id: str, original: dict[str, Any], actor: str) -> dict[str, Any]:
    from src.posture.remediation.host_fix import rollback_plan

    outcome = applied(ctx, plan_id)
    if outcome is None:
        raise PostureError(f"plan {plan_id} has not been applied: nothing to undo")
    changed = {r["host"] for r in outcome["hosts"] if r["status"] in CHANGED}
    if not changed:
        raise PostureError(f"plan {plan_id} changed no host: nothing to undo")
    return rollback_plan(ctx, original, changed, actor)


def make_rollback(ctx: ServiceContext, plan_id: str, actor: str) -> dict[str, Any]:
    config = load_posture_config(ctx.home).config
    require_policy(config)
    original, digest = plans.load(ctx.home, plan_id)
    if original.get("kind") == "config":
        raise PostureError("configuration fixes have no automatic rollback: restore from a snapshot")
    if original.get("kind") in SCRIPTED:  # its undo script, as a plan approved again
        return _undo(ctx, plan_id, original, actor)
    if original.get("kind") == "windows":
        raise PostureError("Windows cumulative updates have no automatic rollback (the servicing stack they carry "
                           "cannot be removed): restore from a backup or snapshot")  # fmt: skip
    if original.get("kind") == "onboard":
        raise PostureError("onboarding has no automatic rollback: remove the accounts and the crowdsentinel-* "
                           "sudoers and sshd files yourself, or restore from a snapshot")  # fmt: skip
    outcome = applied(ctx, plan_id)
    if outcome is None:
        raise PostureError(f"plan {plan_id} was never applied: nothing to roll back")
    if outcome.get("in_progress"):
        raise PostureError(f"plan {plan_id} is being applied right now: roll back when it has finished")
    changed = {r["host"] for r in outcome["hosts"] if r["status"] in CHANGED}
    entries = {e["name"]: e for e in original["hosts"] if e["name"] in changed and e.get("transaction")}
    targets = {name: _targets(e) for name, e in entries.items() if _targets(e)}
    if not targets:
        raise PostureError(f"plan {plan_id} changed no package that could be rolled back")
    selection = scanning._select(ctx, original["selector"], frozenset())
    runnable, _ = scanning.scan_plan(ctx, selection, frozenset())
    by_name = {h.name: h for h in runnable}
    hosts = tuple(
        by_name[n] for n in sorted(targets) if n in by_name and by_name[n].patch_user and by_name[n].patch_key
    )
    rows = [{"host": n, "status": "not_planned", "detail": "not runnable now, or no patch identity"}
            for n in sorted(targets) if n not in {h.name for h in hosts}]  # fmt: skip
    base = {"selector": original["selector"], "not_planned": rows, "refused": [], "rollback_of": plan_id}
    if not hosts:
        return {**base, "plan_id": None, "sha256": None, "status": "nothing to plan"}
    extravars = {
        "posture_remediate_exact": {h.name: targets[h.name] for h in hosts},
        "posture_remediate_refresh": config.remediation.refresh_metadata,
        "posture_remediate_timeout": CHECK_TIMEOUT,
    }
    run, warning = _recorded_run(ctx, selection, PLAYBOOK, hosts, actor, extravars, identity="patch")
    statuses = {r.host: r for r in run.hosts}
    host_entries = []
    for host in hosts:
        original_entry = entries[host.name]
        wanted = {"packages": sorted(c["name"] for c in original_entry["transaction"]["upgrades"]),
                  "findings": [], "by_package": {}}  # fmt: skip
        result = statuses.get(host.name)
        if run.unexpected_hosts or run.status == "scope_violation":
            host_entries.append(_unrun(host, wanted, "refused", "the check run touched hosts outside the selection"))
        elif result is None or result.status != "ok":
            why = (result.detail if result else None) or "not run"
            host_entries.append(_unrun(host, wanted, result.status if result else "failed", why))
        else:
            host_entries.append(_rollback_entry(host, run.outputs.get(host.name, {}), wanted, original_entry))
    now, policy = ctx.now(), config.remediation
    plan = {
        "plan_version": 1, "plan_id": f"plan-{run.run_id}", "kind": "rollback", "mode": "exact",
        "rollback_of": plan_id, "rollback_of_sha256": digest,
        "created_at": now.isoformat(), "created_by": actor,
        "expires_at": (now + timedelta(hours=policy.plan_ttl_hours)).isoformat(),
        "selector": original["selector"], "scope_sha256": _sha256(read_limited(ctx.home.scope_file)),
        "check_run_id": run.run_id, "criteria": {}, "policy": {"max_fail_percentage": policy.max_fail_percentage, "reboot": policy.reboot},
        "hosts": host_entries,
    }  # fmt: skip
    sha = plans.store(ctx.home, plan, actor)
    from src.posture.remediation.rings import stop_for_rollback

    stop_for_rollback(ctx, plan_id, actor, plan["plan_id"])  # a rollout in progress goes no further
    ready = [e["name"] for e in host_entries if e["status"] == "ready"]
    status = (
        f"pending approval: {len(ready)} host(s) ready to roll back" if ready else "stored: no host can be rolled back"
    )
    return {**base, "plan_id": plan["plan_id"], "sha256": sha, "status": status, "warning": warning, "plan": plan}

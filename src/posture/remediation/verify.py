"""`posture remediate verify <plan>`: rescan what an apply changed and report, finding by finding,
whether the plan fixed what it addressed ("remediate_verify rescans the affected
checks -> findings lifecycle updated"). The rescan is an ordinary read-only `posture scan` of the
OS-package layer, so the findings store retires what is gone; verify only reads the result."""

from __future__ import annotations

from typing import Any

from src.posture import scanning
from src.posture.config.loader import load_posture_config
from src.posture.findings.store import FindingsStore
from src.posture.remediation import plans
from src.posture.remediation.apply import applied
from src.posture.service import PostureError, ServiceContext

CHANGED = ("applied", "failed", "unknown")  # hosts the apply may have changed


def _state(store: FindingsStore, tenant: str, fingerprint: str) -> str:
    if not store.exists():
        return "unknown"
    try:
        return str(store.get(tenant, fingerprint)["posture"]["state"])
    except (KeyError, PostureError, OSError):
        return "unknown"


def verify_plan(ctx: ServiceContext, plan_id: str, actor: str) -> dict[str, Any]:
    plan, _ = plans.load(ctx.home, plan_id)
    if plan.get("kind") == "onboard":
        raise PostureError(f"{plan_id} prepared hosts; it fixed no finding: check them with `posture check-access` "
                           "as the new scan account")  # fmt: skip
    outcome = applied(ctx, plan_id)
    if outcome is None:
        raise PostureError(f"plan {plan_id} has not been applied: nothing to verify")
    if outcome.get("in_progress"):
        raise PostureError(f"plan {plan_id} is being applied right now: verify when it has finished")
    changed = [r["host"] for r in outcome["hosts"] if r["status"] in CHANGED]
    # Windows updates: the os_packages scan reads Windows hosts too (its findings are the os_patches layer)
    layers = tuple(plan.get("scan_layers") or ()) or ({"config": "config"}.get(str(plan.get("kind")), "os_packages"),)
    scans = {host: _rescan(ctx, host, actor, layers) for host in changed}
    tenant = load_posture_config(ctx.home).config.tenant
    store = FindingsStore(ctx.home.findings_db)
    hosts = []
    for entry in (e for e in plan["hosts"] if e["name"] in changed):
        states: dict[str, int] = {}
        still = []
        for fingerprint in entry["findings"]:
            state = _state(store, tenant, fingerprint)
            states[state] = states.get(state, 0) + 1
            still += [fingerprint[:12]] if state != "fixed" else []
        scan = scans[entry["name"]]
        hosts.append({"host": entry["name"], "scanned": scan["scanned"], "scan_detail": scan["detail"],
                      "findings": len(entry["findings"]), "states": states, "still_open": still[:20]})  # fmt: skip
    fixed = sum(h["states"].get("fixed", 0) for h in hosts)
    total = sum(h["findings"] for h in hosts)
    if plan.get("kind") == "config" and not _same_profile(ctx, plan):
        status = (
            "unknown: the configured benchmark profiles no longer include the plan's profile (rescan judged others)"
        )
    elif not all(h["scanned"] for h in hosts):
        status = "not verified: a rescan did not complete (states may be from before the apply)"
    elif plan.get("kind") == "rollback" or plan.get("mode") == "undo" or not total:
        status = "rescanned: this plan addressed no findings (a rollback reopens what the original plan fixed)"
    else:
        status = "verified" if hosts and fixed == total else "partly fixed" if fixed else "not fixed"
    return {"plan_id": plan_id, "hosts": hosts, "fixed": fixed, "addressed": total, "status": status}


def _same_profile(ctx: ServiceContext, plan: dict[str, Any]) -> bool:
    configured = set(load_posture_config(ctx.home).config.benchmarks.profiles)
    return all(e.get("profile") in configured for e in plan["hosts"] if e.get("script"))


def _rescan(
    ctx: ServiceContext, host: str, actor: str, layers: tuple[str, ...] | str = ("os_packages",)
) -> dict[str, Any]:
    """{scanned, detail}: a full rescan of one host's layers (a host-fix plan names the ones that
    report what it changed); a refusal (stale data, scope) is a result, never an exception that
    would hide the hosts already rescanned."""
    layers = (layers,) if isinstance(layers, str) else tuple(layers)
    try:
        result = scanning.scan(ctx, f"host:{host}", actor, layers=layers)
    except PostureError as exc:
        return {"scanned": False, "detail": f"scan refused: {str(exc)[:200]}"}
    rows = [r for r in result["results"] if r.get("layer", "os_packages") in layers]
    scanned = bool(rows) and all(r["status"] == "scanned" for r in rows)
    return {
        "scanned": scanned,
        "detail": None if scanned else "; ".join(f"{r['status']}: {r.get('detail')}" for r in rows) or "not scanned",
    }

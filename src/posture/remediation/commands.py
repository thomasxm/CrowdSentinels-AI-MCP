"""What the `posture remediate` CLI and the remediate_* MCP tools call."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.remediation import plans
from src.posture.remediation.planner import Criteria, make_plan
from src.posture.service import ServiceContext


def plan(
    ctx: ServiceContext,
    selector: str,
    actor: str,
    criteria: Criteria,
    acknowledged: frozenset[str],
    layer: str = "os_packages",
) -> dict:
    if layer == "config":  # failed benchmark rules: OpenSCAP's fixes (Linux) or the baseline's values (Windows)
        return _benchmark_fixes(ctx, selector, actor, criteria, acknowledged)
    if layer == "os_patches":  # Windows cumulative updates (src/posture/remediation/windows_plan.py)
        from src.posture.remediation.windows_plan import make_windows_plan

        return make_windows_plan(ctx, selector, actor, criteria, acknowledged)
    if layer == "integrity":  # host fixes: Linux (host_fix.py) or Windows (win_fix.py), by the hosts selected
        return _host_fixes(ctx, selector, actor, criteria, acknowledged)
    if layer == "onboard":  # prepare targets: accounts, keys, sudo rules (src/posture/onboarding.py)
        from src.posture.onboarding import make_plan as make_onboard_plan

        return make_onboard_plan(ctx, selector, actor)
    return make_plan(ctx, selector, actor, criteria, acknowledged)


def _platforms(ctx: ServiceContext, selector: str, acknowledged: frozenset[str]) -> tuple[str | None, list]:
    """(the one platform of the selection's runnable hosts: windows, freebsd or posix, or None when
    mixed; its Windows and FreeBSD hosts, which a POSIX plan names as not planned)."""
    from src.posture import scanning

    selection = scanning._select(ctx, selector, acknowledged)
    runnable, _rows = scanning.scan_plan(ctx, selection, acknowledged, windows=True, freebsd=True)
    kinds = {"windows" if h.is_windows else "freebsd" if h.is_freebsd else "posix" for h in runnable}
    others = [h for h in runnable if h.is_windows or h.is_freebsd]
    return (kinds.pop() if len(kinds) == 1 else None), others


def _benchmark_fixes(
    ctx: ServiceContext, selector: str, actor: str, criteria: Criteria, acknowledged: frozenset[str]
) -> dict:
    from src.posture.remediation.config_plan import make_config_plan
    from src.posture.remediation.pfsense_fix import make_pfsense_plan
    from src.posture.remediation.win_baseline import make_baseline_plan

    platform, others = _platforms(ctx, selector, acknowledged)
    if platform == "windows":
        return make_baseline_plan(ctx, selector, actor, criteria, acknowledged)
    if platform == "freebsd":
        return make_pfsense_plan(ctx, selector, actor, criteria, acknowledged)
    return _later(make_config_plan(ctx, selector, actor, criteria, acknowledged), others)


def _later(result: dict, windows: list) -> dict:
    later = [{"host": h.name, "status": "not_planned", "detail": "a Windows or FreeBSD host: a plan holds hosts of one "
              "platform (Windows: their own selection; pfSense: `--layer config`)"} for h in windows]  # fmt: skip
    return {**result, "not_planned": [*result.get("not_planned", []), *later]}


def _host_fixes(
    ctx: ServiceContext, selector: str, actor: str, criteria: Criteria, acknowledged: frozenset[str]
) -> dict:
    """A host-fix plan holds hosts of one platform: Windows hosts get a Windows plan when the
    selection has no Linux host; otherwise the Linux plan names the Windows hosts as not planned."""
    from src.posture.remediation.host_fix import make_host_fix_plan
    from src.posture.remediation.win_fix import make_win_fix_plan

    platform, others = _platforms(ctx, selector, acknowledged)
    if platform == "windows":
        return make_win_fix_plan(ctx, selector, actor, criteria, acknowledged)
    return _later(make_host_fix_plan(ctx, selector, actor, criteria, acknowledged), others)


def _policy(ctx: ServiceContext) -> Any:
    return load_posture_config(ctx.home).config.remediation


def _row(ctx: ServiceContext, plan_id: str) -> dict[str, Any]:
    document, _ = plans.load(ctx.home, plan_id)
    state = plans.status(ctx.home, plan_id, ctx.now(), _policy(ctx))
    ready = [h["name"] for h in document["hosts"] if h["status"] == "ready"]
    return {
        "plan_id": plan_id,
        "state": state["state"],
        "sha256": state["sha256"],
        "created_at": document["created_at"],
        "created_by": document["created_by"],
        "expires_at": document["expires_at"],
        "selector": document["selector"],
        "ready_hosts": ready,
        "problem": state["problem"],
        "packages": sum(len(h.get("apply", [])) for h in document["hosts"] if h["status"] == "ready"),
    }


def list_plans(ctx: ServiceContext, limit: int = 50) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    problems: list[str] = []
    for plan_id in plans.plan_ids(ctx.home):
        if len(rows) >= limit:
            break
        try:
            rows.append(_row(ctx, plan_id))
        except (plans.PlanError, KeyError, TypeError, ValueError) as exc:  # one bad plan never hides the rest
            problems.append(f"{plan_id}: {type(exc).__name__}: {str(exc)[:200]}")
    return {"plans": rows, "problems": problems}


def show(ctx: ServiceContext, plan_id: str) -> dict[str, Any]:
    document, _ = plans.load(ctx.home, plan_id)
    return {**_row(ctx, plan_id), "status": plans.status(ctx.home, plan_id, ctx.now(), _policy(ctx)), "plan": document}


def status(ctx: ServiceContext, plan_id: str) -> dict[str, Any]:
    """A plan's state and apply outcome (the CLI's `remediate status`, MCP's `remediate_status`)."""
    from src.posture.remediation.apply import applied

    row = show(ctx, plan_id)
    return {k: row[k] for k in ("plan_id", "state", "sha256", "ready_hosts")} | {"apply": applied(ctx, plan_id)}


def approve(ctx: ServiceContext, plan_id: str, sha256: str, actor: str, key_file: Path | None) -> dict[str, Any]:
    record = plans.approve(ctx.home, plan_id, sha256, actor, ctx.now(), _policy(ctx), key_file)
    return {**_row(ctx, plan_id), "approval": record}


def approval_request(ctx: ServiceContext, plan_id: str, sha256: str, actor: str) -> dict[str, Any]:
    """Over MCP: fix the approval record for exactly this plan and hash and ask the approver to sign
    it (src/posture/approval_gate.py). Nothing is approved here."""
    from src.posture import approval_gate
    from src.posture.remediation import approvals

    policy = _policy(ctx)
    if policy.approval_backend == "itsm_webhook":
        raise plans.PlanError(plans.ITSM_ONLY)
    if not policy.approver_keys:
        raise plans.PlanError(
            "approval over MCP needs remediation.approver_keys (a person's signing key): without one, a "
            "person approves at the controller's terminal with `crowdsentinel posture remediate approve`"
        )
    core = plans.approval_core(ctx.home, plan_id, sha256, actor, ctx.now(), policy)
    shown = approval_gate.request(
        ctx.home,
        "remediate_approve",
        plan_id,
        plans.canonical(core),
        actor,
        ctx.now(),
        signers=approvals.authorized(policy.approver_keys, approvals.key_folders(load_posture_config(ctx.home).config)),
    )
    return {**_row(ctx, plan_id), "approval_request": shown}


def approve_requested(ctx: ServiceContext, request_id: str, signature: str | None, actor: str) -> dict[str, Any]:
    """Over MCP: approve with the approver's signature over a request (given, or stored by
    `posture approvals sign`); verified against remediation.approver_keys before anything is recorded."""
    import json

    from src.posture import approval_gate

    policy = _policy(ctx)
    _, message, signed, signer = approval_gate.take(
        ctx.home, request_id, "remediate_approve", signature, policy.approver_keys, ctx.now(), actor
    )
    core = json.loads(message)
    approval = plans.approve_signed(ctx.home, core, signed, signer, actor, ctx.now(), policy)
    return {**_row(ctx, core["plan_id"]), "approval": approval}


def needs_key(ctx: ServiceContext) -> bool:
    return bool(_policy(ctx).approver_keys)


def reject(ctx: ServiceContext, plan_id: str, reason: str, actor: str) -> dict[str, Any]:
    record = plans.reject(ctx.home, plan_id, reason, actor, ctx.now(), _policy(ctx))
    return {**_row(ctx, plan_id), "rejection": record}


def apply(ctx: ServiceContext, plan_id: str, actor: str, interactive_confirm: Any | None = None) -> dict[str, Any]:
    from src.posture.remediation import itsm
    from src.posture.remediation.apply import apply_plan

    policy = _policy(ctx)
    if policy.approval_backend == "itsm_webhook" and itsm.ticket_record(ctx.home, plan_id) is not None:
        itsm.sync(ctx, plan_id, actor)  # the change ticket's decision, read now; the apply re-checks it
    return apply_plan(ctx, plan_id, actor, interactive_confirm=interactive_confirm)


def ticket(ctx: ServiceContext, plan_id: str, sha256: str, actor: str) -> dict[str, Any]:
    from src.posture.remediation import itsm

    return {**_row(ctx, plan_id), "ticket": itsm.open_ticket(ctx, plan_id, sha256, actor)}


def ticket_sync(ctx: ServiceContext, plan_id: str | None, actor: str) -> dict[str, Any]:
    from src.posture.remediation import itsm

    if plan_id:
        return {"plans": [itsm.sync(ctx, plan_id, actor)]}
    return itsm.sync_all(ctx, actor)


def verify(ctx: ServiceContext, plan_id: str, actor: str) -> dict[str, Any]:
    from src.posture.remediation.verify import verify_plan

    return verify_plan(ctx, plan_id, actor)


def rollback(ctx: ServiceContext, plan_id: str, actor: str) -> dict[str, Any]:
    from src.posture.remediation.rollback import make_rollback

    return make_rollback(ctx, plan_id, actor)

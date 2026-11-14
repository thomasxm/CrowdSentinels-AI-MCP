"""What the `posture remediate` CLI (and, later, the remediate_* MCP tools) call."""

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
    if layer == "config":
        from src.posture.remediation.config_plan import make_config_plan

        return make_config_plan(ctx, selector, actor, criteria, acknowledged)
    return make_plan(ctx, selector, actor, criteria, acknowledged)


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
    rows, problems = [], []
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


def approve(ctx: ServiceContext, plan_id: str, sha256: str, actor: str, key_file: Path | None) -> dict[str, Any]:
    record = plans.approve(ctx.home, plan_id, sha256, actor, ctx.now(), _policy(ctx), key_file)
    return {**_row(ctx, plan_id), "approval": record}


def needs_key(ctx: ServiceContext) -> bool:
    return bool(_policy(ctx).approver_keys)


def reject(ctx: ServiceContext, plan_id: str, reason: str, actor: str) -> dict[str, Any]:
    record = plans.reject(ctx.home, plan_id, reason, actor, ctx.now(), _policy(ctx))
    return {**_row(ctx, plan_id), "rejection": record}


def apply(ctx: ServiceContext, plan_id: str, actor: str) -> dict[str, Any]:
    from src.posture.remediation.apply import apply_plan

    return apply_plan(ctx, plan_id, actor)


def verify(ctx: ServiceContext, plan_id: str, actor: str) -> dict[str, Any]:
    from src.posture.remediation.verify import verify_plan

    return verify_plan(ctx, plan_id, actor)


def rollback(ctx: ServiceContext, plan_id: str, actor: str) -> dict[str, Any]:
    from src.posture.remediation.rollback import make_rollback

    return make_rollback(ctx, plan_id, actor)

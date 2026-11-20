"""Ring-by-ring rollout of an approved plan ("health checks, then soak, then the next ring").

With `remediation.rings` set, each `remediate apply <plan>` runs one ring: the hosts the plan
recorded with that `posture_ring` (hosts with no listed ring go last), in batches as usual. The
ring order, soaks and membership are fixed in the start record when the first ring runs, so a
later policy change cannot reorder or skip a rollout in progress. The next call runs the next ring
once the previous ring's soak has passed, the plan is still approved (approval_ttl_hours must
cover the rollout), no rollback was planned, the window/freeze/scope gate holds, and the hosts of
every finished ring still pass their health checks (collect_health.yml, read-only, scan identity;
a host that cannot be reached or resolved refuses the call and can be retried, a failed check
halts). max_fail_percentage counts every host tried in every ring. Everything runs under the
plan's apply lock (a second caller is refused, never queued). A ring that halts or aborts ends
the rollout (apply.json); one killed half-way stops it (its hosts: unknown).
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

from src.posture import scanning
from src.posture.ledger import append_entry
from src.posture.remediation import apply, plans
from src.posture.service import PostureError, ServiceContext, _recorded_run

HEALTH_PLAYBOOK = "collect_health.yml"
ROLLBACK_PLANNED = "rollback-planned.json"


def groups(plan: dict[str, Any], rings: tuple[Any, ...]) -> list[tuple[str, int, list[str]]]:
    """[(ring, soak hours, ready host names)] in policy order; unlisted rings join the last ring."""
    names = [r.name for r in rings]
    soaks = {r.name: r.soak_hours for r in rings}
    found: dict[str, list[str]] = {name: [] for name in names}
    for entry in plan["hosts"]:
        if entry["status"] == "ready":
            found[entry.get("ring") if entry.get("ring") in found else names[-1]].append(entry["name"])
    return [(name, soaks[name], hosts) for name, hosts in found.items() if hosts]


def _path(ctx: ServiceContext, plan_id: str, name: str):
    return plans.plans_dir(ctx.home) / plan_id / name


def _layout(ctx: ServiceContext, plan_id: str) -> list[tuple[str, int, list[str]]]:
    """The rollout's rings as fixed when it started."""
    started = json.loads(plans._read(_path(ctx, plan_id, apply.STARTED)))
    return [(r["ring"], int(r["soak_hours"]), list(r["hosts"])) for r in started["rings"]]


def progress(ctx: ServiceContext, plan_id: str) -> tuple[list[dict[str, Any]], int | None]:
    """(finished ring records in order, index of a ring started but never recorded, or None)."""
    done, index = [], 0
    while True:
        try:
            done.append(json.loads(plans._read(_path(ctx, plan_id, f"apply-ring-{index}.json"))))
        except FileNotFoundError:
            break
        index += 1
    killed = index if _path(ctx, plan_id, f"apply-ring-{index}-started.json").exists() else None
    return done, killed


def _health_problems(ctx: ServiceContext, plan: dict[str, Any], done: list[dict[str, Any]], actor: str) -> list[str]:
    """Health of every host the finished rings applied to (read-only). Hosts that cannot be
    resolved or reached raise (the call may be retried); a failed check is returned (it halts)."""
    names = [r["host"] for ring in done for r in ring["results"] if r["status"] == "applied"]
    if not names:
        return []
    selection = scanning._select(ctx, plan["selector"], frozenset())
    runnable, _ = scanning.scan_plan(ctx, selection, frozenset(), windows=plan.get("kind") == "windows")
    by_name = {h.name: h for h in runnable}
    missing = [n for n in names if n not in by_name]
    if missing:
        raise PostureError(f"health re-check refused (retry later): not runnable now: {', '.join(missing)}")
    # posture's health checks run on POSIX hosts; a Windows host's are the update revision it reports
    hosts = tuple(by_name[n] for n in names if by_name[n].health_checks and not by_name[n].is_windows)
    if not hosts:
        return []
    extravars = {"posture_collect_health": {h.name: [list(c) for c in h.health_checks] for h in hosts}}
    outcome, _ = _recorded_run(ctx, selection, HEALTH_PLAYBOOK, hosts, actor, extravars)
    statuses = {r.host: r.status for r in outcome.hosts}
    unreachable = [h.name for h in hosts if statuses.get(h.name) not in {"ok", "failed"}]
    if unreachable:
        raise PostureError(f"health re-check could not reach {', '.join(unreachable)}: retry later")
    return [f"{h.name} unhealthy after the soak" for h in hosts if statuses.get(h.name) == "failed"]


def _gate(ctx: ServiceContext, plan_id: str, config: Any) -> tuple[dict, str, list[dict], int]:
    """(plan, sha256, finished rings, next ring index) if the next ring may run now (under the lock)."""
    plan, digest = plans.load(ctx.home, plan_id)
    done, killed = progress(ctx, plan_id)
    if not done and killed is None and not _path(ctx, plan_id, apply.STARTED).exists():
        plan, digest = apply._gate(ctx, plan_id, config)  # the first ring: the full gate
        return plan, digest, [], 0
    reasons = apply._reasons(ctx, plan_id, plan, config.remediation)
    if killed is not None:
        reasons.append(f"ring {killed} was interrupted: the rollout stops here (re-plan)")
    if _path(ctx, plan_id, apply.OUTCOME).exists() or (done and done[-1].get("halted")):
        reasons.append("the rollout has finished or halted: make a new plan")
    if _path(ctx, plan_id, ROLLBACK_PLANNED).exists():
        reasons.append("a rollback was planned for this plan: the rollout stops here")
    if not reasons and done:
        last, soak = done[-1], _layout(ctx, plan_id)[len(done) - 1][1]
        ready_at = datetime.fromisoformat(last["finished_at"]) + timedelta(hours=soak)
        if ctx.now() < ready_at:
            reasons.append(f"ring {last['ring']} is soaking until {ready_at.isoformat()}")
    if reasons:
        raise PostureError(f"next ring of {plan_id} refused: " + "; ".join(reasons))
    return plan, digest, done, len(done)


def _start(ctx: ServiceContext, plan_id: str, digest: str, actor: str, rings: list[tuple[str, int, list[str]]]) -> None:
    """The one-time start, with the rollout's layout fixed in it."""
    layout = [{"ring": name, "soak_hours": soak, "hosts": hosts} for name, soak, hosts in rings]
    names = [n for _, _, hosts in rings for n in hosts]
    started = {"plan_id": plan_id, "sha256": digest, "by": actor, "at": ctx.now().isoformat(), "hosts": names,
               "rings": layout}  # fmt: skip
    plans._write_once(_path(ctx, plan_id, apply.STARTED), plans.canonical(started))
    append_entry(ctx.home.ledger_file, actor=actor, action="apply_started", subject=plan_id, detail=started)


def apply_next_ring(ctx: ServiceContext, plan_id: str, actor: str, config: Any) -> dict[str, Any]:
    with apply._running(ctx, plan_id):  # a second caller is refused here, before any check or contact
        plan, digest, done, index = _gate(ctx, plan_id, config)
        if not done and index == 0 and not _path(ctx, plan_id, apply.STARTED).exists():
            layout = groups(plan, config.remediation.rings)
            if not layout:
                raise PostureError(f"plan {plan_id} has no ready host")
            everyone = [n for _, _, hosts in layout for n in hosts]
            selection, current, problems = apply._current(ctx, plan, everyone)
            if problems:
                raise PostureError(f"apply of {plan_id} refused, nothing contacted: " + "; ".join(problems))
            _start(ctx, plan_id, digest, actor, layout)
        layout = _layout(ctx, plan_id)
        ring, soak, names = layout[index]
        selection, current, problems = apply._current(ctx, plan, names)
        if problems:
            raise PostureError(f"ring {ring} of {plan_id} refused, nothing contacted: " + "; ".join(problems))
        previous = [r for record in done for r in record["results"]]
        state: dict[str, Any] = {"results": list(previous), "runs": [], "halted": None, "selection": selection,
                                 "hosts": current}  # fmt: skip
        unhealthy = _health_problems(ctx, plan, done, actor) if done else []
        if unhealthy:
            state["halted"] = "health re-check before the next ring failed: " + "; ".join(unhealthy)
            return _close(ctx, plan_id, digest, actor, layout, state, ring, index)
        plans._write_once(_path(ctx, plan_id, f"apply-ring-{index}-started.json"), plans.canonical({"ring": ring}))
        closed: dict[str, Any] | None = None
        try:
            apply._batches(ctx, plan, tuple(current[n] for n in names), actor, state)
        except BaseException as exc:
            state["halted"] = f"aborted: {type(exc).__name__}: {' '.join(str(exc).split())[:200]}"
            raise
        finally:
            _record_ring(ctx, plan_id, actor, index, ring, state, previous)
            if state["halted"] or index == len(layout) - 1:
                closed = _close(ctx, plan_id, digest, actor, layout, state, ring, index)
        if closed is not None:
            return closed
    return {"plan_id": plan_id, "status": "soaking", "ring": ring, "next_ring": layout[index + 1][0],
            "not_before": (ctx.now() + timedelta(hours=soak)).isoformat(), "halted": None,
            "runs": state["runs"], "hosts": state["results"][len(previous):], "notes": []}  # fmt: skip


def _record_ring(
    ctx: ServiceContext, plan_id: str, actor: str, index: int, ring: str, state: dict, previous: list
) -> None:
    results = state["results"][len(previous) :]
    record = {"ring": ring, "finished_at": ctx.now().isoformat(), "halted": state["halted"], "runs": state["runs"],
              "results": results}  # fmt: skip
    plans._write_once(_path(ctx, plan_id, f"apply-ring-{index}.json"), plans.canonical(record))
    detail = {"ring": ring, "halted": state["halted"], "hosts": {r["host"]: r["status"] for r in results}}
    append_entry(ctx.home.ledger_file, actor=actor, action="apply_ring_finished", subject=plan_id, detail=detail)


def _close(ctx, plan_id: str, digest: str, actor: str, layout: list, state: dict, ring: str, index: int) -> dict:
    """The rollout ends (last ring done, or halted/aborted): apply.json with every host. Hosts of
    the ring that stopped and were not tried are unknown if it aborted; later rings' are not_started."""
    tried = {r["host"] for r in state["results"]}
    if str(state["halted"] or "").startswith("aborted"):
        state["results"] += [{"host": n, "status": "unknown", "reasons": ["the ring aborted"], "reboot": "unknown"}
                             for n in layout[index][2] if n not in tried]  # fmt: skip
    record = apply._finish(ctx, plan_id, digest, actor, [n for _, _, names in layout for n in names], state)
    return {**record, "status": "halted" if state["halted"] else "finished", "ring": ring, "notes": []}


def rollout(ctx: ServiceContext, plan_id: str) -> dict[str, Any] | None:
    """A rollout between rings (or stopped by a killed ring), as applied() reports it."""
    if not _path(ctx, plan_id, apply.STARTED).exists():
        return None
    started = json.loads(plans._read(_path(ctx, plan_id, apply.STARTED)))
    if "rings" not in started:
        return None
    done, killed = progress(ctx, plan_id)
    results = [r for record in done for r in record["results"]]
    tried = {r["host"] for r in results}
    for position, (_, _, names) in enumerate(_layout(ctx, plan_id)):
        if position < len(done):
            continue
        status, why = ("unknown", "ring interrupted") if position == killed else ("pending", "later ring")
        if killed is not None and position > killed:
            status, why = "not_started", "the rollout stopped"
        results += [{"host": n, "status": status, "reasons": [why]} for n in names if n not in tried]
    return {"plan_id": plan_id, "halted": "ring interrupted" if killed is not None else None,
            "rolling_out": killed is None, "rings_done": [r["ring"] for r in done], "hosts": results,
            "reported_by": "the hosts (versions and health as they report them)"}  # fmt: skip


def stop_for_rollback(ctx: ServiceContext, plan_id: str, actor: str, rollback_id: str) -> None:
    """A rollback planned during a rollout ends it: no further ring of this plan will run."""
    if _path(ctx, plan_id, apply.OUTCOME).exists() or not _path(ctx, plan_id, apply.STARTED).exists():
        return
    try:
        plans._write_once(_path(ctx, plan_id, ROLLBACK_PLANNED), plans.canonical({"rollback": rollback_id}))
    except plans.PlanError:
        return  # already stopped by an earlier rollback plan
    append_entry(ctx.home.ledger_file, actor=actor, action="rollout_stopped", subject=plan_id,
                 detail={"rollback": rollback_id})  # fmt: skip

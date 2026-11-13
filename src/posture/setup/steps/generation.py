"""Generations, rollback and upgrade (plan §17.8): the last step of a user-mode run.

Once tools, collections and doctor have converged, this step records a generation if what the run
converged to differs from the newest one, and sets or clears the rollback pin (see
src/posture/generations.py). It checks the tool store and the collections itself rather than trust
the steps before it, which `--skip-steps` may have left out: a generation is recorded, and a pin
moved, only for what is really installed. The ledger entry comes before the pin file, so a pin
never exists without its record.

A pin is cleared only by `--upgrade`, or in system mode, where pins are never honoured. A plain run
that finds the pin changed since it started (a concurrent rollback) stops instead of undoing it.
"""

from __future__ import annotations

from src.posture.errors import PostureError
from src.posture.generations import (
    Generation,
    GenerationError,
    LockChoice,
    Pin,
    list_generations,
    prune,
    read_pin,
    record_generation,
    write_pin,
)
from src.posture.ledger import append_entry
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.steps.components import ToolStoreStep
from src.posture.setup.steps.packages import CollectionsStep
from src.version import __version__

LOCKFILE_PINNED, LOCKFILE_UNPINNED = "lockfile_pinned", "lockfile_unpinned"
UPGRADE_HINT = "`crowdsentinel posture setup --upgrade` returns to this release"
SYSTEM_PIN = "system mode never honours a pin in the service account's home"


def _choice(ctx: SetupContext) -> LockChoice:
    if ctx.lock_choice is None:
        raise StepError("no lockfile choice for this run (generations are recorded in user mode)")
    return ctx.lock_choice


def _current_pin(ctx: SetupContext, choice: LockChoice) -> tuple[Pin | None, bool]:
    """(pin on disk, damaged). A damaged pin may be removed only by a run that is leaving pins:
    an upgrade, or system mode."""
    try:
        return read_pin(ctx.home), False
    except GenerationError as exc:
        if choice.request == "upgrade" or not choice.honour_pins:
            return None, True
        raise StepError(str(exc)) from exc


def _unpin_detail(choice: LockChoice, damaged: bool) -> str:
    reason = SYSTEM_PIN if not choice.honour_pins else "back to this release's lockfile"
    return reason + (" (damaged pin)" if damaged else "")


def _pin_changes(choice: LockChoice, current: Pin | None, damaged: bool) -> list[Change]:
    if choice.pin is not None:
        if choice.pin.same_target(current):
            return []
        if choice.request != "rollback":  # this run started from another pin: someone moved it
            raise StepError("the rollback pin changed while this run was going; run setup again")
        detail = (
            f"tools and collections from generation {choice.pin.generation} "
            f"(lockfile {choice.pin.lockfile_sha256[:12]}); {UPGRADE_HINT}"
        )
        return [Change("pin", f"generation {choice.pin.generation}", detail)]
    if current is None and not damaged:
        return []
    if choice.request == "upgrade" or not choice.honour_pins:
        target = f"generation {current.generation}" if current else "pin.json"
        return [Change("unpin", target, _unpin_detail(choice, damaged))]
    raise StepError("a rollback pin appeared while this run was going; run setup again")


def unconverged(ctx: SetupContext) -> list[str]:
    """What the tool store and collections still lack for this run's lockfile (probed again)."""
    pending = []
    for step in (ToolStoreStep(), CollectionsStep()):
        if step.skip_reason(ctx):
            continue
        pending += [f"{change.action} {change.target}" for change in step.plan(ctx) if not change.manual]
    return pending


class GenerationStep(Step):
    id = "generation"
    requires = ("tool_store", "collections", "doctor")

    def skip_reason(self, ctx: SetupContext) -> str | None:
        choice = _choice(ctx)
        if ctx.check or choice.request is not None:
            return None
        pending = unconverged(ctx)
        if pending:  # e.g. --skip-steps tool_store: nothing to record yet
            return f"no generation recorded: tools or collections not converged ({'; '.join(pending[:3])})"
        return None

    def _next(self, ctx: SetupContext, choice: LockChoice) -> int | None:
        """The generation number to record, or None when the newest one already matches."""
        try:
            generations = list_generations(ctx.home)
        except GenerationError as exc:
            raise StepError(f"{exc} (move it aside to start a new history)") from exc
        newest = generations[-1] if generations else None
        if newest is not None and newest.key == (choice.sha256, __version__):
            return None
        return newest.generation + 1 if newest else 1

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        choice = _choice(ctx)
        if choice.request is not None and not ctx.check:
            pending = unconverged(ctx)
            if pending:
                raise StepError(f"tools or collections are not at the chosen lockfile: {'; '.join(pending[:3])}")
        current, damaged = _current_pin(ctx, choice)
        changes = _pin_changes(choice, current, damaged)
        if choice.pin is None:
            number = self._next(ctx, choice)
            if number is not None:
                detail = f"lockfile {choice.sha256[:12]}, package {__version__}"
                changes.append(Change("record", f"generation {number}", detail))
        return tuple(changes)

    def _record(self, ctx: SetupContext, choice: LockChoice) -> None:
        number = self._next(ctx, choice)
        if number is None:
            return
        lock = choice.lock
        record = Generation(
            generation=number,
            created_at=ctx.now(),
            actor=ctx.actor,
            run_id=ctx.run_id,
            lockfile_sha256=choice.sha256,
            package_version=__version__,
            tools={tool_id: tool.version for tool_id, tool in sorted(lock.tools.items())},
            collections={name: c.version for name, c in sorted(lock.collections.items())},
        )
        record_generation(ctx.home, record, lock)

    def _ledger(self, ctx: SetupContext, action: str, generation: int | None, digest: str) -> None:
        append_entry(
            ctx.home.ledger_file,
            actor=ctx.actor,
            action=action,
            subject=f"generation {generation}" if generation else "pin",
            detail={"generation": generation, "lockfile_sha256": digest, "run_id": ctx.run_id},
        )

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        choice = _choice(ctx)
        actions = {change.action for change in changes}
        if "unpin" in actions:
            current, _ = _current_pin(ctx, choice)
            self._ledger(ctx, LOCKFILE_UNPINNED, current.generation if current else None, choice.sha256)
            write_pin(ctx.home, None)
        if "record" in actions:
            self._record(ctx, choice)
        if "pin" in actions and choice.pin is not None:
            self._ledger(ctx, LOCKFILE_PINNED, choice.pin.generation, choice.pin.lockfile_sha256)
            write_pin(ctx.home, choice.pin)
        try:
            prune(ctx.home)
        except (OSError, PostureError) as exc:
            raise StepError(f"pruning old generations failed: {exc}") from exc

    def describe(self, ctx: SetupContext) -> str:
        choice = _choice(ctx)
        if choice.pin is not None:
            when = choice.pin.pinned_at.strftime("%Y-%m-%d %H:%M UTC")
            return f"pinned to generation {choice.pin.generation} by {choice.pin.actor} at {when}; {UPGRADE_HINT}"
        generations = list_generations(ctx.home)
        newest = generations[-1].generation if generations else "none"
        return f"generation {newest}: this release's lockfile ({choice.sha256[:12]}), package {__version__}"

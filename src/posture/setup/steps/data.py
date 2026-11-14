"""Step 11 (plan §17.6): the vulnerability databases scans match against (src/posture/data).

Probe: each database's build time against `data_sources.<db>.max_age_hours`. Apply: download it
(from the configured mirror when set), with the tool store's verified binaries. Several GB:
`--skip-steps data` leaves it to `crowdsentinel posture data refresh` (scans refuse stale data).
"""

from __future__ import annotations

from src.posture.data.vulndb import SCANNER_TOOLS, DataError, VulnDb, record_refresh
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.steps.config import planned_config
from src.posture.toolstore.store import ToolStore


class DataStep(Step):
    id = "data"
    requires = ("tool_store",)

    def _db(self, ctx: SetupContext) -> VulnDb:
        config = planned_config(ctx)
        return VulnDb(ctx.home, config.data_sources, ctx.active_lock, config.tool_store)

    def skip_reason(self, ctx: SetupContext) -> str | None:
        lock = ctx.active_lock
        if not set(SCANNER_TOOLS) <= set(lock.tools):
            return "no CVE scanners in the lockfile"
        store = ToolStore(ctx.home, lock, planned_config(ctx).tool_store)
        states = {s.tool_id: s.state for s in store.status()}
        if any(states.get(tool) != "installed" for tool in SCANNER_TOOLS):
            return "the scanners are not installed (tool_store); `crowdsentinel posture data refresh` once they are"
        return None

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        now = ctx.now()
        return tuple(
            Change("refresh", s.tool, s.problem(now) or f"older than {s.max_age}")
            for s in self._db(ctx).status(ctx.run)
            if not s.fresh(now)
        )

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        try:
            done = self._db(ctx).refresh(ctx.run, tuple(change.target for change in changes))
        except DataError as exc:
            record_refresh(ctx.home, ctx.actor, exc.refreshed)  # the first may have succeeded
            raise StepError(str(exc)) from exc
        except Exception as exc:
            raise StepError(str(exc)) from exc
        record_refresh(ctx.home, ctx.actor, done)

    def describe(self, ctx: SetupContext) -> str:
        now = ctx.now()
        ages = [
            f"{s.tool} {(now - s.built).total_seconds() / 3600:.1f}h" for s in self._db(ctx).status(ctx.run) if s.built
        ]
        return f"vulnerability data fresh ({', '.join(ages)})"

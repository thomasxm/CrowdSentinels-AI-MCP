"""Step 11: the vulnerability databases scans match against (src/posture/data) and
the prioritisation feeds (src/posture/enrich/feeds.py).

Probe: each database's build time against `data_sources.<db>.max_age_hours`, each feed's against
`data_sources.feeds.<feed>.max_age_hours`. Apply: download what is stale (from the configured
mirrors when set). Skipped until the tool store's scanners are installed. Several GB:
`--skip-steps data` leaves it to `crowdsentinel posture data refresh` (scans refuse stale data).
"""

from __future__ import annotations

from datetime import datetime

from src.posture.data.vulndb import SCANNER_TOOLS, DataError, VulnDb, record_refresh
from src.posture.enrich.feeds import FEEDS, FeedError, Feeds
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.steps.config import planned_config
from src.posture.toolstore.store import ToolStore


class DataStep(Step):
    id = "data"
    requires = ("tool_store",)

    def _db(self, ctx: SetupContext) -> VulnDb:
        config = planned_config(ctx)
        return VulnDb(ctx.home, config.data_sources, ctx.active_lock, config.tool_store)

    def _feeds(self, ctx: SetupContext) -> Feeds:
        return Feeds(ctx.home, planned_config(ctx).data_sources.feeds)

    def _scanners_ready(self, ctx: SetupContext) -> bool:
        lock = ctx.active_lock
        if not set(SCANNER_TOOLS) <= set(lock.tools):
            return False
        states = {s.tool_id: s.state for s in ToolStore(ctx.home, lock, planned_config(ctx).tool_store).status()}
        return all(states.get(tool) == "installed" for tool in SCANNER_TOOLS)

    def skip_reason(self, ctx: SetupContext) -> str | None:
        if ctx.settings.bundle is not None:
            return ("an offline bundle holds no vulnerability data yet: point data_sources at your mirrors, "
                    "then `crowdsentinel posture data refresh`")  # fmt: skip
        if not self._scanners_ready(ctx):  # the feeds only enrich what the scanners find
            return "the scanners are not installed (tool_store); `crowdsentinel posture data refresh` once they are"
        return None

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        now = ctx.now()
        changes = [
            Change("refresh", s.tool, s.problem(now) or f"older than {s.max_age}")
            for s in self._db(ctx).status(ctx.run)
            if not s.fresh(now)
        ]
        feeds = self._feeds(ctx)
        wanted = feeds.default_feeds()  # msrc only once someone fetched it for Windows hosts
        changes += [
            Change("refresh", f.feed, f.to_dict(now)["detail"] or f"older than {f.max_age}")
            for f in feeds.status()
            if f.feed in wanted and not f.fresh(now)
        ]
        return tuple(changes)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        targets = {change.target for change in changes}
        databases = tuple(t for t in SCANNER_TOOLS if t in targets)
        feeds = tuple(f for f in FEEDS if f in targets)
        try:
            if databases:
                record_refresh(ctx.home, ctx.actor, self._db(ctx).refresh(ctx.run, databases))
            if feeds:
                installed = self._feeds(ctx).refresh(ctx.now(), feeds)
                record_refresh(ctx.home, ctx.actor, [f["feed"] for f in installed], detail={"feeds": installed})
        except (DataError, FeedError) as exc:
            record_refresh(ctx.home, ctx.actor, exc.refreshed)  # the first may have succeeded
            raise StepError(str(exc)) from exc
        except Exception as exc:
            raise StepError(str(exc)) from exc

    def describe(self, ctx: SetupContext) -> str:
        now = ctx.now()

        def age(built: datetime | None) -> str:
            return f"{(now - built).total_seconds() / 3600:.1f}h" if built else "missing"

        databases = [f"{s.tool} {age(s.built)}" for s in self._db(ctx).status(ctx.run)]
        feeds = [f"{f.feed} {age(f.built)}" for f in self._feeds(ctx).status()]
        return f"vulnerability data fresh ({', '.join(databases + feeds)})"

"""Step 11: the vulnerability databases scans match against (src/posture/data) and
the prioritisation feeds (src/posture/enrich/feeds.py).

Probe: each database's build time against `data_sources.<db>.max_age_hours`, each feed's against
`data_sources.feeds.<feed>.max_age_hours`. Apply: download what is stale (from the configured
mirrors when set). Skipped until the tool store's scanners are installed. Several GB:
`--skip-steps data` leaves it to `crowdsentinel posture data refresh` (scans refuse stale data).
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from src.posture import bundle_data
from src.posture.data.vulndb import SCANNER_TOOLS, DataError, VulnDb, record_refresh
from src.posture.enrich.feeds import FEEDS, FeedError, Feeds
from src.posture.errors import PostureError
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.steps.config import planned_config
from src.posture.toolstore.store import ToolStore
from src.shared.download import DownloadError


def _download_failure(exc: BaseException) -> str | None:
    """The reason when exc comes from a download that did not complete (publisher or mirror down,
    timed out, too large), else None: the data arrived and was refused, or could not be read."""
    cause = exc.__cause__
    while cause is not None:
        if isinstance(cause, DownloadError):
            return str(cause)
        cause = cause.__cause__
    return None


class DataStep(Step):
    id = "data"
    requires = ("tool_store",)

    # Feeds this run could not download, with the reason. Tied to the run's context, so the next run
    # (also inside a long-lived MCP server) tries them again.
    _not_downloaded: tuple[SetupContext | None, dict[str, str]] = (None, {})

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
        bundle = ctx.settings.bundle
        if bundle is not None and not (bundle / bundle_data.DATA).is_dir():
            return ("this bundle holds no vulnerability data (built with --no-data): point data_sources at your "
                    "mirrors, then `crowdsentinel posture data refresh`")  # fmt: skip
        if not self._scanners_ready(ctx):  # the feeds only enrich what the scanners find
            return "the scanners are not installed (tool_store); `crowdsentinel posture data refresh` once they are"
        return None

    def _bundle_plan(self, ctx: SetupContext, bundle: Path) -> tuple[Change, ...]:
        """Whatever the (verified) bundle carries that is newer than what is installed, or missing."""
        installed = {s.tool: s.built for s in self._db(ctx).status(ctx.run)}
        installed |= {f"feed:{f.feed}": f.built for f in self._feeds(ctx).status()}
        manifest = bundle_data.manifest_of(bundle)
        shas = {f"feed:{f.feed}": f.sha256 for f in self._feeds(ctx).status()}
        raw_data = manifest.get("data")
        data = raw_data if isinstance(raw_data, dict) else {}
        raw_listed = data.get("feeds")
        listed = raw_listed if isinstance(raw_listed, dict) else {}
        offered_shas = {
            f"feed:{name}": entry.get("sha256") for name, entry in listed.items() if isinstance(entry, dict)
        }
        changes = []
        for item, built in bundle_data.offered(bundle, manifest):
            current = installed.get(item)
            amended = built == current and offered_shas.get(item) not in (None, shas.get(item))  # same time, new data
            if built is None or current is None or built > current or amended:
                when = built.isoformat() if built else "unknown"
                changes.append(Change("import", item, f"from the bundle, built {when} (installed: "
                                      f"{current.isoformat() if current else 'none'})"))  # fmt: skip
        return tuple(changes)

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        if ctx.settings.bundle is not None:
            return self._bundle_plan(ctx, ctx.settings.bundle)
        now = ctx.now()
        changes = [
            Change("refresh", s.tool, s.problem(now) or f"older than {s.max_age}")
            for s in self._db(ctx).status(ctx.run)
            if not s.fresh(now)
        ]
        feeds = self._feeds(ctx)
        wanted = feeds.default_feeds()  # msrc only once someone fetched it for Windows hosts
        run, not_downloaded = self._not_downloaded
        failed = not_downloaded if run is ctx else {}
        changes += [
            Change("refresh", f.feed, f.to_dict(now)["detail"] or f"older than {f.max_age}")
            if f.feed not in failed
            else Change(
                "refresh",
                f.feed,
                f"download failed: {failed[f.feed]}; retry with `crowdsentinel posture data refresh --feed {f.feed}`",
                manual=True,  # the step lands MANUAL (exit 4), not FAILED: nothing is wrong with the host
            )
            for f in feeds.status()
            if f.feed in wanted and not f.fresh(now)
        ]
        return tuple(changes)

    def _refresh_feeds(self, ctx: SetupContext, feeds: tuple[str, ...]) -> None:
        """Each feed on its own, so one unreachable publisher does not hold back the others. A download
        that did not complete is left for the operator; data that arrived and was refused (forged,
        shrunken, replayed, future-dated) fails the step."""
        installed: list[dict[str, Any]] = []
        not_downloaded: dict[str, str] = {}
        try:
            for feed in feeds:
                try:
                    installed += self._feeds(ctx).refresh(ctx.now(), (feed,))
                except FeedError as exc:
                    reason = _download_failure(exc)
                    if reason is None:
                        raise
                    not_downloaded[feed] = reason
        finally:
            self._not_downloaded = (ctx, not_downloaded)
            record_refresh(ctx.home, ctx.actor, [f["feed"] for f in installed], detail={"feeds": installed})

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        if ctx.settings.bundle is not None:
            try:
                done = bundle_data.import_items(ctx.home, ctx.settings.bundle, tuple(c.target for c in changes),
                                                self._db(ctx), self._feeds(ctx), ctx.run, ctx.now())  # fmt: skip
            except bundle_data.DataImportError as exc:  # what was put in place before the refusal is ledgered
                record_refresh(ctx.home, ctx.actor, [d["item"] for d in exc.imported],
                               detail={"source": "bundle", "items": list(exc.imported)})  # fmt: skip
                raise StepError(str(exc)) from exc
            except PostureError as exc:
                raise StepError(str(exc)) from exc
            record_refresh(ctx.home, ctx.actor, [d["item"] for d in done], detail={"source": "bundle", "items": done})
            return
        targets = {change.target for change in changes}
        databases = tuple(t for t in SCANNER_TOOLS if t in targets)
        feeds = tuple(f for f in FEEDS if f in targets)
        try:
            if databases:
                record_refresh(ctx.home, ctx.actor, self._db(ctx).refresh(ctx.run, databases))
            if feeds:
                self._refresh_feeds(ctx, feeds)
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

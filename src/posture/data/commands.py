"""`posture data status|refresh`: the scanners' vulnerability databases and the prioritisation
feeds (KEV, EPSS, Vulnrichment). Scans need fresh databases; feeds only make findings richer, so
stale feeds are reported, never a reason to refuse a scan."""

from __future__ import annotations

from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.data.vulndb import DataError, VulnDb, record_refresh
from src.posture.enrich.feeds import FeedError, Feeds
from src.posture.service import ServiceContext, active_lock
from src.posture.setup.engine import run_command

PARTS = ("databases", "feeds")


def vulndb(ctx: ServiceContext) -> VulnDb:
    config = load_posture_config(ctx.home).config
    return VulnDb(ctx.home, config.data_sources, active_lock(ctx), config.tool_store)


def feeds(ctx: ServiceContext) -> Feeds:
    return Feeds(ctx.home, load_posture_config(ctx.home).config.data_sources.feeds)


def data_status(ctx: ServiceContext) -> dict[str, Any]:
    now = ctx.now()
    databases = [{**s.to_dict(now), "kind": "database"} for s in vulndb(ctx).status(run_command)]
    store = feeds(ctx)
    feed_rows = [{**f.to_dict(now), "kind": "feed"} for f in store.status()]
    wanted = set(store.default_feeds())  # an opt-in feed (msrc, vuxml) never fetched does not count
    return {
        "fresh": all(row["fresh"] for row in databases + feed_rows if row["kind"] == "database" or row["db"] in wanted),
        "scan_ready": all(row["fresh"] for row in databases),
        "databases": databases + feed_rows,
    }


def data_refresh(
    ctx: ServiceContext, actor: str, parts: tuple[str, ...] = PARTS, only_feeds: tuple[str, ...] = ()
) -> dict[str, Any]:
    """Download the databases and/or feeds (from the configured mirrors; `only_feeds`: just these
    feeds); every one replaced is recorded in the ledger, also when a later one failed."""
    refreshed: list[str] = []
    try:
        if "databases" in parts:
            done = vulndb(ctx).refresh(run_command)
            record_refresh(ctx.home, actor, done)
            refreshed += done
        if "feeds" in parts:
            installed = feeds(ctx).refresh(ctx.now(), *([only_feeds] if only_feeds else []))
            record_refresh(ctx.home, actor, [f["feed"] for f in installed], detail={"feeds": installed})
            refreshed += [f["feed"] for f in installed]
    except (DataError, FeedError) as exc:
        record_refresh(ctx.home, actor, exc.refreshed)
        raise
    return {**data_status(ctx), "refreshed": refreshed}

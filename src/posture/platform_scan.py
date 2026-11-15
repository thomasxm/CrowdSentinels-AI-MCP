"""The os_packages collectors that match on the controller against one feed: Windows (feed
`msrc`, src/posture/windows.py) and FreeBSD (feed `vuxml`, src/posture/freebsd.py).

Each runs one read-only playbook as the scan identity, judges every reached host on its own (a
bad host gives a row, never an exception that stops the others) and ingests one findings batch
from the scanner named after the feed. Missing or stale feed data refuses the scan before any
host is contacted, as Linux scans refuse stale Trivy/Grype data.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.posture.config.loader import load_posture_config
from src.posture.enrich.feeds import Feeds, db_path
from src.posture.inventory.models import Host
from src.posture.service import PostureError, ServiceContext, ingest_batch

Judged = tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any] | None]  # row, findings, coverage


@dataclass(frozen=True)
class FeedScan:
    playbook: str
    scanner: str  # the feed, and the scanner the findings are from
    data: str  # what the feed is, for messages ("Microsoft security update data")
    open_feed: Callable[[Path], sqlite3.Connection]
    judge: Callable[[Any, Host, dict[str, Any]], Judged]  # (feed db, host, its collected outputs)

    @property
    def hint(self) -> str:
        return f"`crowdsentinel posture data refresh --feed {self.scanner}`"


def row(host: Host, status: str, detail: str | None, count: int = 0, layer: str = "os_packages") -> dict[str, Any]:
    return {"host": host.name, "layer": "os_packages", "status": status, "detail": detail,
            "findings": {layer: count} if count else {}}  # fmt: skip


def feed_problem(ctx: ServiceContext, spec: FeedScan) -> tuple[str | None, str]:
    """(why the feed data cannot be used, or None; the data's date as the scanner version)."""
    config = load_posture_config(ctx.home).config
    status = next(s for s in Feeds(ctx.home, config.data_sources.feeds).status() if s.feed == spec.scanner)
    if status.built is None:
        return f"no {spec.data}: {spec.hint}", "unknown"
    if not status.fresh(ctx.now()):
        if status.built > ctx.now():
            return (
                f"{spec.data} dated in the future ({status.built.isoformat()}): check the controller clock",
                "unknown",
            )
        return f"{spec.data} older than {status.max_age}: {spec.hint}", "unknown"
    return None, status.built.date().isoformat()


def scan(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str, spec: FeedScan, run: Callable[..., Any]
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary). `run` is service._recorded_run."""
    problem, version = feed_problem(ctx, spec)
    if problem:
        return {"status": "not_run"}, problem, [row(h, "not_run", problem) for h in hosts], {}
    outcome, warning = run(ctx, selection, spec.playbook, hosts, actor, {})
    rows = [{**r.to_dict(), "layer": "os_packages"} for r in outcome.hosts if r.status != "ok"]
    if outcome.status == "scope_violation" or outcome.unexpected_hosts:
        return outcome.summary(), "the run touched hosts outside the selection: nothing it collected is used", rows, {}
    findings, coverage = [], []
    reached = [h for h in hosts if h.name in {r.host for r in outcome.hosts if r.status == "ok"}]
    try:
        with closing(spec.open_feed(db_path(ctx.home, spec.scanner))) as db:
            for host in reached:
                judged, found, covered = spec.judge(db, host, outcome.outputs.get(host.name, {}))
                rows.append(judged)
                findings += found
                coverage += [covered] if covered else []
    except sqlite3.Error as exc:  # the feed itself is unreadable: every reached host says so
        names = {h.name for h in reached}
        rows = [r for r in rows if r["host"] not in names] + [
            row(h, "failed", f"{spec.scanner} data unreadable: {exc}") for h in reached
        ]
        return outcome.summary(), f"{spec.scanner} data unreadable ({exc}): {spec.hint}", rows, {}
    if not coverage:
        return outcome.summary(), warning, rows, {}
    batch = {"batch_version": 1, "run_id": f"{outcome.run_id}-{spec.scanner}",
             "scanner": {"name": spec.scanner, "version": version}, "observed_at": ctx.now().isoformat(),
             "coverage": coverage, "findings": findings}  # fmt: skip
    try:
        ingested = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(),
                                f"posture scan {outcome.run_id} ({spec.scanner})", actor, sync=False)  # fmt: skip
        summary = {"status": ingested["status"], "counts": ingested["counts"], "warning": ingested["warning"]}
    except PostureError as exc:
        summary = {"status": "failed", "counts": {}, "warning": str(exc)}
    return outcome.summary(), warning, rows, {spec.scanner: summary}

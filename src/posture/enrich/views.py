"""Findings as people read them: with `posture.risk`, and filterable by it.

Risk is not stored (it changes with the feeds), so risk filters cannot run in SQL: with any of
them, the findings matching the other filters are read most severe first (at most
MAX_CANDIDATES), enriched, filtered, then paginated. When that cap cut the candidates short the
result has `truncated_at`, and `total`/`counts` are lower bounds; narrow the other filters.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from src.posture.config.models import PostureConfig
from src.posture.enrich.risk import Enricher, due_within
from src.posture.findings.store import MAX_PAGE, Filters, FindingsStore
from src.posture.home import PostureHome

MAX_CANDIDATES = 20_000
DECISIONS = ("track", "track*", "attend", "act")


@dataclass(frozen=True)
class RiskFilters:
    kev_only: bool = False
    decisions: tuple[str, ...] = ()
    due_within_days: int | None = None

    def active(self) -> bool:
        return self.kev_only or bool(self.decisions) or self.due_within_days is not None

    def to_dict(self) -> dict[str, Any]:
        return {"kev_only": self.kev_only, "decisions": list(self.decisions), "due_within_days": self.due_within_days}


def risk_filters(
    kev_only: bool = False, decisions: tuple[str, ...] = (), due_within_days: int | None = None
) -> RiskFilters:
    """Validated risk filters shared by the CLI and MCP."""
    from src.posture.errors import FindingsError

    unknown = [d for d in decisions if d.lower() not in DECISIONS]
    if unknown:
        raise FindingsError(f"unknown SSVC decision {unknown[0]!r} (one of {', '.join(DECISIONS)})")
    if due_within_days is not None and not 0 <= due_within_days <= 3650:
        raise FindingsError("due-within must be 0..3650 days")
    return RiskFilters(kev_only, tuple(d.lower() for d in decisions), due_within_days)


def keep(finding: dict[str, Any], wanted: RiskFilters, now: datetime) -> bool:
    """Whether `finding` (with posture.risk) passes the risk filters."""
    risk = finding["posture"].get("risk")
    if wanted.kev_only and not ((risk or {}).get("kev") or {}).get("listed"):
        return False
    if wanted.decisions and ((risk or {}).get("ssvc") or {}).get("decision") not in wanted.decisions:
        return False
    return wanted.due_within_days is None or due_within(risk, now, wanted.due_within_days)


def query(
    home: PostureHome, config: PostureConfig, filters: Filters, wanted: RiskFilters, now: datetime
) -> dict[str, Any]:
    """`FindingsStore.query`, each finding with its risk; with risk filters, filtered by them."""
    store = FindingsStore(home.findings_db)
    with Enricher(home, config, now) as enricher:
        if not wanted.active():
            result = store.query(config.tenant, filters)
            return {**result, "findings": [enricher.enrich(f) for f in result["findings"]]}
        candidates, truncated, offset = [], False, 0
        while True:
            page = store.query(config.tenant, replace(filters, limit=MAX_PAGE, offset=offset))
            candidates += page["findings"]
            offset += MAX_PAGE
            if offset >= page["total"]:
                break
            if offset >= MAX_CANDIDATES:
                truncated = True
                break
        kept = [f for f in (enricher.enrich(c) for c in candidates) if keep(f, wanted, now)]
    shown = kept[filters.offset : filters.offset + max(1, min(filters.limit, MAX_PAGE))]
    by_state: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for finding in kept:
        state, severity = finding["posture"]["state"], (finding.get("vulnerability") or {}).get("severity", "unknown")
        by_state[state] = by_state.get(state, 0) + 1
        by_severity[severity] = by_severity.get(severity, 0) + 1
    return {
        "total": len(kept),
        "offset": filters.offset,
        "limit": filters.limit,
        "returned": len(shown),
        "counts": {"by_state": by_state, "by_severity": by_severity},
        "findings": shown,
        **({"truncated_at": MAX_CANDIDATES} if truncated else {}),
    }


def show(home: PostureHome, config: PostureConfig, finding: dict[str, Any], now: datetime) -> dict[str, Any]:
    with Enricher(home, config, now) as enricher:
        return enricher.enrich(finding)

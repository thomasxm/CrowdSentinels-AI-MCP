"""SLA policy packs besides BOD 26-04 (plan §9.3): data in posture.yaml, not code.

- `pci-dss-4` (PCI DSS v4.0.1, Requirement 6.3.3): patches for *critical* vulnerabilities,
  "identified according to the risk ranking process at Requirement 6.3.1", are installed within
  one month of release; all others "within an appropriate time frame as determined by the
  entity". So:
  - critical, as the organisation ranks it: `risk.sla_pci.critical_severities` (default:
    critical), and a CISA KEV listing when `critical_kev` (default on), are due one calendar
    month from the start;
  - the rest are due after `risk.sla_pci.other_days` when the organisation sets it, and have no
    due date otherwise (posture does not invent the entity's time frame).
- `custom`: the organisation's own days by SSVC decision and by severity; the sooner applies, and
  a KEV catalogue due date when it is sooner still (`kev_due_date`, on by default).

Posture does not know when a patch was released: the clock starts at the finding's first sighting,
or its KEV listing when that came first. Scanning at least as often as the shortest window keeps
the difference small.
"""

from __future__ import annotations

import calendar
from datetime import date, timedelta
from typing import Any

PCI_POLICY, CUSTOM_POLICY = "pci-dss-4", "custom"


def _day(value: Any) -> date | None:
    """A feed's date, or None when it is not one (a bad feed value never breaks a listing)."""
    try:
        return date.fromisoformat(str(value)[:10]) if value else None
    except ValueError:
        return None


def add_month(start: date) -> date:
    """The same day next month, or that month's last day (Jan 31 -> Feb 28)."""
    year, month = (start.year + 1, 1) if start.month == 12 else (start.year, start.month + 1)
    return start.replace(year=year, month=month, day=min(start.day, calendar.monthrange(year, month)[1]))


def pci(settings: Any, severity: str, kev: dict | None, start: date | None) -> dict[str, Any]:
    critical = severity in settings.critical_severities or (settings.critical_kev and kev is not None)
    if critical:
        timeline, due = "1 month (critical, Req. 6.3.3)", add_month(start) if start else None
    elif settings.other_days is not None:
        timeline = f"{settings.other_days} days (entity-defined, Req. 6.3.3)"
        due = start + timedelta(days=settings.other_days) if start else None
    else:
        timeline, due = "entity-defined (risk.sla_pci.other_days not set)", None
    return {"policy": PCI_POLICY, "timeline": timeline, "critical": critical,
            "start": start.isoformat() if start else None, "due": due.isoformat() if due else None}  # fmt: skip


def custom(settings: Any, severity: str, decision: str | None, kev: dict | None, start: date | None) -> dict:
    candidates: list[tuple[date, str]] = []
    if start is not None:
        if decision in settings.by_decision:
            candidates.append((start + timedelta(days=settings.by_decision[decision]), f"SSVC {decision}"))
        if severity in settings.by_severity:
            candidates.append((start + timedelta(days=settings.by_severity[severity]), f"severity {severity}"))
    kev_due = _day(kev.get("due_date")) if settings.kev_due_date and kev is not None else None
    if kev_due is not None:
        candidates.append((kev_due, "KEV due date"))
    due, basis = min(candidates) if candidates else (None, "no mapping applies (risk.sla_custom)")
    return {"policy": CUSTOM_POLICY, "timeline": basis, "start": start.isoformat() if start else None,
            "due": due.isoformat() if due else None}  # fmt: skip

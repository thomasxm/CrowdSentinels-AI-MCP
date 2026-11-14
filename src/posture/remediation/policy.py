"""When an approved plan may be applied (plan §7.7, §10.2): maintenance windows and freezes (UTC)."""

from __future__ import annotations

from datetime import datetime, time, timedelta
from typing import Any

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _clock(text: str) -> time:
    hours, minutes = text.split(":")
    return time(int(hours), int(minutes))


def in_window(now: datetime, windows: tuple[Any, ...]) -> bool:
    """True when `now` (UTC) is inside one window; no windows means any time. A window whose end
    is before its start runs past midnight and belongs to the day it starts."""
    if not windows:
        return True
    today, yesterday, moment = DAYS[now.weekday()], DAYS[(now - timedelta(days=1)).weekday()], now.time()
    for window in windows:
        start, end = _clock(window.start), _clock(window.end)
        if start <= end and today in window.days and start <= moment < end:
            return True
        if start > end and ((today in window.days and moment >= start) or (yesterday in window.days and moment < end)):
            return True
    return False


def frozen(now: datetime, freezes: tuple[Any, ...]) -> str | None:
    """The reason of the freeze period `now` falls in, or None."""
    day = now.date()
    return next((f.reason for f in freezes if f.start <= day <= f.end), None)

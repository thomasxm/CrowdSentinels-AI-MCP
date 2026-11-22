"""Posture operations an MCP client runs as jobs (owner, 2026-11-15: "everything should be known by
AI via MCP"): what `crowdsentinel posture check-access | tools install | data refresh | sbom
rematch | network discover | findings sync` do on the CLI, queued like scans because they contact
hosts or the network and can take minutes (src/posture/jobs.py). Each request is validated when it
is queued and again when it runs; each run is in the ledger with the caller. None of them changes a
host or widens the scope; check-access passes IR holds only with a person's signed grant
(src/posture/gated.py), resolved before the job is queued.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from src.posture.errors import PostureError
from src.posture.service import ServiceContext

KINDS = ("check_access", "tools_install", "data_refresh", "sbom_rematch", "network_discover", "findings_sync",
         "bundle_build", "executor_sync", "webhooks_deliver", "webhook_test")  # fmt: skip
PLATFORMS = ("linux-x86_64", "linux-aarch64")
PARTS = ("databases", "feeds")
SCANNERS = ("trivy", "grype")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,127}")
_INVESTIGATION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")  # as the IR holds schema allows


class OperationError(PostureError):
    """An operation request is malformed."""


def _names(values: Any, field: str, limit: int = 200, pattern: re.Pattern[str] = _NAME) -> list[str]:
    if values is None:
        return []
    if not isinstance(values, (list, tuple)) or len(values) > limit:
        raise OperationError(f"{field}: a list of at most {limit} names")
    names = [str(v) for v in values]
    bad = [n for n in names if not pattern.fullmatch(n)]
    if bad:
        raise OperationError(f"{field}: not a name posture uses: {bad[0][:60]!r}")
    return list(dict.fromkeys(names))


def _check_access(request: dict[str, Any]) -> dict[str, Any]:
    selector = str(request.get("selector") or "")
    if not selector or len(selector) > 256:
        raise OperationError("selector: all | group:<name> | host:<name> | handoff:<id>")
    held = _names(request.get("acknowledged"), "acknowledged", 50, _INVESTIGATION)
    until = request.get("acknowledged_until")
    if until is not None and not isinstance(until, str):
        raise OperationError("acknowledged_until: when the hold grant ends (ISO 8601)")
    return {"selector": selector, "acknowledged": held, "acknowledged_until": until if held else None}


def _tools_install(request: dict[str, Any]) -> dict[str, Any]:
    tools = _names(request.get("tools"), "tools", 50)
    if not tools:
        raise OperationError("tools: one or more tool or content pack names from `posture_tools_list`")
    return {"tools": tools}


def _data_refresh(request: dict[str, Any]) -> dict[str, Any]:
    parts = _names(request.get("parts") or list(PARTS), "parts", 2)
    if any(p not in PARTS for p in parts):
        raise OperationError(f"parts: {' and/or '.join(PARTS)}")
    return {"parts": parts, "feeds": _names(request.get("feeds"), "feeds", 20)}


def _sbom_rematch(request: dict[str, Any]) -> dict[str, Any]:
    scanners = _names(request.get("scanners") or list(SCANNERS), "scanners", 2)
    if any(s not in SCANNERS for s in scanners):
        raise OperationError("scanners: trivy and/or grype")
    return {"hosts": _names(request.get("hosts"), "hosts"), "scanners": scanners}


def _findings_sync(request: dict[str, Any]) -> dict[str, Any]:
    return {"full": bool(request.get("full"))}


def _bundle_build(request: dict[str, Any]) -> dict[str, Any]:
    name, platform, python = (str(request.get(k) or "") for k in ("name", "platform", "python"))
    from src.posture.bundle import BUNDLE_NAME

    if not BUNDLE_NAME.fullmatch(name) or name in (".", ".."):
        raise OperationError("name: letters, digits, . _ - (the bundle's name under <posture home>/bundles/)")
    if platform not in PLATFORMS or not re.fullmatch(r"3\.1[0-9]", python):
        raise OperationError("platform: linux-x86_64 or linux-aarch64; python: e.g. 3.13")
    feeds = request.get("feeds") or []
    if not isinstance(feeds, list) or not set(feeds) <= {"msrc", "vuxml"}:
        raise OperationError("feeds: msrc and/or vuxml (the opt-in feeds)")
    return {"name": name, "platform": platform, "python": python, "data": request.get("data") is not False,
            "feeds": sorted(set(feeds)), "ee": request.get("ee") is not False}  # fmt: skip


def _webhook(kind: str, request: dict[str, Any]) -> dict[str, Any]:
    name = request.get("name")
    now = bool(request.get("now")) if kind == "webhooks_deliver" else False
    if name is None and kind == "webhooks_deliver":
        return {"name": None, "now": now}
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", name):
        raise OperationError("name: a webhook name from posture.yaml")
    return {"name": name, "now": now}


_CHECKS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "check_access": _check_access,
    "tools_install": _tools_install,
    "data_refresh": _data_refresh,
    "sbom_rematch": _sbom_rematch,
    "findings_sync": _findings_sync,
    "bundle_build": _bundle_build,
}


def validate(kind: str, request: dict[str, Any]) -> dict[str, Any]:
    """The request as the job stores it; raises OperationError."""
    if kind not in KINDS:
        raise OperationError(f"unknown operation {kind!r}")
    if kind in ("webhooks_deliver", "webhook_test"):
        return _webhook(kind, request)
    check = _CHECKS.get(kind)
    return check(request) if check is not None else {}


def run(ctx: ServiceContext, kind: str, request: dict[str, Any], actor: str) -> dict[str, Any]:
    """Run one queued operation; the job keeps what this returns."""
    from src.posture import service

    checked = validate(kind, request)
    if kind == "check_access":
        from src.posture.gated import holds_current

        holds_current(ctx, checked["acknowledged_until"])
        return service.check_access(ctx, checked["selector"], actor, frozenset(checked["acknowledged"]))
    if kind == "tools_install":
        return service.tools_install(ctx, tuple(checked["tools"]), actor)
    if kind == "data_refresh":
        from src.posture.data import commands

        feeds = tuple(checked["feeds"])
        parts = ("feeds",) if feeds else tuple(checked["parts"])
        return commands.data_refresh(ctx, actor, parts, feeds)
    if kind == "sbom_rematch":
        from src.posture import rematch

        return rematch.rematch(ctx, actor, tuple(checked["hosts"]), tuple(checked["scanners"]))
    if kind == "network_discover":
        from src.posture.discovery import discover

        return discover(ctx, actor)
    if kind == "executor_sync":
        from src.posture.config.loader import load_posture_config
        from src.posture.executors import semaphore_sync

        return semaphore_sync.sync(load_posture_config(ctx.home).config.executor.semaphore)
    if kind == "webhooks_deliver":
        from src.posture import webhooks

        return webhooks.deliver(ctx, only=checked["name"], force=checked.get("now", False))
    if kind == "webhook_test":
        from src.posture import webhooks

        return webhooks.test(ctx, checked["name"], actor)
    if kind == "bundle_build":
        from src.posture import bundle

        target = bundle.home_bundle(ctx, checked["name"])
        return bundle.build(ctx, target, checked["platform"], checked["python"], data=checked.get("data", True),
                            feeds=tuple(checked.get("feeds", ())), ee=checked.get("ee", True))  # fmt: skip
    return service.findings_sync(ctx, actor, full=checked["full"])

"""OS end-of-life status (plan §6.3 "EOL status", pattern 3): no host contact, run after a scan
and after every re-match, so a host crosses its OS's end of support without a new login.

The OS comes from the host's stored inventory (src/posture/sboms.py, Trivy's OS component, e.g.
`debian 12.15`), mapped to an endoflife.date product and release cycle; the dates come from the
`endoflife` feed (src/posture/enrich/feeds.py). One finding per host and release, rule
`lifecycle.os_support` (layer `os_patches`, scanner `posture-lifecycle`), whose severity follows
the stage, so a release that gets worse is the same finding escalating, never "fixed":
- high: security support has ended (paid extended support, where the vendor sells it, is named:
  posture cannot see whether a host is covered, so it takes the stricter reading);
- medium: security support ends within EOL_WARNING_DAYS;
- low: only regular (active) support has ended.
An OS posture cannot map, or no feed data, is reported, never taken as "supported"; a host whose
OS changed to one posture cannot assess has its finding for the old release retired.
"""

from __future__ import annotations

import json
import re
from datetime import date, timedelta
from typing import Any

from src.posture import sboms
from src.posture.config.loader import load_posture_config
from src.posture.enrich.feeds import FeedReader, Feeds
from src.posture.findings.store import Filters, FindingsStore
from src.posture.service import PostureError, ServiceContext, _new_run_id, ingest_batch
from src.version import __version__

SCANNER = "posture-lifecycle"
LAYER = "os_patches"
RULE = "lifecycle.os_support"
EOL_WARNING_DAYS = 180
# Trivy OS family -> (endoflife.date product, how many version parts make the cycle)
PRODUCTS = {
    "debian": ("debian", 1),
    "ubuntu": ("ubuntu", 2),
    "rocky": ("rocky-linux", 1),
    "alma": ("almalinux", 1),
    "almalinux": ("almalinux", 1),
    "redhat": ("rhel", 1),
    "centos": ("centos", 1),
    "centos-stream": ("centos-stream", 1),
    "oracle": ("oracle-linux", 1),
    "alpine": ("alpine-linux", 2),
    "amazon": ("amazon-linux", 1),
    "fedora": ("fedora", 1),
    "sles": ("sles", 2),
    "opensuse-leap": ("opensuse", 2),
}
_VERSION = re.compile(r"\d+(?:\.\d+)*")
_AMAZON_V1 = re.compile(r"20(1\d|2[0-2])\.\d\d")  # Amazon Linux 1 (AMI) releases: 2018.03, its own cycle


def cycle_of(os_name: str) -> tuple[str, str] | None:
    """`debian 12.15` -> ("debian", "12"); `ubuntu 24.04` -> ("ubuntu", "24.04"); None if unknown."""
    family, _, version = os_name.strip().lower().partition(" ")
    mapped = PRODUCTS.get(family)
    found = _VERSION.search(version)
    if mapped is None or found is None:
        return None
    product, parts = mapped
    numbers = found.group(0).split(".")
    if product == "amazon-linux" and _AMAZON_V1.fullmatch(".".join(numbers[:2])):
        parts = 2
    if product == "sles" and len(numbers) == 1:
        numbers.append("0")  # SLES 15 GA is the feed's cycle 15.0
    return product, ".".join(numbers[:parts])


def _label(os_name: str) -> str:
    product, cycle = cycle_of(os_name) or ("os", os_name.strip().lower()[:64])
    return f"{product} {cycle}"


def _day(value: str | None) -> date | None:
    try:
        return date.fromisoformat(value) if value and value not in {"true", "false"} else None
    except ValueError:
        return None


def _finding(record: sboms.HostInventory, severity: str, title: str) -> dict[str, Any]:
    return {
        "host_id": record.host_id,
        "layer": LAYER,
        "rule": {"id": RULE, "name": "Operating system release support", "ruleset": "posture", "severity": severity},
        # the release cycle, not the point release: 12.15 -> 12.16 is the same finding
        "package": {"name": "(operating system)", "path": _label(record.os)},
        "title": title[:300],
        "confidence": "high",
    }


def _ended(record: sboms.HostInventory, eol: date | None, extended: date | None, today: date) -> str:
    when = f" on {eol}" if eol else ""
    if extended is not None and extended > today:
        return (
            f"{record.os}: security support ended{when}; fixes only with the vendor's paid extended support "
            f"(ESM/ELS/LTSS) until {extended}, none otherwise (upgrade, or confirm coverage)"
        )
    return f"{record.os}: security support ended{when}; no fixes will come (rebuild or upgrade)"


def assess(record: sboms.HostInventory, row: dict[str, Any] | None, today: date) -> tuple[str, list[dict[str, Any]]]:
    """(status, findings) for one host's OS release."""
    if row is None:
        return "unknown", []
    eol, support, extended = _day(row.get("eol")), _day(row.get("support")), _day(row.get("extended"))
    if row.get("eol") == "true" or (eol is not None and eol <= today):
        return "eol", [_finding(record, "high", _ended(record, eol, extended, today))]
    if eol is not None and eol <= today + timedelta(days=EOL_WARNING_DAYS):
        title = f"{record.os}: security support ends on {eol} ({(eol - today).days} days)"
        return "eol_soon", [_finding(record, "medium", title)]
    if row.get("support") == "false" or (support is not None and support <= today):
        until = f" until {eol}" if eol else ""
        title = f"{record.os}: regular support ended{f' on {support}' if support else ''}; security fixes only{until}"
        return "support_ended", [_finding(record, "low", title)]
    return "supported", []


def _moved(ctx: ServiceContext, tenant: str, record: sboms.HostInventory) -> bool:
    """True if the host has an active finding for a release it no longer runs."""
    if not ctx.home.findings_db.exists():
        return False
    filters = Filters(hosts=(record.host_id,), layers=(LAYER,), scanner=SCANNER, limit=10)
    found = FindingsStore(ctx.home.findings_db).query(tenant, filters)["findings"]
    return any((f.get("package") or {}).get("path") != _label(record.os) for f in found)


def _stale(ctx: ServiceContext, config: Any) -> str | None:
    """Why the endoflife data is not fresh (verdicts still stand on the dates it holds), or None."""
    status = next(s for s in Feeds(ctx.home, config.data_sources.feeds).status() if s.feed == "endoflife")
    if status.fresh(ctx.now()):
        return None
    as_of = status.built.date().isoformat() if status.built else "unknown"
    return f"endoflife data as of {as_of} is past its max age: an extension since then is not seen (refresh feeds)"


def evaluate(ctx: ServiceContext, records: list[sboms.HostInventory], actor: str, label: str) -> dict[str, Any]:
    """Assess `records` and ingest one batch; {status, counts, hosts: {name: status}, stale?}."""
    today, config = ctx.now().date(), load_posture_config(ctx.home).config
    with FeedReader(ctx.home) as reader:
        if "endoflife" not in reader.available():
            return {"status": "no endoflife data (`crowdsentinel posture data refresh --only feeds`)", "hosts": {}}
        stale = _stale(ctx, config)
        findings, coverage, hosts = [], [], {}
        for record in records:
            cycle = cycle_of(record.os)
            row = reader.lifecycle(*cycle) if cycle else None
            status, found = assess(record, row, today)
            hosts[record.host_name] = status
            findings += found
            # nothing known about this release: no claim either way, unless the host left a release
            # it has a finding for (that finding is about an OS the host no longer runs)
            if status != "unknown" or _moved(ctx, config.tenant, record):
                coverage.append(
                    {"host_id": record.host_id, "host_name": record.host_name, "layer": LAYER, "complete": True}
                )
    extra = {"stale": stale} if stale else {}
    if not coverage:
        return {"status": "nothing assessed", "hosts": hosts, **extra}
    run_id = f"{_new_run_id(ctx)}-lifecycle"
    batch = {
        "batch_version": 1,
        "run_id": run_id,
        "scanner": {"name": SCANNER, "version": __version__},
        "observed_at": ctx.now().isoformat(),
        "coverage": coverage,
        "findings": findings,
    }
    try:
        row = ingest_batch(ctx, json.dumps(batch, sort_keys=True).encode(), label, actor, sync=False)
    except PostureError as exc:
        return {"status": "failed", "error": str(exc), "hosts": hosts, "run_id": run_id, **extra}
    return {"status": row["status"], "counts": row["counts"], "hosts": hosts, "run_id": run_id, **extra}

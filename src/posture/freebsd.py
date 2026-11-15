"""The FreeBSD half of `posture scan --layer os_packages`, read-only on the host.

collect_freebsd_os.yml (scan identity, SSH, raw commands: FreeBSD has no Python) reads the
kernel and userland versions and the package list; src/posture/scanners/freebsd_os.py matches
them against FreeBSD's VuXML (feed `vuxml`, src/posture/enrich/vuxml.py) as `pkg audit` would.
Findings come from the scanner `vuxml`, layer `os_packages`. A scan refuses missing or stale
VuXML data, as Linux scans refuse stale Trivy/Grype data. Hosts are declared FreeBSD in the
inventory (`posture_platform: freebsd`) and must say so themselves (`uname -s`).
"""

from __future__ import annotations

import sqlite3
from datetime import date
from typing import Any

from src.posture import platform_scan
from src.posture.enrich.feeds import FeedReader
from src.posture.inventory.models import Host
from src.posture.scanners import freebsd_os
from src.posture.service import ServiceContext, _recorded_run

PLAYBOOK = "collect_freebsd_os.yml"
SCANNER = "vuxml"


def _support(reader: FeedReader, branch: str, today: date) -> str | None:
    """Why FreeBSD `branch` cannot be taken as supported (endoflife.date, product freebsd), or None."""
    row = reader.lifecycle("freebsd", branch)
    eol = str((row or {}).get("eol") or "")
    if row is None:
        return f"no lifecycle data for FreeBSD {branch} (`crowdsentinel posture data refresh`)"
    try:
        ended = eol == "true" or (bool(eol) and eol != "false" and date.fromisoformat(eol) <= today)
    except ValueError:
        return f"unreadable lifecycle data for FreeBSD {branch}"
    if ended:
        when = "" if eol == "true" else f" on {eol}"
        return f"FreeBSD {branch} reached its end of life{when}; advisories since then do not list it (upgrade)"
    return None


def _gaps(ctx: ServiceContext, inventory: dict[str, Any]) -> list[str]:
    """Why the result is partial (none: complete, so findings no longer seen are fixed)."""
    userland, kernel = inventory["userland"], inventory["running_kernel"]
    builds = [userland] + ([kernel] if kernel else [])
    gaps = []
    if any(b["kind"] != "RELEASE" for b in builds):
        gaps.append("the base system is not a -RELEASE build, which advisories do not list: packages only")
    with FeedReader(ctx.home) as reader:
        for branch in sorted({b["branch"] for b in builds if b["kind"] == "RELEASE"}):
            gaps += [why] if (why := _support(reader, branch, ctx.now().date())) else []
    if inventory["pkg"] == "failed":
        gaps.append("the package database could not be read (pkg query failed)")
    if inventory["dropped"]:
        gaps.append(f"{inventory['dropped']} package lines were not usable")
    return gaps


def _assess(ctx: ServiceContext, db: Any, host: Host, inventory: dict[str, Any]) -> platform_scan.Judged:
    matched = freebsd_os.matches(db, freebsd_os.subjects(inventory))
    found = freebsd_os.findings(host.host_id, matched)
    base = sum(1 for m in matched if m["kind"] == "freebsd-base")
    installed, running = inventory["installed_kernel"], inventory["running_kernel"]
    notes = ["pkg is not installed: no packages"] if inventory["pkg"] == "absent" else []
    if inventory["jailed"]:
        notes.append("a jail: its kernel is the host's (scan the host)")
    elif installed["text"] != running["text"]:
        notes.append(f"kernel {installed['text']} is installed but {running['text']} runs: reboot")
    gaps = _gaps(ctx, inventory)
    notes += [f"partial: {'; '.join(gaps)}"] if gaps else []
    kernel = f"kernel {running['text']}" if running else "jail"
    detail = (f"FreeBSD {inventory['userland']['text']} ({kernel}, {inventory['arch']}): {len(matched)} advisories "
              f"({base} base system, {len(matched) - base} packages), {len(found)} issues; "
              f"{len(inventory['packages'])} packages") + "".join(f"; {note}" for note in notes)  # fmt: skip
    coverage = {"host_id": host.host_id, "host_name": host.fqdn or host.name, "layer": freebsd_os.LAYER,
                "complete": not gaps}  # fmt: skip
    return platform_scan.row(host, "partial" if gaps else "scanned", detail[:600], len(found)), found, coverage


def _judge(ctx: ServiceContext, db: Any, host: Host, outputs: dict[str, Any]) -> platform_scan.Judged:
    """One host; whatever it sent, a row and never an exception that would stop the other hosts."""
    try:
        inventory = freebsd_os.parse_inventory(str((outputs.get("freebsd") or {}).get("stdout") or ""))
    except freebsd_os.FreebsdInventoryError as exc:
        return platform_scan.row(host, "failed", str(exc)), [], None
    try:
        return _assess(ctx, db, host, inventory)
    except (sqlite3.Error, ValueError, TypeError, KeyError) as exc:
        return (
            platform_scan.row(host, "failed", f"matching failed ({type(exc).__name__}): refresh the vuxml feed"),
            [],
            None,
        )


def scan_freebsd(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the FreeBSD hosts of os_packages."""
    spec = platform_scan.FeedScan(PLAYBOOK, SCANNER, "FreeBSD VuXML data", freebsd_os.open_feed,
                                  lambda db, host, outputs: _judge(ctx, db, host, outputs))  # fmt: skip
    return platform_scan.scan(ctx, selection, hosts, actor, spec, _recorded_run)

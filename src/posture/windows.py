"""The Windows half of `posture scan --layer os_packages`, read-only on the host.

collect_windows_os.yml (scan identity, PSRP or OpenSSH) reads the OS identity and installed
software from the registry; src/posture/scanners/windows_os.py maps the identity to a Microsoft
product and finds the security fixes its build lacks in the `msrc` feed (Microsoft's security
updates, src/posture/enrich/msrc.py). Findings come from the scanner `msrc`, layer `os_patches`.
A scan refuses missing or stale Microsoft data, as Linux scans refuse stale Trivy/Grype data.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from src.posture import platform_scan
from src.posture.inventory.models import Host
from src.posture.scanners import windows_apps, windows_os
from src.posture.service import ServiceContext, _recorded_run

PLAYBOOK = "collect_windows_os.yml"
SCANNER = "msrc"
REFRESH_HINT = "`crowdsentinel posture data refresh --feed msrc`"


def _row(host: Host, status: str, detail: str | None, count: int = 0) -> dict[str, Any]:
    return platform_scan.row(host, status, detail, count, layer=windows_os.LAYER)


def _assess(db: Any, host: Host, inventory: dict[str, Any]) -> platform_scan.Judged:
    product = windows_os.map_product(inventory)
    floor = windows_os.coverage_floor(db, product, inventory["build"]) if product else None
    if product is None or floor is None:
        named = product or f"{inventory['product_name']} {inventory['display_version']} {inventory['architecture']}"
        detail = f"{named} build {inventory['build']}.{inventory['ubr']}: no Microsoft security update data for it"
        return _row(host, "not_run", detail), [], None
    lowest, oldest, prefix = floor
    version = f"{prefix}.{inventory['build']}.{inventory['ubr']}"
    fixes = windows_os.missing_fixes(db, product, inventory["build"], inventory["ubr"])
    found = windows_os.findings(host.host_id, product, version, fixes)
    kbs = sorted({f["kb"] for f in fixes}, key=int)
    remedy = f"; latest needed update KB{kbs[-1]}" if kbs else ""
    matched, unlisted = windows_apps.match(db, inventory["products"])
    for app in matched:
        found += windows_os.findings(host.host_id, app.product, app.version, app.fixes)
    complete = inventory["ubr"] >= lowest and not unlisted
    note = "" if inventory["ubr"] >= lowest else (f"; partial: the host predates the data's oldest release ({oldest}), "
                                                  "so older missing fixes are not listed and none are retired")  # fmt: skip
    note += f"; partial: no security update data for {', '.join(unlisted)}" if unlisted else ""
    apps = "".join(f"; {a.product} {a.version}: {len(a.fixes)} CVEs without their fix" for a in matched)
    detail = (f"{product} {version}: {len(fixes)} CVEs without their fix{remedy}{apps}; "
              f"{len(inventory['apps'])} applications{note}")  # fmt: skip
    coverage = {
        "host_id": host.host_id,
        "host_name": host.fqdn or host.name,
        "layer": windows_os.LAYER,
        "complete": complete,
    }
    return _row(host, "scanned" if complete else "partial", detail, len(found)), found, coverage


def _judge(db: Any, host: Host, outputs: dict[str, Any]) -> platform_scan.Judged:
    """One host; whatever it sent, a row and never an exception that would stop the other hosts."""
    try:
        inventory = windows_os.parse_inventory(str((outputs.get("windows") or {}).get("stdout") or ""))
    except windows_os.WindowsInventoryError as exc:
        return _row(host, "failed", str(exc)), [], None
    try:
        return _assess(db, host, inventory)
    except (sqlite3.Error, ValueError, TypeError, KeyError) as exc:
        return _row(host, "failed", f"matching failed ({type(exc).__name__}): refresh the msrc feed"), [], None


SPEC = platform_scan.FeedScan(PLAYBOOK, SCANNER, "Microsoft security update data", windows_os.open_feed, _judge)


def scan_windows(
    ctx: ServiceContext, selection: Any, hosts: tuple[Host, ...], actor: str
) -> tuple[dict[str, Any], str | None, list[dict[str, Any]], dict[str, Any]]:
    """(run summary, warning, result rows, ingest summary) for the Windows hosts of os_packages."""
    return platform_scan.scan(ctx, selection, hosts, actor, SPEC, _recorded_run)

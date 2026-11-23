"""Windows OS vulnerabilities: a host's registry identity matched against Microsoft's
security updates (src/posture/enrich/msrc.py), on the controller.

The host reports its product, installation type, build, update revision (UBR), display version
(or ReleaseId) and architecture (collect_windows_os.yml); all of it is untrusted and validated
here. It maps to one MSRC product. For each CVE Microsoft fixed for that product on the host's
build line, the fix in the NEWEST release that lists it decides (a re-released CVE names a later
fix; trusting the first one would call a host between the two fixed): below it, the fix is
missing. Findings: layer `os_patches`, the product as the package (version = the host's build),
the fix = that build and its KB; the remedy is the latest cumulative update.

Completeness: the data covers only the last N monthly releases. The host is complete only when
its UBR is at least the oldest release's fix level: then every fix it lacks is inside the window,
and a CVE that leaves the window was already fixed on it. Otherwise it is partial, so CVEs
rotating out of the window are never retired as "fixed".
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from src.posture.enrich import msrc

LAYER = "os_patches"
MAX_INVENTORY_BYTES = 2 << 20
MAX_APPS = 2000
_PRODUCT = re.compile(r"Windows [A-Za-z0-9 ().,-]{1,100}", re.ASCII)
_VERSION = re.compile(r"[0-9]{2}H[0-9]|[0-9]{4}", re.ASCII)
INSTALLATION_TYPES = {"Server", "Server Core", "Client"}
# versions the products themselves report (anything else is not read)
_EXCHANGE = re.compile(r"15\.0?[0-2]\.[0-9]{3,5}\.[0-9]{1,5}", re.ASCII)
_SQL = re.compile(r"1[0-9]\.[0-9]{1,2}\.[0-9]{3,5}\.[0-9]{1,5}", re.ASCII)
_OFFICE = re.compile(r"16\.0\.[0-9]{4,5}\.[0-9]{4,5}", re.ASCII)
MAX_INSTANCES = 50
ARCHITECTURES = {"AMD64", "ARM64", "x86"}


class WindowsInventoryError(ValueError):
    """The host's inventory is not usable."""


def _text(value: Any, limit: int) -> str:
    return " ".join(value.split())[:limit] if isinstance(value, str) else ""


def _apps(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list):
        return []
    return [{"name": _text(a.get("name"), 200), "version": _text(a.get("version"), 64),
             "publisher": _text(a.get("publisher"), 128)}
            for a in value[:MAX_APPS] if isinstance(a, dict) and _text(a.get("name"), 200)]  # fmt: skip


def _products(data: dict[str, Any]) -> dict[str, Any]:
    """Exchange's, each SQL Server instance's and Office Click-to-Run's versions, where valid."""
    exchange = _text(data.get("exchange"), 32)
    raw_sql, raw_office = data.get("sql"), data.get("office")
    sql: list[Any] = raw_sql if isinstance(raw_sql, list) else [raw_sql] if raw_sql else []  # one instance: an object
    instances = [(_text(i.get("name"), 64), _text(i.get("version"), 32)) for i in sql[:MAX_INSTANCES]
                 if isinstance(i, dict)]  # fmt: skip
    office: dict[str, Any] = raw_office if isinstance(raw_office, dict) else {}
    version = _text(office.get("version"), 32)
    return {
        "exchange": exchange if _EXCHANGE.fullmatch(exchange) else None,
        "sql": [(name, v) for name, v in instances if name and _SQL.fullmatch(v)],
        "office": (version, _text(office.get("releases"), 512), _text(office.get("platform"), 8))
        if _OFFICE.fullmatch(version)
        else None,
    }


def parse_inventory(stdout: str) -> dict[str, Any]:
    """The validated identity (raises WindowsInventoryError when any field is missing or malformed,
    never anything else) and the application list."""
    if len(stdout.encode("utf-8", errors="replace")) > MAX_INVENTORY_BYTES:
        raise WindowsInventoryError("inventory larger than posture reads")
    try:
        data = json.loads(stdout)
    except ValueError as exc:
        raise WindowsInventoryError("the host returned no inventory JSON") from exc
    if not isinstance(data, dict):
        raise WindowsInventoryError("the inventory is not an object")
    product, kind = _text(data.get("product_name"), 128), _text(data.get("installation_type"), 32)
    build, ubr = _text(data.get("current_build"), 8), _text(data.get("ubr"), 8)
    version = _text(data.get("display_version"), 8) or _text(data.get("release_id"), 8)
    arch = _text(data.get("architecture"), 8)
    problems = [name for name, ok in (
        ("product_name", _PRODUCT.fullmatch(product)), ("installation_type", kind in INSTALLATION_TYPES),
        ("current_build", re.fullmatch(r"[0-9]{4,5}", build, re.ASCII)),
        ("ubr", re.fullmatch(r"[0-9]{1,6}", ubr, re.ASCII)),
        ("display_version", not version or _VERSION.fullmatch(version)), ("architecture", arch in ARCHITECTURES),
    ) if not ok]  # fmt: skip
    if problems:
        raise WindowsInventoryError(f"unusable inventory fields: {', '.join(problems)}")
    return {"product_name": product, "installation_type": kind, "build": int(build), "ubr": int(ubr),
            "display_version": version, "architecture": arch, "apps": _apps(data.get("apps")),
            "products": _products(data)}  # fmt: skip


def missing_fixes(db: sqlite3.Connection, product: str, build: int, ubr: int) -> list[dict[str, Any]]:
    """Per CVE fixed for `product` on build line `build`: the newest release's fix, when `ubr` is below it."""
    rows = db.execute(
        "SELECT cve, kb, fixed_ubr, fixed_build, severity, cvss, vector FROM data "
        "WHERE lower(product) = lower(?) AND build_major = ? ORDER BY cve, month_ord DESC, fixed_ubr DESC",
        (product, build),
    ).fetchall()
    newest: dict[str, tuple] = {}
    for row in rows:
        newest.setdefault(row[0], row)
    return [{"cve": r[0], "kb": r[1], "fixed_ubr": r[2], "fixed_build": r[3], "severity": r[4], "cvss": r[5],
             "vector": r[6]} for r in newest.values() if ubr < r[2]]  # fmt: skip


def coverage_floor(db: sqlite3.Connection, product: str, build: int) -> tuple[int, str, str] | None:
    """(the lowest fix level in the oldest release that lists the product's build line, that release,
    the build-number prefix such as 10.0 or 6.3), or None when the data has no such line."""
    row = db.execute(
        "SELECT min(fixed_ubr), month, fixed_build FROM data WHERE lower(product) = lower(?) AND build_major = ? "
        "AND month_ord = (SELECT min(month_ord) FROM data WHERE lower(product) = lower(?) AND build_major = ?)",
        (product, build, product, build),
    ).fetchone()
    if row is None or row[0] is None:
        return None
    return int(row[0]), str(row[1]), ".".join(str(row[2]).split(".")[:2])


def _severity(fix: dict[str, Any]) -> str:
    cvss = fix["cvss"]
    if isinstance(cvss, int | float):
        return (
            "critical"
            if cvss >= 9
            else "high"
            if cvss >= 7
            else "medium"
            if cvss >= 4
            else "low"
            if cvss > 0
            else "info"
        )
    return fix["severity"] or "unknown"


def findings(host_id: str, product: str, version: str, fixes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One finding per fix the product lacks (a fix without a KB, as Office's: no KB control)."""
    found = []
    for fix in fixes:
        vulnerability = {"id": fix["cve"], "severity": _severity(fix),
                         "reference": f"https://msrc.microsoft.com/update-guide/vulnerability/{fix['cve']}"}  # fmt: skip
        if isinstance(fix["cvss"], int | float):
            vulnerability |= {"score_base": float(fix["cvss"]), "score_version": fix["vector"][5:8] or None}
        found.append({
            "host_id": host_id, "layer": LAYER, "confidence": "high", "vulnerability": vulnerability,
            "package": {"name": product, "version": version, "type": "windows"},
            "fix": {"available": True, "version": fix["fixed_build"], "state": "fixed"},
            "control_refs": [f"KB{fix['kb']}"] if fix["kb"] else [],
            "title": (f"{fix['cve']}: {product} {version} lacks " + (f"KB{fix['kb']}" if fix["kb"] else "its fix")
                      + f" (fixed in {fix['fixed_build']})")[:300],
        })  # fmt: skip
    return found


def open_feed(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)


def map_product(inventory: dict[str, Any]) -> str | None:
    return msrc.os_product(inventory["product_name"], inventory["installation_type"], inventory["build"],
                           inventory["display_version"], inventory["architecture"])  # fmt: skip

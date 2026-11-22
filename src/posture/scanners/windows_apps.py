"""Microsoft products besides Windows (Exchange Server, SQL Server, Office LTSC) matched against
Microsoft's security updates (src/posture/enrich/msrc.py, rows with build_major 0), on the
controller, from the versions the products themselves report (collect_windows_os.yml).

Each product numbers its builds its own way, and the fix that applies is the one on the host's line:
- Exchange: `15.<minor>.<build>.<revision>`; the build names the cumulative update, and Microsoft
  ships a security update for each supported cumulative update: the fix on the host's line is
  the one with the same major, minor and build;
- SQL Server: `<major>.0.<build>.<revision>`; an instance is on the GDR line (security fixes only)
  or the CU line (cumulative updates), told apart by the thousands of its build (2019: GDR 2xxx,
  CU 4xxx). An instance on neither line yet (RTM) needs the lowest one's fix;
- Office LTSC (Click-to-Run): the edition from its product release ids (`...2021Volume`), the
  platform from its configuration; its version against the fix for that edition and platform.

Per CVE the newest release that lists it on the host's line decides (a re-released CVE names a
later fix). A product whose line the data does not list (an old cumulative update, a version
older than the data's window) is said, not judged: the host's coverage is then partial.

Host data only: versions are validated by the caller (scanners/windows_os.py) and compared as
integers, never evaluated.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from typing import Any

_THOUSANDS = 1000


@dataclass(frozen=True)
class Matched:
    product: str  # the MSRC product the host's version belongs to
    version: str
    fixes: list[dict[str, Any]]


def ints(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _rows(db: sqlite3.Connection, where: str, value: str) -> list[tuple]:
    return db.execute(
        "SELECT product, cve, kb, fixed_build, severity, cvss, vector, month_ord FROM data "  # noqa: S608 - fixed text
        f"WHERE build_major = 0 AND {where} ORDER BY month_ord DESC",
        (value,),
    ).fetchall()


def _missing(rows: list[tuple], version: str) -> Matched | None:
    """Per CVE the newest row (rows are newest first), kept when the version is below its fix."""
    if not rows:
        return None
    newest: dict[str, tuple] = {}
    for row in rows:
        newest.setdefault(row[1], row)
    have = ints(version)
    fixes = [{"cve": r[1], "kb": r[2], "fixed_build": r[3], "severity": r[4], "cvss": r[5], "vector": r[6]}
             for r in newest.values() if have < ints(r[3])]  # fmt: skip
    return Matched(rows[0][0], version, sorted(fixes, key=lambda f: f["cve"]))


def exchange(db: sqlite3.Connection, version: str) -> Matched | None:
    """Exchange: the fixes on the host's cumulative update (same major, minor and build)."""
    line = ints(version)[:3]
    rows = [r for r in _rows(db, "product LIKE ?", "Microsoft Exchange Server %") if ints(r[3])[:3] == line]
    return _missing(rows, version)


def sql_server(db: sqlite3.Connection, version: str) -> Matched | None:
    """SQL Server: the fixes on the instance's line (GDR or CU, by the thousands of the build)."""
    have = ints(version)
    rows = [r for r in _rows(db, "product LIKE ?", "Microsoft SQL Server %") if ints(r[3])[0] == have[0]]
    if not rows:
        return None
    line = [r for r in rows if ints(r[3])[2] // _THOUSANDS == have[2] // _THOUSANDS]
    lowest = min(ints(r[3])[2] for r in rows)
    if not line and have[2] < lowest:  # RTM, or older than either line: the lowest line's fix
        line = [r for r in rows if ints(r[3])[2] // _THOUSANDS == lowest // _THOUSANDS]
    return _missing(line, version)


def office(db: sqlite3.Connection, version: str, releases: str, platform: str) -> Matched | None:
    """Office LTSC Click-to-Run: the fixes for its edition and platform."""
    years = sorted(set(re.findall(r"(20[0-9]{2})Volume", releases)))
    bits = {"x64": "64-bit", "x86": "32-bit"}.get(platform)
    if len(years) != 1 or bits is None:
        return None  # not an LTSC edition (Microsoft 365 Apps: its fixes are channel releases), or mixed
    return _missing(_rows(db, "lower(product) = lower(?)", f"Microsoft Office LTSC {years[0]} for {bits} editions"),
                    version)  # fmt: skip


def match(db: sqlite3.Connection, products: dict[str, Any]) -> tuple[list[Matched], list[str]]:
    """(the products the data lists the host's line for, what it does not: said, not judged)."""
    found: list[Matched] = []
    unlisted: list[str] = []

    def one(label: str, matched: Matched | None) -> None:
        if matched is None:
            unlisted.append(label)
        else:
            found.append(matched)

    if products.get("exchange"):
        one(f"Exchange Server {products['exchange']}", exchange(db, products["exchange"]))
    for name, version in products.get("sql") or ():
        one(f"SQL Server {version} ({name})", sql_server(db, version))
    if products.get("office"):
        version, releases, platform = products["office"]
        if re.search(r"20[0-9]{2}Volume", releases):
            one(f"Office {version} ({releases[:60]})", office(db, version, releases, platform))
    return found, unlisted

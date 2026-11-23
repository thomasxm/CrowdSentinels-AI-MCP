"""Microsoft products besides Windows (Exchange Server, SQL Server, Office LTSC) matched against
Microsoft's security updates (src/posture/enrich/msrc.py, rows with build_major 0), on the
controller, from the versions the products themselves report (collect_windows_os.yml).

Each product numbers its builds its own way, and the fix that applies is the one on the host's line:
- Exchange: `15.<minor>.<build>.<revision>`; the build names the cumulative update, and Microsoft
  ships a security update for each supported cumulative update: the fix on the host's line is
  the one with the same major, minor and build;
- SQL Server: `<major>.<minor>.<build>.<revision>` (2016 SP3 reports minor 3: only major, build and
  revision are compared); Microsoft names each fix's line in its product name, GDR (security
  fixes only) or CU. An instance is on the GDR line while its build is at most the newest GDR fix
  of its major version (RTM is too), or nearer that fix than the lowest CU-line fix by build number
  (a GDR newer than the data); else on the CU line, whose newest cumulative update it needs. When
  the data lists only one line for the major, every instance is on that line. Its findings are
  named for the line ("... (CU line)"), not Microsoft's monthly CU product name;
- Office LTSC (Click-to-Run): the edition from its product release ids (`...2021Volume`), the
  platform from its configuration; its version against the fix for that edition and platform.

Per CVE the newest release that lists it on the host's line decides, and within that release the
highest fix (a re-released CVE names a later fix, sometimes beside the earlier one). A product
whose line the data does not list (an old cumulative update, a version older than the data's
window) is said, not judged: the host's coverage is then partial.

Host data only: versions are validated by the caller (scanners/windows_os.py) and compared as
integers, never evaluated.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Matched:
    product: str  # the MSRC product the host's version belongs to (SQL Server: its line, see sql_server)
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


def _missing(rows: list[tuple], version: str, key: Any = ints) -> Matched | None:
    """Per CVE the newest release's highest fix, kept when the version is below it (`key`: how
    versions compare)."""
    if not rows:
        return None
    newest: dict[str, tuple] = {}
    for row in rows:  # (month, fix) decides: the newest release, then its highest fix
        best = newest.get(row[1])
        if best is None or (row[7], key(row[3])) > (best[7], key(best[3])):
            newest[row[1]] = row
    have = key(version)
    fixes = [{"cve": r[1], "kb": r[2], "fixed_build": r[3], "severity": r[4], "cvss": r[5], "vector": r[6]}
             for r in newest.values() if have < key(r[3])]  # fmt: skip
    label = max(rows, key=lambda r: (r[7], key(r[3])))[0]  # the newest line's product name
    return Matched(label, version, sorted(fixes, key=lambda f: f["cve"]))


def _sql_key(version: str) -> tuple[int, ...]:
    """Major, build and revision: 2016 SP3 reports 13.3.x where Microsoft lists 13.0.x."""
    parts = ints(version)
    return (parts[0], *parts[2:])


def exchange(db: sqlite3.Connection, version: str) -> Matched | None:
    """Exchange: the fixes on the host's cumulative update (same major, minor and build)."""
    line = ints(version)[:3]
    rows = [r for r in _rows(db, "product LIKE ?", "Microsoft Exchange Server %") if ints(r[3])[:3] == line]
    return _missing(rows, version)


def sql_server(db: sqlite3.Connection, version: str) -> Matched | None:
    """SQL Server: the fixes on the instance's line (GDR or CU, as Microsoft names its fixes)."""
    have = _sql_key(version)
    rows = [r for r in _rows(db, "product LIKE ?", "Microsoft SQL Server %") if _sql_key(r[3])[0] == have[0]]
    if not rows:
        return None
    gdr = [r for r in rows if "(GDR)" in r[0]]
    cu = [r for r in rows if "(GDR)" not in r[0]]
    newest_gdr = max((_sql_key(r[3]) for r in gdr), default=None)
    lowest_cu = min((_sql_key(r[3]) for r in cu), default=None)
    if newest_gdr is None or lowest_cu is None:
        on_gdr = newest_gdr is not None
    else:  # at most the newest GDR fix, or nearer it than the lowest CU fix (a GDR newer than the data)
        on_gdr = have <= newest_gdr or have[1] - newest_gdr[1] < lowest_cu[1] - have[1]
    found = _missing(gdr if on_gdr else cu, version, _sql_key)
    if found is None:
        return None
    family = re.sub(r"\s*\(?CU ?[0-9]+\)?$|\s*\(GDR\)$", "", found.product)  # Microsoft renames the CU monthly
    return Matched(f"{family} ({'GDR' if on_gdr else 'CU'} line)", found.version, found.fixes)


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

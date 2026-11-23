"""Microsoft security updates (MSRC CVRF API) as the Windows OS vulnerability data.

Windows cumulative updates make matching a build comparison: every CVE Microsoft fixes for a
Windows product names the fixed OS build (`<major>.<minor>.<build>.<ubr>`) and the KB. A host
whose build line matches and whose update revision (UBR) is below the fix is missing it.

Refresh: the API's update index (`<base>updates`), then the CVRF document of each of the last
`months` releases (`<base>cvrf/<ID>`, built here from a validated ID, never taken from the
index), JSON via the Accept header. Windows OS products with an OS fixed build are kept, and the
Microsoft server and Office products whose fix is a version (APP_FAMILIES: Exchange Server, SQL
Server, Office LTSC; app rows have build_major 0, and a KB only where Microsoft names one);
hotpatch KBs are not (they patch in memory on a different build numbering). Documents are
untrusted: each is parsed in a separate process with memory, CPU-time and output limits
(`parse_isolated`), in time linear in its size, with caps on everything it may list. Parsed rows
are cached per month by (ID, CurrentReleaseDate, PARSER_VERSION) and validated when read back,
so an unrevised month is not downloaded again and a damaged cache file is only a cache miss.
"""

from __future__ import annotations

import gzip
import json
import re
import resource
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

UTC = timezone.utc  # datetime.UTC needs Python 3.11; this module is imported on 3.10 too (doctor)

FEED = "msrc"
PARSER_VERSION = 3  # in cache file names: a parser change never reuses rows the old one made
SCHEMA = (
    "CREATE TABLE data (product_id TEXT, product TEXT, cve TEXT, kb TEXT, build_major INTEGER, "
    "fixed_ubr INTEGER, fixed_build TEXT, severity TEXT, cvss REAL, vector TEXT, month TEXT, "
    "month_ord INTEGER, PRIMARY KEY (product_id, cve, kb))"
)
ROW_WIDTH = 12
INDEX_MAX_BYTES = 4 << 20
DOCUMENT_MAX_BYTES = 96 << 20  # a monthly document is ~30 MB (2026)
MAX_VULNERABILITIES = 20_000  # per document (~3,600 in 2026)
MAX_LIST = 5_000  # remediations, threats, score sets, product ids within one vulnerability
MAX_DOCUMENT_ROWS = 500_000  # Windows OS rows per document (~30,000 in 2026)
PARSE_TIMEOUT = 300
PARSE_MEMORY = 3 << 30  # address space for the parsing process (a 30 MB document takes ~0.7 GB)
_ID = re.compile(r"[0-9]{4}-[A-Z][a-z]{2}", re.ASCII)
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,9}", re.ASCII)
_KB = re.compile(r"[0-9]{6,8}", re.ASCII)
_PRODUCT_ID = re.compile(r"[0-9]{1,8}", re.ASCII)
_OS_BUILD = re.compile(r"(?:10\.0|6\.[0-3])\.([0-9]{4,5})\.([0-9]{1,6})", re.ASCII)
_APP_BUILD = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,6}){2,3}", re.ASCII)  # 15.02.1544.014, 16.0.14334.21048
# Microsoft products besides Windows whose installed version posture reads from the product itself
# (scanners/windows_os.py) and whose fixes MSRC lists as a version
APP_FAMILIES = ("Microsoft Exchange Server ", "Microsoft SQL Server ", "Microsoft Office LTSC ")
_SEVERITIES = {"Critical": "critical", "Important": "high", "Moderate": "medium", "Low": "low"}
_MONTHS = {
    m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)
}


class MsrcError(ValueError):
    """The MSRC data cannot be used."""


def _utc(value: Any) -> datetime | None:
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC)


def month_ord(month: str) -> int:
    return int(month[:4]) * 12 + _MONTHS[month[5:]]


def releases(index: Path, months: int) -> list[tuple[str, datetime, datetime]]:
    """The newest `months` monthly releases: [(ID, InitialReleaseDate, CurrentReleaseDate)], each ID once."""
    try:
        values = json.loads(index.read_text(encoding="utf-8")).get("value")
    except (OSError, ValueError, AttributeError) as exc:
        raise MsrcError(f"the MSRC update index is not readable JSON ({exc})") from exc
    if not isinstance(values, list):
        raise MsrcError("the MSRC update index has no `value` list")
    found: dict[str, tuple[datetime, datetime]] = {}
    for item in values[:10_000]:
        if not isinstance(item, dict):
            continue
        ident, initial, current = (
            item.get("ID"),
            _utc(item.get("InitialReleaseDate")),
            _utc(item.get("CurrentReleaseDate")),
        )
        if isinstance(ident, str) and _ID.fullmatch(ident) and ident[5:] in _MONTHS and initial and current:
            found[ident] = (initial, current)
    if not found:
        raise MsrcError("the MSRC update index lists no monthly releases")
    ordered = sorted(found.items(), key=lambda kv: month_ord(kv[0]))
    return [(ident, initial, current) for ident, (initial, current) in ordered[-months:]]


def _windows_products(document: dict[str, Any]) -> dict[str, str]:
    names = {}
    products = (
        (document.get("ProductTree") or {}).get("FullProductName")
        if isinstance(document.get("ProductTree"), dict)
        else None
    )
    for product in (products if isinstance(products, list) else [])[: MAX_LIST * 4]:
        pid = product.get("ProductID") if isinstance(product, dict) else None
        name = product.get("Value") if isinstance(product, dict) else None
        if (
            isinstance(pid, str)
            and _PRODUCT_ID.fullmatch(pid)
            and isinstance(name, str)
            and name.startswith(("Windows ", *APP_FAMILIES))
        ):
            names[pid] = " ".join(name.split())[:128]
    return names


def _ids(entry: Any) -> list[str]:
    ids = entry.get("ProductID") if isinstance(entry, dict) else None
    return [i for i in ids[:MAX_LIST] if isinstance(i, str)] if isinstance(ids, list) else []


def _ratings(vulnerability: dict[str, Any]) -> tuple[dict[str, str], dict[str, tuple[float, str]]]:
    """Per product id: Microsoft's severity and the CVSS base score + vector (one pass each)."""
    severity: dict[str, str] = {}
    threats = vulnerability.get("Threats")
    for threat in (threats if isinstance(threats, list) else [])[:MAX_LIST]:
        rating = _SEVERITIES.get(
            str(((threat.get("Description") or {}) if isinstance(threat, dict) else {}).get("Value"))
        )
        if rating and isinstance(threat, dict) and threat.get("Type") == 3:
            severity.update(dict.fromkeys(_ids(threat), rating))
    scores: dict[str, tuple[float, str]] = {}
    sets = vulnerability.get("CVSSScoreSets")
    for score in (sets if isinstance(sets, list) else [])[:MAX_LIST]:
        base = score.get("BaseScore") if isinstance(score, dict) else None
        if isinstance(base, int | float) and not isinstance(base, bool) and 0 <= base <= 10:
            vector = str(score.get("Vector") or "")[:128]
            for pid in _ids(score):
                scores.setdefault(pid, (float(base), vector if vector.startswith("CVSS:") else ""))
    return severity, scores


def _rows(vulnerability: dict[str, Any], products: dict[str, str], month: str) -> list[tuple]:
    cve = vulnerability.get("CVE")
    remedies = vulnerability.get("Remediations")
    if not isinstance(cve, str) or not _CVE.fullmatch(cve) or not isinstance(remedies, list):
        return []
    severity, scores = _ratings(vulnerability)
    order, found = month_ord(month), []
    for remedy in remedies[:MAX_LIST]:
        if (
            not isinstance(remedy, dict)
            or remedy.get("Type") != 2
            or "hotpatch" in str(remedy.get("SubType") or "").lower()
        ):
            continue
        fixed = str(remedy.get("FixedBuild") or "")
        build = _OS_BUILD.fullmatch(fixed)
        kb = str(
            ((remedy.get("Description") or {}) if isinstance(remedy.get("Description"), dict) else {}).get("Value")
            or ""
        )
        for pid in (p for p in _ids(remedy) if p in products):
            cvss, vector = scores.get(pid, (None, ""))
            if products[pid].startswith("Windows "):
                if build is None or not _KB.fullmatch(kb):
                    continue
                row = (int(build.group(1)), int(build.group(2)), build.group(0))
            elif _APP_BUILD.fullmatch(fixed):  # a product besides Windows: its fix is a version
                row = (0, 0, fixed)
                kb = kb if _KB.fullmatch(kb) else ""  # Office names release notes, not a KB
            else:
                continue
            found.append((pid, products[pid], cve, kb, *row, severity.get(pid, ""), cvss, vector, month, order))
    return found


def parse_document(path: Path, month: str) -> list[tuple]:
    """Rows for every Windows OS product fix in one monthly CVRF document (run it isolated:
    `parse_isolated`). Any shape it does not expect is an MsrcError, never another exception."""
    if path.stat().st_size > DOCUMENT_MAX_BYTES:
        raise MsrcError(f"{month}: the CVRF document is larger than posture reads")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MsrcError(f"{month}: the CVRF document is not readable JSON ({exc})") from exc
    vulnerabilities = document.get("Vulnerability") if isinstance(document, dict) else None
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > MAX_VULNERABILITIES:
        raise MsrcError(f"{month}: the CVRF document has no usable vulnerability list")
    products = _windows_products(document)
    rows: dict[tuple[str, str, str], tuple] = {}
    for item in vulnerabilities:
        for row in _rows(item, products, month) if isinstance(item, dict) else []:
            key = (row[0], row[2], row[3])  # the table's key: a CVE listed twice keeps its higher fix
            if key not in rows or _version(row[6]) > _version(rows[key][6]):
                rows[key] = row
        if len(rows) > MAX_DOCUMENT_ROWS:
            raise MsrcError(f"{month}: more Windows fix records than a monthly release has")
    return list(rows.values())


def _version(fixed: str) -> tuple[int, ...]:
    return tuple(int(part) for part in fixed.split(".") if part.isdigit())


def _limit() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (PARSE_MEMORY, PARSE_MEMORY))
    resource.setrlimit(resource.RLIMIT_CPU, (PARSE_TIMEOUT, PARSE_TIMEOUT))


_CHILD = (
    "import json, sys; from pathlib import Path; from src.posture.enrich.msrc import MsrcError, parse_document\n"
    "try:\n"
    "    rows = parse_document(Path(sys.argv[1]), sys.argv[2])\n"
    "except MsrcError as exc:\n"
    "    sys.stderr.write(str(exc)[:300]); sys.exit(3)\n"
    "Path(sys.argv[3]).write_text(json.dumps(rows))\n"
)


def parse_isolated(path: Path, month: str, workdir: Path) -> list[tuple]:
    """parse_document in a child process (memory, CPU and wall-clock limits): an untrusted
    document cannot exhaust the controller; any failure is an MsrcError."""
    out = workdir / f"{month}.rows.json"
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        done = subprocess.run(  # posture's own interpreter and module, fixed arguments
            [sys.executable, "-I", "-c", _CHILD, str(path), month, str(out)], cwd=workdir, env=env, capture_output=True,
            timeout=PARSE_TIMEOUT, check=False, preexec_fn=_limit,
        )  # fmt: skip
    except subprocess.TimeoutExpired as exc:
        raise MsrcError(f"{month}: parsing the CVRF document took too long") from exc
    if done.returncode != 0:
        reason = done.stderr.decode(errors="replace").strip().splitlines()[-1:] or [f"exit {done.returncode}"]
        raise MsrcError(f"{month}: the CVRF document could not be parsed ({reason[0][:300]})")
    return _valid_rows(json.loads(out.read_text(encoding="utf-8")), month)


def _valid_row(row: Any, month: str) -> bool:
    if not isinstance(row, list | tuple) or len(row) != ROW_WIDTH:
        return False
    pid, product, cve, kb, build, ubr, fixed, severity, cvss, vector, row_month, order = row
    texts = (pid, product, cve, kb, fixed, severity, vector, row_month)
    return (all(isinstance(t, str) for t in texts) and row_month == month and order == month_ord(month)
            and _PRODUCT_ID.fullmatch(pid) is not None and _CVE.fullmatch(cve) is not None
            and (_KB.fullmatch(kb) is not None or (kb == "" and build == 0 and _APP_BUILD.fullmatch(fixed) is not None))
            and all(isinstance(n, int) and not isinstance(n, bool) for n in (build, ubr, order))
            and (cvss is None or (isinstance(cvss, int | float) and not isinstance(cvss, bool))))  # fmt: skip


def _valid_rows(rows: Any, month: str) -> list[tuple]:
    if not isinstance(rows, list) or not all(_valid_row(row, month) for row in rows):
        raise MsrcError(f"{month}: parsed rows are not in the expected form")
    return [tuple(row) for row in rows]


def cached_rows(cache: Path, month: str, current: datetime, fetch: Callable[[], Path], workdir: Path) -> list[tuple]:
    """A month's rows from the cache when Microsoft has not revised it since (and the cached file is
    valid for this parser), else fetched and parsed in isolation."""
    path = cache / f"{month}-{current.strftime('%Y%m%dT%H%M%S')}-v{PARSER_VERSION}.json.gz"
    if path.is_file() and not path.is_symlink():
        try:
            with gzip.open(path, "rt", encoding="utf-8") as handle:
                return _valid_rows(json.load(handle), month)
        except (OSError, ValueError, EOFError):  # MsrcError included: a damaged cache is a miss
            path.unlink(missing_ok=True)
    rows = parse_isolated(fetch(), month, workdir)
    for stale in cache.glob(f"{month}-*.json.gz"):
        stale.unlink(missing_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        json.dump(rows, handle)
    path.chmod(0o600)
    return rows


def prune_cache(cache: Path, months: list[str]) -> None:
    """Drop cached months outside the window."""
    for path in cache.glob("*.json.gz"):
        if path.name[:8] not in months:
            path.unlink(missing_ok=True)


def os_product(product_name: str, installation_type: str, build: int, version: str, arch: str) -> str | None:
    """The MSRC product name for a host's registry identity, or None when posture cannot map it.
    `version`: DisplayVersion, or ReleaseId on releases without it (Windows 10 1607/1809 LTSC).
    Windows 11 still reports "Windows 10" in ProductName: the build decides (22000 and later)."""
    server = re.match(r"Windows Server ([0-9]{4}(?: R2)?)", product_name, re.ASCII)
    if server:
        core = " (Server Core installation)" if installation_type == "Server Core" else ""
        edition = ", 23H2 Edition" if server.group(1) == "2022" and build == 25398 else ""
        return f"Windows Server {server.group(1)}{edition}{core}"
    if not product_name.startswith("Windows 1") or not re.fullmatch(r"[0-9]{2}H[0-9]|[0-9]{4}", version, re.ASCII):
        return None
    family = "Windows 11" if build >= 22000 else "Windows 10"
    suffix = {"AMD64": "x64-based Systems", "ARM64": "ARM64-based Systems", "x86": "32-bit Systems"}.get(arch)
    return f"{family} Version {version} for {suffix}" if suffix else None

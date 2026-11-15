"""FreeBSD vulnerabilities: the FreeBSD project's VuXML document (vuxml.freebsd.org), the data
`pkg audit` matches. One entry per issue: the affected package names, each with version ranges
(lt/le/gt/ge/eq, compared as pkg compares versions: src/posture/enrich/pkgversion.py), and
references (CVEs, FreeBSD security advisories). The base system is listed as the packages
`FreeBSD` (userland) and `FreeBSD-kernel`, versioned like `14.4_3` for 14.4-RELEASE-p3.

The document is untrusted: it is expanded with a byte limit; it must be UTF-8 (no NUL bytes, no
byte-order mark but UTF-8's, no other declared encoding, and the parser is forced to UTF-8), so
that its DOCTYPE (external entity declarations VuXML no longer references) can be removed and
any other DTD or entity declaration refused by bytes; it is parsed in a child process with
memory, CPU and wall-clock limits.
Cancelled entries are skipped. One row per (entry, package name).

Advisories list only the release branches FreeBSD still supports: a host on a branch past its
end of life stops matching new issues, so its coverage is never complete (scanners/freebsd_os.py).
"""

from __future__ import annotations

import json
import lzma
import re
import resource
import subprocess
import sys
import xml.etree.ElementTree as ET  # noqa: S405 - only TreeBuilder/Element: expat below does the parsing
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from xml.parsers import expat

from src.posture.enrich.pkgversion import compare

URL = "https://vuxml.freebsd.org/freebsd/vuln.xml.xz"
COMPRESSED_MAX_BYTES = 32 << 20  # 1.4 MB in 2026-11
EXPANDED_MAX_BYTES = 256 << 20  # 10.5 MB in 2026-11
PARSE_TIMEOUT = 300
PARSE_MEMORY = 2 << 30
HEAD_BYTES = 64 << 10  # where the DOCTYPE must end
NS = "{http://www.vuxml.org/apps/vuxml-1}"
OPS = ("lt", "le", "gt", "ge", "eq")
ROW_WIDTH = 9
SCHEMA = (
    "CREATE TABLE data (vid TEXT, name TEXT, ranges TEXT, cves TEXT, topic TEXT, advisory TEXT, "
    "discovery TEXT, entry TEXT, modified TEXT, PRIMARY KEY (vid, name)); CREATE INDEX data_name ON data (name)"
)
_VID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+@-]{0,127}")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.,_+*:~-]{0,63}|\*(?:,\d{1,4})?")  # `*,1`: any version, epoch 1
_CVE = re.compile(r"CVE-\d{4}-\d{4,9}")
_ADVISORY = re.compile(r"(?:FreeBSD-)?(SA-\d{2}:\d{2}\.[A-Za-z0-9_.-]{1,40})")
_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
_TESTS = {"lt": lambda c: c < 0, "le": lambda c: c <= 0, "gt": lambda c: c > 0, "ge": lambda c: c >= 0,
          "eq": lambda c: c == 0}  # fmt: skip


class VuxmlError(ValueError):
    """The VuXML document cannot be used."""


def expand(compressed: Path, out: Path) -> Path:
    """The .xz document expanded to `out`, refused beyond EXPANDED_MAX_BYTES."""
    decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    written = 0
    try:
        with compressed.open("rb") as source, out.open("wb") as target:
            while chunk := source.read(1 << 20):
                data = decompressor.decompress(chunk, max_length=EXPANDED_MAX_BYTES + 1 - written)
                written += len(data)
                if written > EXPANDED_MAX_BYTES:
                    raise VuxmlError(f"the VuXML document expands beyond {EXPANDED_MAX_BYTES >> 20} MiB")
                target.write(data)
    except lzma.LZMAError as exc:
        raise VuxmlError(f"the VuXML download is not a valid .xz file ({exc})") from exc
    if not decompressor.eof:
        raise VuxmlError("the VuXML download is truncated")
    return out


_DECLARED = re.compile(rb"<\?xml[^>]*\bencoding\s*=\s*[\"']([A-Za-z0-9._-]+)[\"']")


def _utf8_only(raw: bytes) -> bytes:
    """The document if it can only be read as UTF-8 (a UTF-16 one would hide declarations from a
    byte search), without a UTF-8 byte-order mark."""
    raw = raw.removeprefix(b"\xef\xbb\xbf")
    if b"\x00" in raw or raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raise VuxmlError("the VuXML document is not UTF-8: refused")
    declared = _DECLARED.match(raw)
    if declared and declared.group(1).lower() not in (b"utf-8", b"utf8"):
        raise VuxmlError("the VuXML document declares an encoding other than UTF-8: refused")
    return raw


def _without_doctype(raw: bytes) -> bytes:
    """The document with its leading DOCTYPE removed; refused if any other DTD remains."""
    raw = _utf8_only(raw)
    start = raw.find(b"<!DOCTYPE", 0, HEAD_BYTES)
    if start >= 0:
        bracket, close = raw.find(b"[", start, HEAD_BYTES), raw.find(b">", start, HEAD_BYTES)
        end = raw.find(b"]>", start, HEAD_BYTES) + 2 if 0 <= bracket < close else close + 1
        if end <= start:
            raise VuxmlError("the VuXML DOCTYPE does not end where expected")
        raw = raw[:start] + raw[end:]
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise VuxmlError("the VuXML document declares a DTD or entities: refused")
    return raw


def _text(element: ET.Element | None, limit: int) -> str:
    return " ".join((element.text or "").split())[:limit] if element is not None else ""


def _bounds(element: ET.Element) -> list[list[str]] | None:
    """[[op, version], ...] of one <range>, or None when any bound is not understood."""
    bounds = []
    for child in element:
        op, value = child.tag.removeprefix(NS), (child.text or "").strip()
        if op not in OPS or not _VERSION.fullmatch(value):
            return None
        bounds.append([op, value])
    return bounds or None


def _day(element: ET.Element | None, name: str) -> str:
    value = _text(element.find(NS + name), 10) if element is not None else ""
    return value if _DAY.fullmatch(value) else ""


def _entry_rows(vuln: ET.Element) -> list[list[Any]]:
    vid = vuln.get("vid", "")
    if not _VID.fullmatch(vid) or vuln.find(NS + "cancelled") is not None:
        return []
    refs = vuln.find(NS + "references")
    cves = sorted({_text(c, 32) for c in refs.findall(NS + "cvename")} if refs is not None else set())
    advisories = [m.group(1) for a in (refs.findall(NS + "freebsdsa") if refs is not None else [])
                  if (m := _ADVISORY.fullmatch(_text(a, 64)))]  # fmt: skip
    dates = vuln.find(NS + "dates")
    ranges: dict[str, list] = {}
    for package in vuln.iterfind(f"{NS}affects/{NS}package"):
        names = [n for n in (_text(e, 128) for e in package.findall(NS + "name")) if _NAME.fullmatch(n)]
        found = [b for b in (_bounds(r) for r in package.findall(NS + "range")) if b]
        for name in names if found else []:
            ranges.setdefault(name, []).extend(found)
    common = [json.dumps([c for c in cves if _CVE.fullmatch(c)]), _text(vuln.find(NS + "topic"), 300),
              advisories[0] if advisories else "", _day(dates, "discovery"), _day(dates, "entry"),
              _day(dates, "modified")]  # fmt: skip
    return [[vid, name, json.dumps(found), *common] for name, found in sorted(ranges.items())]


def _refuse(*_args: Any) -> None:
    raise VuxmlError("the VuXML document declares a DTD or entities: refused")


def _qname(name: str) -> str:
    return "{" + name if "}" in name else name  # expat's "uri}local" as ElementTree's "{uri}local"


def parse_document(path: Path) -> list[list[Any]]:
    """Rows from an expanded VuXML document (run in the child process). expat itself refuses any
    DOCTYPE, entity or external reference (as defusedxml does), whatever the bytes looked like,
    and reads the document as UTF-8 whatever it declares; ElementTree only builds the elements."""
    body = _without_doctype(path.read_bytes())
    builder, rows = ET.TreeBuilder(), []
    parser = expat.ParserCreate(encoding="UTF-8", namespace_separator="}")
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.StartDoctypeDeclHandler = _refuse
    parser.EntityDeclHandler = _refuse
    parser.UnparsedEntityDeclHandler = _refuse
    parser.ExternalEntityRefHandler = _refuse
    parser.StartElementHandler = lambda name, attrs: builder.start(_qname(name), attrs)
    parser.CharacterDataHandler = builder.data

    def end(name: str) -> None:
        element = builder.end(_qname(name))
        if element.tag == NS + "vuln":
            rows.extend(_entry_rows(element))
            element.clear()

    parser.EndElementHandler = end
    try:
        parser.Parse(body, True)
    except expat.ExpatError as exc:
        raise VuxmlError(f"the VuXML document is not well-formed XML ({exc})") from exc
    return rows


def _limit() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (PARSE_MEMORY, PARSE_MEMORY))
    resource.setrlimit(resource.RLIMIT_CPU, (PARSE_TIMEOUT, PARSE_TIMEOUT))


_CHILD = (
    "import json, sys; from pathlib import Path; from src.posture.enrich.vuxml import VuxmlError, parse_document\n"
    "try:\n    rows = parse_document(Path(sys.argv[1]))\nexcept VuxmlError as exc:\n"
    "    sys.stderr.write(str(exc)[:300]); sys.exit(3)\n"
    "Path(sys.argv[2]).write_text(json.dumps(rows))\n"
)


def _valid(row: Any) -> bool:
    if not isinstance(row, list) or len(row) != ROW_WIDTH or not all(isinstance(v, str) for v in row):
        return False
    try:
        ranges, cves = json.loads(row[2]), json.loads(row[3])
    except ValueError:
        return False
    return (_VID.fullmatch(row[0]) is not None and _NAME.fullmatch(row[1]) is not None
            and isinstance(cves, list) and all(isinstance(c, str) and _CVE.fullmatch(c) for c in cves)
            and isinstance(ranges, list) and bool(ranges) and all(_bounds_ok(b) for b in ranges))  # fmt: skip


def _bounds_ok(bounds: Any) -> bool:
    return (
        isinstance(bounds, list)
        and bool(bounds)
        and all(
            isinstance(b, list) and len(b) == 2 and b[0] in OPS and isinstance(b[1], str) and _VERSION.fullmatch(b[1])
            for b in bounds
        )
    )


def parse_isolated(path: Path, workdir: Path) -> list[tuple]:
    """parse_document in a child process (memory, CPU and wall-clock limits; `-I`: no environment,
    user site or working directory on its import path); any failure is a VuxmlError."""
    out = workdir / "vuxml.rows.json"
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        done = subprocess.run(  # noqa: S603 - posture's own interpreter and module, fixed arguments
            [sys.executable, "-I", "-c", _CHILD, str(path), str(out)], cwd=workdir, env=env, capture_output=True,
            timeout=PARSE_TIMEOUT, check=False, preexec_fn=_limit,
        )  # fmt: skip
    except subprocess.TimeoutExpired as exc:
        raise VuxmlError("parsing the VuXML document took too long") from exc
    if done.returncode != 0:
        reason = done.stderr.decode(errors="replace").strip().splitlines()[-1:] or [f"exit {done.returncode}"]
        raise VuxmlError(f"the VuXML document could not be parsed ({reason[0][:300]})")
    rows = json.loads(out.read_text(encoding="utf-8"))
    if not isinstance(rows, list) or not all(_valid(row) for row in rows):
        raise VuxmlError("parsed VuXML rows are not in the expected form")
    return [tuple(row) for row in rows]


def parse_feed(path: Path) -> tuple[datetime | None, list[tuple]]:
    """(the newest entry or modification date, rows) from the downloaded .xz (feeds.PARSERS). A date
    past tomorrow is a typo, not the data's age: it would make every later refresh look like a replay."""
    rows = parse_isolated(expand(path, path.with_name("vuln.xml")), path.parent)
    latest = (datetime.now(timezone.utc) + timedelta(days=1)).date().isoformat()
    days = [day for row in rows for day in (row[7], row[8]) if day and day <= latest]
    built = datetime.fromisoformat(max(days)).replace(tzinfo=timezone.utc) if days else None
    return built, rows


# ── Matching ──────────────────────────────────────────────────────────────────────────────
def affected_by(version: str, ranges: Iterable[list[list[str]]]) -> list[list[str]] | None:
    """The first range `version` falls in (every bound holds), or None."""
    for bounds in ranges:
        if all(_TESTS[op](compare(version, value)) for op, value in bounds):
            return bounds
    return None


def fixed_in(bounds: list[list[str]]) -> str | None:
    """The version that leaves the range: its `lt` bound (none for le/eq-only ranges)."""
    return next((value for op, value in bounds if op == "lt"), None)

"""Locksmith AD CS reports, brought by the user (Locksmith is BYO, its licence (MIT with
the Commons Clause) keeps it out of posture's bundle). The user runs `Invoke-Locksmith -Mode 2`
(or `-Mode 3`) on a domain-joined host and imports the CSV it wrote (`posture findings import FILE
--format locksmith --domain <forest>`); this turns it into a posture findings batch: one finding per
technique and AD CS object, under the forest (`ad:<forest>`, layer `active_directory`, scanner
`locksmith`). It adds what posture's own LDAP read does not see: the CA side (ESC5, ESC6, ESC7,
ESC8, ESC11, ESC16), ESC13, ESC17 and CA auditing (`DETECT`).

A Locksmith CSV does not say which scans ran (`-Scans ESC1` and `-Scans All` look alike), and it
has no header at all when nothing was found. So the forest is named by the person importing it
(every row must match it), and the import retires earlier Locksmith findings only when that person
says the run was complete (`complete`, a `-Scans All` run). A row posture cannot use makes the
import incomplete as well. The Fix column (PowerShell from the file) is never read.

The report is untrusted input: the size and row count are capped, every field is validated, and
text is reduced to printable characters before it is shown.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from datetime import datetime, timezone
from itertools import islice
from typing import Any

from src.posture.errors import FindingsError
from src.posture.findings.models import clean_text
from src.posture.scanners.ad import iso_text, run_label

SCANNER = "locksmith"
LAYER = "active_directory"
MAX_BYTES = 16 * 1024 * 1024
MAX_ROWS = 5000
REQUIRED = ("Forest", "Technique", "Name", "Issue", "Risk")
SEVERITY = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
_RANK = {name: n for n, name in enumerate(("info", "low", "medium", "high", "critical"))}
_DOMAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
_TECHNIQUE = re.compile(r"ESC[0-9]{1,2}|DETECT")
_NAME = re.compile(r"[^\x00-\x1f\x7f]{1,256}")


def _printable(text: str, limit: int) -> str:
    """Printable characters only (no control, bidirectional or zero-width characters)."""
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:limit]


def rule_id(technique: str) -> str:
    """`locksmith.esc8` for ESC8; `locksmith.auditing` for Locksmith's auditing check (DETECT)."""
    return "locksmith.auditing" if technique == "DETECT" else f"locksmith.{technique.lower()}"


def _rows(content: bytes) -> list[dict[str, Any]]:
    if len(content) > MAX_BYTES:
        raise FindingsError(f"locksmith: larger than {MAX_BYTES} bytes: not a report posture reads")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise FindingsError("locksmith: not UTF-8 text (Locksmith writes UTF-8)") from exc
    if not text.strip():
        return []  # Locksmith writes no header when it finds nothing
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
        if missing:
            raise FindingsError(f"locksmith: not a Locksmith CSV (no {', '.join(missing)} column)")
        rows = list(islice(reader, MAX_ROWS + 1))
    except csv.Error as exc:
        raise FindingsError("locksmith: not a well-formed CSV") from exc
    if len(rows) > MAX_ROWS:
        raise FindingsError(f"locksmith: more than {MAX_ROWS} rows: not a report posture reads")
    return rows


def _issue(row: dict[str, Any], domain: str) -> tuple[str, str, str, str] | None:
    """(technique, object name, severity, issue text) for one usable row, else None."""
    values = [v for v in (row.get(c) for c in REQUIRED) if isinstance(v, str)]
    if None in row or len(values) != len(REQUIRED):
        return None  # a short row (missing values) or an over-long one (DictReader's None key)
    forest, technique, name, issue, risk = (v.strip() for v in values)
    if forest.lower() != domain:
        raise FindingsError(f"locksmith: a row names another forest than {domain}: not imported")
    if not (_TECHNIQUE.fullmatch(technique) and _NAME.fullmatch(name) and risk.lower() in SEVERITY):
        return None
    name = clean_text(name)  # as the store keeps it: names it would store alike are one finding here too
    if not name:
        return None
    return technique, name, SEVERITY[risk.lower()], _printable(issue, 300) or technique


def _merge(issues: list[tuple[str, str, str, str]], domain: str) -> list[dict[str, Any]]:
    """One finding per technique and object (the store's identity): the highest risk, the first
    issue's text, and how many more rows Locksmith had for it."""
    grouped: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for technique, name, severity, text in issues:
        grouped.setdefault((technique, name), []).append((severity, text))
    found = []
    for (technique, name), entries in grouped.items():
        severity = max((s for s, _ in entries), key=_RANK.__getitem__)
        more = f" (+{len(entries) - 1} more)" if len(entries) > 1 else ""
        found.append({
            "host_id": f"ad:{domain}", "layer": LAYER, "confidence": "high",
            "rule": {"id": rule_id(technique), "name": technique, "ruleset": "locksmith", "severity": severity},
            "title": (entries[0][1][: 300 - len(more)] + more),
            "package": {"name": name, "type": "adcs_object"},
            "control_refs": ["attack:T1649"],
        })  # fmt: skip
    return found


def parse_observed(text: str | None) -> datetime:
    """When Locksmith ran, as the person importing says (the CSV holds no time; its file name has
    the date and a 12-hour time): ISO 8601 with a zone, in UTC."""
    try:
        moment = datetime.fromisoformat(iso_text(text or ""))
    except ValueError as exc:
        raise FindingsError("locksmith: --observed-at is when Locksmith ran, e.g. 2026-11-16T13:05:00Z") from exc
    if moment.tzinfo is None:
        raise FindingsError("locksmith: --observed-at needs a zone (Z or +01:00): the file name's time is local")
    return moment.astimezone(timezone.utc)


def to_batch(content: bytes, known_domains: frozenset[str], *, domain: str, complete: bool,
             observed: datetime) -> bytes:  # fmt: skip
    """The posture findings batch for one Locksmith CSV (raises FindingsError). `domain`: the
    forest the person says it covers; `complete`: they say it was a full (`-Scans All`) run;
    `observed`: when Locksmith ran, as they say (parse_observed). The run id is that time, the
    domain and the content: the same report at the same time is one run (a re-import changes
    nothing); a later run that found the same thing is a new one; an earlier time than one already
    imported is refused by the store. So the time given is what keeps an old copy from passing as
    new."""
    domain = (domain or "").strip().lower()
    if not _DOMAIN.fullmatch(domain):
        raise FindingsError("locksmith: --domain names the forest the report covers (e.g. corp.example)")
    if domain not in known_domains:
        raise FindingsError(f"locksmith: {domain} is no domain the inventory names (posture_ad_domain): not imported")
    rows = _rows(content)
    issues = [_issue(row, domain) for row in rows]
    usable = [i for i in issues if i]
    digest = hashlib.sha256(domain.encode() + b"\0" + content).hexdigest()[:12]
    batch = {
        "batch_version": 1,
        "run_id": f"locksmith-{run_label(domain)}-{observed:%Y%m%dT%H%M%SZ}-{digest}{'-complete' if complete else ''}",
        "scanner": {"name": SCANNER, "version": "unknown"},  # a Locksmith CSV carries no version
        "observed_at": observed.isoformat(),
        "coverage": [{"host_id": f"ad:{domain}", "host_name": f"{domain} (Active Directory)", "layer": LAYER,
                      "complete": bool(complete) and len(usable) == len(issues)}],
        "findings": _merge(usable, domain),
    }  # fmt: skip
    return json.dumps(batch, sort_keys=True).encode()

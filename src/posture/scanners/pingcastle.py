"""PingCastle health-check reports, brought by the user (plan P6: PingCastle is BYO, its licence
keeps it out of posture's bundle). The user runs `PingCastle.exe --healthcheck` on a domain-joined
host and imports the `ad_hc_<domain>.xml` it wrote (`posture findings import --format pingcastle`);
this turns it into a posture findings batch: one finding per PingCastle risk rule, under the
domain (`ad:<domain>`, layer `active_directory`, scanner `pingcastle`), so PingCastle's results
sit next to posture's own AD and AD CS checks and are retired only by a later PingCastle report.

The report is the user's own data: its rule text (the rationale) is shown as the finding's title,
never shipped by posture. It is also untrusted input: a document type or entity declaration is
refused outright (no entity expansion), the size is capped, every field is validated, and only a
domain the inventory names (`posture_ad_domain`) is accepted.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ElementTree  # nosec B405: declarations are refused by the expat pass first
from datetime import datetime, timezone
from typing import Any
from xml.parsers import expat

from src.posture.errors import FindingsError
from src.posture.scanners.ad import run_label

SCANNER = "pingcastle"
LAYER = "active_directory"
MAX_RULES = 1000
MAX_BYTES = 64 * 1024 * 1024
_DOMAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
_RISK_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_WORD = re.compile(r"[A-Za-z0-9_]{1,64}")
_VERSION = re.compile(r"[0-9][0-9A-Za-z .+-]{0,63}")


def severity(points: int) -> str:
    """posture's reading of a PingCastle rule's points (PingCastle scores 0-100 per rule)."""
    if points <= 0:
        return "info"
    if points < 10:
        return "low"
    if points < 30:
        return "medium"
    if points < 50:
        return "high"
    return "critical"


def _text(node: ElementTree.Element | None, limit: int = 300) -> str:
    raw = (node.text or "") if node is not None else ""
    return "".join(c if c.isprintable() else " " for c in raw).strip()[:limit]


def six_digit_fraction(text: str) -> str:
    """.NET writes 1 to 7 fraction digits; Python 3.10's fromisoformat reads exactly 3 or 6: pad
    or cut the first fraction to 6."""
    return re.sub(r"\.([0-9]+)", lambda m: "." + (m.group(1) + "000000")[:6], text, count=1)


def _when(raw: str) -> datetime:
    """PingCastle's GenerationDate (.NET's DateTime) in UTC; no zone is taken as UTC."""
    text = six_digit_fraction(raw.replace("Z", "+00:00"))
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as exc:
        raise FindingsError("pingcastle: the report's GenerationDate is not a date") from exc
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


class _Declared(Exception):
    """A document type or entity declaration, found by the expat pass."""


def _refuse_declarations(content: bytes) -> None:
    """A first pass with expat's own handlers: any document type (and so any entity declaration,
    internal or external) stops the parse, wherever it is in the file. Nothing is expanded or
    fetched, and ElementTree then sees only a document without one."""
    parser = expat.ParserCreate()

    def refuse(*_: Any) -> None:
        raise _Declared

    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    try:
        parser.Parse(content, True)
    except _Declared as exc:
        raise FindingsError(
            "pingcastle: a document type or entity declaration: not a PingCastle report posture reads"
        ) from exc
    except expat.ExpatError as exc:
        raise FindingsError("pingcastle: not well-formed XML") from exc


def _root(content: bytes) -> ElementTree.Element:
    if len(content) > MAX_BYTES:
        raise FindingsError(f"pingcastle: larger than {MAX_BYTES} bytes: not a report posture reads")
    _refuse_declarations(content)
    try:
        root = ElementTree.fromstring(content)  # nosec B314: no document type, so no entities (checked above)
    except ElementTree.ParseError as exc:
        raise FindingsError("pingcastle: not well-formed XML") from exc
    if root.tag != "HealthcheckData":
        raise FindingsError("pingcastle: not a health-check report (HealthcheckData)")
    return root


def _rule(node: ElementTree.Element, domain: str) -> dict[str, Any] | None:
    risk_id = _text(node.find("RiskId"), 65)  # one over the limit, so a longer id fails, never collides
    points_text = _text(node.find("Points"), 6)
    if not _RISK_ID.fullmatch(risk_id) or not re.fullmatch(r"-?[0-9]{1,5}", points_text):
        return None
    category, model = _text(node.find("Category"), 64), _text(node.find("Model"), 64)
    refs = [f"pingcastle:{part}" for part in (category, model) if _WORD.fullmatch(part)]
    return {
        "host_id": f"ad:{domain}", "layer": LAYER, "confidence": "high",
        "rule": {"id": f"pingcastle.{risk_id}", "name": risk_id, "ruleset": "pingcastle",
                 "severity": severity(int(points_text))},
        "title": _text(node.find("Rationale")) or risk_id,
        "control_refs": refs,
    }  # fmt: skip


def to_batch(content: bytes, known_domains: frozenset[str]) -> bytes:
    """The posture findings batch for one PingCastle XML report (raises FindingsError)."""
    root = _root(content)
    domain = _text(root.find("DomainFQDN"), 253).lower()
    if not _DOMAIN.fullmatch(domain):
        raise FindingsError("pingcastle: the report names no usable domain (DomainFQDN)")
    if domain not in known_domains:
        raise FindingsError(f"pingcastle: {domain} is no domain the inventory names (posture_ad_domain): not imported")
    version = _text(root.find("EngineVersion"), 64)
    observed = _when(_text(root.find("GenerationDate"), 64))
    rules = root.find("RiskRules")
    if rules is None:  # PingCastle always writes it, empty when nothing was found
        raise FindingsError("pingcastle: the report has no RiskRules: not a report posture reads")
    nodes = list(rules)[: MAX_RULES + 1]
    if len(nodes) > MAX_RULES:
        raise FindingsError(f"pingcastle: more than {MAX_RULES} risk rules: not a report posture reads")
    found = [r for r in (_rule(n, domain) for n in nodes) if r]
    batch = {
        "batch_version": 1,
        "run_id": f"pingcastle-{run_label(domain)}-{observed.strftime('%Y%m%dT%H%M%SZ')}",
        "scanner": {"name": SCANNER, "version": version if _VERSION.fullmatch(version) else "unknown"},
        "observed_at": observed.isoformat(),
        # a rule posture could not use is a doubtful read: then nothing retires
        "coverage": [{"host_id": f"ad:{domain}", "host_name": f"{domain} (Active Directory)", "layer": LAYER,
                      "complete": len(found) == len(nodes)}],
        "findings": found,
    }  # fmt: skip
    return json.dumps(batch, sort_keys=True).encode()

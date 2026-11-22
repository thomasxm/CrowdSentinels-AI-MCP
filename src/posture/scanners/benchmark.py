"""OpenSCAP benchmark output, parsed on the controller. Everything here comes from
the host, so it is untrusted:

- verdicts: `oscap xccdf eval --progress` lines, `<rule id>:<result>`; only lines matching the
  SCAP Security Guide's rule id form and a known result are taken;
- rule metadata (title, severity, CIS Benchmark sections, NIST SP 800-53 controls): from the
  host's SCAP datastream, indexed once per content version (sha256). Size capped, any DTD
  refused (SSG content has none; that closes entity expansion and external entities), titles
  kept as untrusted text, severities and references only in their known forms.
"""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET  # DTDs are refused before parsing
from pathlib import Path
from typing import Any

LAYER = "config"
XCCDF = "{http://checklists.nist.gov/xccdf/1.2}"
MAX_DATASTREAM_BYTES = 64 << 20  # SSG RHEL 9 is 28 MB
RULE_PREFIX = "xccdf_org.ssgproject.content_rule_"
PROFILE_PREFIX = "xccdf_org.ssgproject.content_profile_"
RESULTS = {
    "pass", "fail", "error", "unknown", "notapplicable", "notchecked", "notselected", "informational", "fixed",
}  # fmt: skip
UNJUDGED = {"error", "unknown"}  # could not tell: a finding absent today may still be there
SEVERITIES = {"high", "medium", "low", "info", "unknown"}
RULE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,199}")  # SSG ids: lower case, `_` and `-` (telnet-server)
_LINE = re.compile(rf"{re.escape(RULE_PREFIX)}({RULE_ID.pattern}):([a-z]{{1,16}})")
_DTD = re.compile(rb"<!(DOCTYPE|ENTITY)", re.IGNORECASE)
_ENCODING = re.compile(rb"\s*<\?xml[^>]{0,200}?encoding\s*=\s*[\"']([A-Za-z0-9._-]{1,40})[\"']")
RULE_TAG = f"{XCCDF}Rule"
MAX_RULES = 20_000  # SSG RHEL 9 has 1540
_CIS = re.compile(r"\d{1,2}(\.\d{1,3}){0,6}")
_NIST = re.compile(r"[A-Z]{2}-\d{1,2}(\.\d{1,2})?(\((\d{1,2}|[a-z]{1,4})\))*(\.\d{1,2})?")  # AC-7(a), CM-6.1(iv)
MAX_REFS = 64


class BenchmarkError(ValueError):
    """The host's benchmark output or content cannot be used."""


# the worse of two results for one rule (a rule listed twice is a stray line, the worse result kept)
_WORST = ("fail", "error", "unknown", "pass", "fixed", "informational", "notchecked", "notapplicable", "notselected")


def parse_progress(stdout: str) -> tuple[dict[str, str], int]:
    """({rule id: result}, lines that were not exactly one verdict per rule)."""
    verdicts: dict[str, str] = {}
    other = 0
    for line in stdout.splitlines():
        found = _LINE.fullmatch(line.strip())
        if not found or found.group(2) not in RESULTS:
            other += 1 if line.strip() else 0
            continue
        rule, result = found.groups()
        if rule in verdicts:
            other += 1
            result = min(verdicts[rule], result, key=_WORST.index)
        verdicts[rule] = result
    return verdicts, other


def _refs(rule: ET.Element) -> list[str]:
    refs: list[str] = []
    for ref in rule.findall(f"{XCCDF}reference"):
        href = ref.get("href") or ""
        parts = [p.strip().replace(" (", "(") for p in (ref.text or "").split(",")]
        if "cisecurity.org/benchmark" in href:
            refs += [f"CIS {p}" for p in parts if _CIS.fullmatch(p)]
        elif "nvlpubs.nist.gov" in href and "800-53" in href:
            refs += [f"NIST 800-53 {p}" for p in parts if _NIST.fullmatch(p)]
    return list(dict.fromkeys(refs))[:MAX_REFS]


def _checked_utf8(path: Path) -> bytes:
    """The file's bytes if it is size-capped UTF-8 without a DTD. Only UTF-8 is accepted, so the
    DTD check sees every `<!DOCTYPE`/`<!ENTITY` (another encoding could hide one from it)."""
    if path.stat().st_size > MAX_DATASTREAM_BYTES:
        raise BenchmarkError(f"datastream larger than {MAX_DATASTREAM_BYTES} bytes")
    data = path.read_bytes()
    if len(data) > MAX_DATASTREAM_BYTES:
        raise BenchmarkError(f"datastream larger than {MAX_DATASTREAM_BYTES} bytes")
    declared = _ENCODING.match(data)
    if b"\x00" in data or (declared and declared.group(1).lower() not in {b"utf-8", b"us-ascii"}):
        raise BenchmarkError("datastream is not UTF-8: refused")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BenchmarkError("datastream is not UTF-8: refused") from exc
    if _DTD.search(data):
        raise BenchmarkError("datastream contains a DTD: refused")
    return data


def _rule_entry(element: ET.Element) -> tuple[str, dict[str, Any]] | None:
    raw = element.get("id") or ""
    rule_id = raw.removeprefix(RULE_PREFIX)
    if not raw.startswith(RULE_PREFIX) or not RULE_ID.fullmatch(rule_id):
        return None
    severity = (element.get("severity") or "unknown").lower()
    return rule_id, {
        "title": " ".join((element.findtext(f"{XCCDF}title") or rule_id).split())[:300],
        "severity": severity if severity in SEVERITIES else "unknown",
        "refs": _refs(element),
    }


def index_datastream(path: Path) -> dict[str, dict[str, Any]]:
    """{rule id: {title, severity, refs}} from an SCAP datastream (or XCCDF benchmark). Streams:
    everything outside a Rule (OVAL, CPE, other components) is dropped as soon as it is read."""
    data = _checked_utf8(path)
    index: dict[str, dict[str, Any]] = {}
    stack: list[ET.Element] = []
    in_rule = 0
    parser = ET.XMLParser(encoding="utf-8")  # noqa: S314 - UTF-8 only, no DTD, size capped
    try:
        for event, element in ET.iterparse(io.BytesIO(data), events=("start", "end"), parser=parser):  # noqa: S314 - the parser above: UTF-8 only, no DTD, size capped
            if event == "start":
                stack.append(element)
                in_rule += element.tag == RULE_TAG
                continue
            stack.pop()
            if element.tag == RULE_TAG:
                in_rule -= 1
                entry = _rule_entry(element)
                if entry and len(index) < MAX_RULES:
                    index[entry[0]] = entry[1]
            if not in_rule:
                element.clear()
                if stack and len(stack[-1]) and stack[-1][-1] is element:
                    del stack[-1][-1]
    except ET.ParseError as exc:
        raise BenchmarkError(f"datastream is not XML ({exc})") from exc
    if not index:
        raise BenchmarkError("no SCAP Security Guide rules in the datastream")
    return index


def findings(
    verdicts: dict[str, str], index: dict[str, dict[str, Any]], host_id: str, profile: str, confidence: str
) -> list[dict[str, Any]]:
    """One finding per failed rule."""
    found = []
    for rule_id, result in sorted(verdicts.items()):
        if result != "fail":
            continue
        meta = index.get(rule_id) or {"title": rule_id, "severity": "unknown", "refs": []}
        found.append(
            {
                "host_id": host_id,
                "layer": LAYER,
                "rule": {"id": rule_id, "name": rule_id, "ruleset": profile, "severity": meta["severity"]},
                "title": meta["title"],
                "control_refs": meta["refs"],
                "confidence": confidence,
            }
        )
    return found

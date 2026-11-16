"""Active Directory Certificate Services posture (plan P6), evaluated on the controller from what
collect_windows_ad.yml read over LDAP as a domain user: each CA's published templates, and every
certificate template's flags, EKUs and access rules (its DACL).

Checked, for templates a CA publishes (an unpublished template cannot be enrolled):
- adcs.esc1: low-privileged principals may enrol, the enrollee supplies the subject, the
  certificate authenticates clients, and neither manager approval nor an authorised signature
  is required: anyone can get a certificate as anyone, a domain administrator included.
- adcs.esc2: as ESC1's enrolment conditions, for an any-purpose (or no-EKU) template.
- adcs.esc3: as ESC1's enrolment conditions, for a Certificate Request Agent template (enrol
  on behalf of others).
- adcs.esc4: low-privileged principals may change the template (full control, write, write DACL
  or owner): they can make it ESC1.
- adcs.esc9: client authentication without the security extension (CT_FLAG_NO_SECURITY_EXTENSION),
  enrollable by low-privileged principals (weak certificate mapping).
- adcs.esc15: a schema version 1 template whose enrollee supplies the subject, enrollable by
  low-privileged principals (application policies can be added to the request, CVE-2024-49019).

Not assessed here: what lives in the CA's own configuration rather than the directory (ESC6, ESC7,
ESC8, ESC11: EDITF flags, CA officer rights, web enrolment, RPC encryption). Only Allow entries are
counted (a Deny is not evaluated), which can over-report, never under-report. Rule texts are
posture's own; the ESC numbering follows the SpecterOps "Certified Pre-Owned" research.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

MAX_TEMPLATES = 1000
MAX_CAS = 100
MAX_ACES = 500
_NAME = re.compile(r"[^\x00-\x1f\x7f]{1,128}")
_SID = re.compile(r"S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}")
_DOMAIN_SID = re.compile(r"S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}")
_OID = re.compile(r"[0-9]+(\.[0-9]+){1,40}")
_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

ENROLLEE_SUPPLIES_SUBJECT = 0x1  # msPKI-Certificate-Name-Flag
PEND_ALL_REQUESTS = 0x2  # msPKI-Enrollment-Flag: manager approval
NO_SECURITY_EXTENSION = 0x80000  # msPKI-Enrollment-Flag
ANY_PURPOSE = "2.5.29.37.0"
REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
CLIENT_AUTH = frozenset({"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2", ANY_PURPOSE})
ALL_OBJECTS = "00000000-0000-0000-0000-000000000000"
ENROLL_RIGHTS = frozenset({"0e10c968-78fb-11d2-90d4-00c04f79dc55",  # Certificate-Enrollment
                           "a05b8cc2-17bc-4802-a710-e7c15ab866a2",  # Certificate-AutoEnrollment
                           ALL_OBJECTS})  # fmt: skip
WRITE_RIGHTS = frozenset({"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner"})
WELL_KNOWN = {"S-1-1-0": "Everyone", "S-1-5-7": "Anonymous Logon", "S-1-5-11": "Authenticated Users",
              "S-1-5-32-545": "Users"}  # fmt: skip
DOMAIN_GROUPS = {"513": "Domain Users", "515": "Domain Computers"}

# rule id -> (severity, title template, ATT&CK refs)
RULES = {
    "adcs.esc1": ("critical", "Certificate template {template}: {who} may enrol and supply the subject of a "
                  "client-authentication certificate without approval (ESC1): a certificate as any user, a domain "
                  "administrator included", ("attack:T1649",)),
    "adcs.esc2": ("high", "Certificate template {template}: {who} may enrol for an any-purpose certificate without "
                  "approval (ESC2)", ("attack:T1649",)),
    "adcs.esc3": ("high", "Certificate template {template}: {who} may enrol for a Certificate Request Agent "
                  "certificate without approval and request certificates on behalf of other users (ESC3)",
                  ("attack:T1649",)),
    "adcs.esc4": ("critical", "Certificate template {template}: {who} may change the template (full control or "
                  "write rights) and so make it issue certificates as anyone (ESC4)", ("attack:T1649",)),
    "adcs.esc9": ("medium", "Certificate template {template}: {who} may enrol for a client-authentication "
                  "certificate without the security extension, which weak certificate mapping trusts (ESC9)",
                  ("attack:T1649",)),
    "adcs.esc15": ("high", "Certificate template {template} (schema version 1): {who} may enrol and supply the "
                   "subject, and add application policies to the request (ESC15, CVE-2024-49019)",
                   ("attack:T1649",)),
}  # fmt: skip


@dataclass(frozen=True)
class Ace:
    sid: str
    rights: frozenset[str]
    allow: bool
    object_type: str


@dataclass(frozen=True)
class Template:
    name: str
    name_flag: int
    enrollment_flag: int
    ra_signatures: int
    schema_version: int
    ekus: frozenset[str]
    aces: tuple[Ace, ...] | None  # None: the access rules could not be read


def _int(value: Any) -> int | None:
    text = str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
    return int(text) if re.fullmatch(r"-?[0-9]{1,11}", text) else None


def _strings(value: Any, pattern: re.Pattern[str], limit: int = 64) -> list[str] | None:
    """A list of strings matching `pattern` (a lone string is a one-element list), else None."""
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list):
        return None
    return [v for v in items[:limit] if isinstance(v, str) and pattern.fullmatch(v)]


def _ace(entry: Any) -> Ace | None:
    if not isinstance(entry, dict):
        return None
    sid, rights, kind, object_type = (entry.get(k) for k in ("sid", "rights", "type", "object_type"))
    if not (isinstance(sid, str) and _SID.fullmatch(sid) and isinstance(rights, str) and len(rights) < 512):
        return None
    if kind not in ("Allow", "Deny") or not (isinstance(object_type, str) and _GUID.fullmatch(object_type)):
        return None
    return Ace(sid, frozenset(r.strip() for r in rights.split(",")), kind == "Allow", object_type.lower())


def _template(entry: Any) -> Template | None:
    if not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not _NAME.fullmatch(entry["name"]):
        return None
    raw = entry.get("aces")
    raw = [raw] if isinstance(raw, dict) else raw
    aces = tuple(a for a in map(_ace, raw[:MAX_ACES]) if a) if isinstance(raw, list) else None
    ekus = (_strings(entry.get("ekus"), _OID) or []) + (_strings(entry.get("application_policies"), _OID) or [])
    return Template(
        name=entry["name"],
        name_flag=_int(entry.get("name_flag")) or 0,
        enrollment_flag=_int(entry.get("enrollment_flag")) or 0,
        ra_signatures=_int(entry.get("ra_signatures")) or 0,
        schema_version=_int(entry.get("schema_version")) or 1,
        ekus=frozenset(ekus),
        aces=aces,
    )


def parse(adcs: Any) -> dict[str, Any]:
    """{present, published (template names any CA publishes), templates, partial} from the
    collector's `adcs` object. A failed or cut read is partial: nothing then retires."""
    if not isinstance(adcs, dict) or not isinstance(adcs.get("present"), bool) or adcs.get("error"):
        return {"present": True, "published": frozenset(), "templates": [], "partial": True}
    if not adcs["present"]:
        return {"present": False, "published": frozenset(), "templates": [], "partial": False}
    cas_raw = [adcs.get("cas")] if isinstance(adcs.get("cas"), dict) else adcs.get("cas")
    templates_raw = adcs.get("templates")
    templates_raw = [templates_raw] if isinstance(templates_raw, dict) else templates_raw
    published: set[str] = set()
    for ca in cas_raw[:MAX_CAS] if isinstance(cas_raw, list) else []:
        if isinstance(ca, dict):
            published.update(_strings(ca.get("templates"), _NAME, MAX_TEMPLATES) or [])
    templates = (
        [t for t in map(_template, templates_raw[:MAX_TEMPLATES]) if t] if isinstance(templates_raw, list) else []
    )
    unread = any(t.aces is None for t in templates if t.name in published)
    partial = (not isinstance(cas_raw, list) or not isinstance(templates_raw, list) or unread
               or bool(adcs.get("cas_truncated")) or bool(adcs.get("templates_truncated")))  # fmt: skip
    return {"present": True, "published": frozenset(published), "templates": templates, "partial": partial}


def low_privileged(domain_sid: str | None) -> dict[str, str]:
    """SID -> name of the principals any user or computer of the domain is a member of."""
    names = dict(WELL_KNOWN)
    if domain_sid and _DOMAIN_SID.fullmatch(domain_sid):
        names.update({f"{domain_sid}-{rid}": label for rid, label in DOMAIN_GROUPS.items()})
    return names


def _who(aces: tuple[Ace, ...], low: dict[str, str], wanted: Any) -> list[str]:
    return sorted({low[a.sid] for a in aces if a.allow and a.sid in low and wanted(a)})


def _may_enrol(ace: Ace) -> bool:
    return "GenericAll" in ace.rights or ("ExtendedRight" in ace.rights and ace.object_type in ENROLL_RIGHTS)


def _may_write(ace: Ace) -> bool:
    return bool(ace.rights & WRITE_RIGHTS) or ("WriteProperty" in ace.rights and ace.object_type == ALL_OBJECTS)


def template_rules(template: Template, low: dict[str, str]) -> list[tuple[str, list[str]]]:
    """(rule, the low-privileged principals that make it so) for one published template."""
    if template.aces is None:
        return []
    found = []
    writers = _who(template.aces, low, _may_write)
    if writers:
        found.append(("adcs.esc4", writers))
    enrollers = _who(template.aces, low, _may_enrol)
    if not enrollers:
        return found
    unattended = not template.enrollment_flag & PEND_ALL_REQUESTS and template.ra_signatures <= 0
    supplies_subject = bool(template.name_flag & ENROLLEE_SUPPLIES_SUBJECT)
    client_auth = not template.ekus or bool(template.ekus & CLIENT_AUTH)
    if unattended and supplies_subject and client_auth:
        found.append(("adcs.esc1", enrollers))
    if unattended and (not template.ekus or ANY_PURPOSE in template.ekus):
        found.append(("adcs.esc2", enrollers))
    if unattended and REQUEST_AGENT in template.ekus:
        found.append(("adcs.esc3", enrollers))
    if template.enrollment_flag & NO_SECURITY_EXTENSION and client_auth:
        found.append(("adcs.esc9", enrollers))
    if template.schema_version == 1 and supplies_subject and unattended:
        found.append(("adcs.esc15", enrollers))
    return found


def findings(domain: str, data: dict[str, Any], domain_sid: str | None) -> list[dict[str, Any]]:
    """One finding per published template and rule, under the domain (`ad:<domain>`)."""
    from src.posture.scanners.ad import LAYER, host_id

    low = low_privileged(domain_sid)
    found = []
    for template in data["templates"]:
        if template.name not in data["published"]:
            continue
        for rule, who in template_rules(template, low):
            severity, title, refs = RULES[rule]
            found.append({
                "host_id": host_id(domain), "layer": LAYER, "confidence": "high",
                "rule": {"id": rule, "name": rule.removeprefix("adcs.").upper(), "ruleset": "posture-ad",
                         "severity": severity},
                "title": title.format(template=template.name, who=", ".join(who))[:300],
                "package": {"name": template.name, "type": "adcs_template"},
                "control_refs": list(refs),
            })  # fmt: skip
    return found

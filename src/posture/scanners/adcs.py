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
ESC8, ESC11: EDITF flags, CA officer rights, web enrolment, RPC encryption), nor the CA's own
enrolment permissions, Enrollment Agent restrictions (ESC3) or whether the November 2024 updates are
installed (ESC15). Only Allow entries are counted (a Deny is not evaluated), and low-privileged means
the fixed set below: each can over-report, never under-report. A value posture cannot use makes the
template, and so the domain, partial: nothing retires on a doubtful read. Rule texts are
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
ENROLLEE_SUPPLIES_SAN = 0x10000  # msPKI-Certificate-Name-Flag: the subject alternative name (as good for ESC1)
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
TEMPLATE_CLASS = "pKICertificateTemplate"
UNREADABLE = "templates_unreadable"  # the collector's flag: the Certificate Templates container not visible
# attributes whose write access lets a principal make a template ESC1 (their GUIDs come from the schema read)
DANGEROUS_ATTRIBUTES = ("msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "pKIExtendedKeyUsage",
                        "msPKI-RA-Signature", "msPKI-Certificate-Application-Policy", "msPKI-RA-Application-Policies")  # fmt: skip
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
    applies: bool  # False: inherit-only (it applies to child objects, not this one)


@dataclass(frozen=True)
class Template:
    name: str
    name_flag: int
    enrollment_flag: int
    ra_signatures: int
    schema_version: int
    ekus: frozenset[str]
    owner: str | None
    aces: tuple[Ace, ...] | None  # None: not read whole (unreadable, cut, or a value posture cannot use)


class _Unread(ValueError):
    """A template value posture cannot use: the template counts as not read."""


def _int(value: Any) -> int | None:
    text = str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
    return int(text) if re.fullmatch(r"-?[0-9]{1,11}", text) else None


def _strings(value: Any, pattern: re.Pattern[str], limit: int = 64) -> list[str] | None:
    """A list of strings matching `pattern` (a lone string is a one-element list), else None."""
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list):
        return None
    return [v for v in items[:limit] if isinstance(v, str) and pattern.fullmatch(v)]


def _all_strings(value: Any, pattern: re.Pattern[str], limit: int) -> list[str]:
    """Every item, or _Unread: one bad or one too many is a list posture did not read whole."""
    items = [] if value is None else [value] if isinstance(value, str) else value
    if not isinstance(items, list) or len(items) > limit:
        raise _Unread
    if not all(isinstance(v, str) and pattern.fullmatch(v) for v in items):
        raise _Unread
    return list(items)


def _flag(entry: dict[str, Any], key: str, default: int | None = 0) -> int:
    raw = entry.get(key)
    value = default if raw is None else _int(raw)
    if value is None:
        raise _Unread
    return value


def _ace(entry: Any) -> Ace:
    """One access rule. Inherit-only entries do not apply to the template itself; the access check
    ignores InheritedObjectType for an entry that does apply, so posture does too."""
    if not isinstance(entry, dict):
        raise _Unread
    sid, rights, kind, object_type = (entry.get(k) for k in ("sid", "rights", "type", "object_type"))
    inherit_only = entry.get("inherit_only", False)
    if not (isinstance(sid, str) and _SID.fullmatch(sid) and isinstance(rights, str) and len(rights) < 512):
        raise _Unread
    if kind not in ("Allow", "Deny") or not isinstance(inherit_only, bool):
        raise _Unread
    if not (isinstance(object_type, str) and _GUID.fullmatch(object_type)):
        raise _Unread
    return Ace(sid, frozenset(r.strip() for r in rights.split(",")), kind == "Allow", object_type.lower(),
               not inherit_only)  # fmt: skip


def _template(entry: Any) -> Template | None:
    """A template, or None for an entry with no usable name. Any value posture cannot use (a bad
    flag or OID, an access rule it cannot read, a list cut short) makes the template unread
    (aces None): never a guess that could raise or retire a finding."""
    if not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not _NAME.fullmatch(entry["name"]):
        return None
    owner = entry.get("owner")
    try:
        if not (isinstance(owner, str) and _SID.fullmatch(owner)):
            raise _Unread  # an owner posture cannot read could be the one that makes it ESC4
        raw = entry.get("aces")
        raw = [raw] if isinstance(raw, dict) else raw
        if not isinstance(raw, list) or len(raw) > MAX_ACES:
            raise _Unread
        aces: tuple[Ace, ...] | None = tuple(_ace(a) for a in raw)
        ekus = _all_strings(entry.get("ekus"), _OID, 64) + _all_strings(entry.get("application_policies"), _OID, 64)
        flags = (_flag(entry, "name_flag"), _flag(entry, "enrollment_flag"), _flag(entry, "ra_signatures"),
                 _flag(entry, "schema_version", None))  # fmt: skip
    except _Unread:
        return Template(entry["name"], 0, 0, 0, 0, frozenset(), None, None)
    return Template(entry["name"], *flags, ekus=frozenset(ekus), owner=owner, aces=aces)


def _schema(adcs: dict[str, Any]) -> tuple[frozenset[str], bool]:
    """(the GUIDs whose write access makes ESC4: the dangerous attributes, and the template class,
    which as a WriteProperty object type means every attribute; whether all of them were read)."""
    raw = adcs.get("schema_guids")
    found = (
        {k: v.lower() for k, v in raw.items() if isinstance(v, str) and _GUID.fullmatch(v)}
        if isinstance(raw, dict)
        else {}
    )
    wanted = (*DANGEROUS_ATTRIBUTES, TEMPLATE_CLASS)
    dangerous = frozenset(found[name] for name in wanted if name in found)
    return dangerous, len(dangerous) == len(wanted)


def parse(adcs: Any) -> dict[str, Any]:
    """{present, published (lower-cased template names any CA publishes), templates, dangerous
    (attribute and class GUIDs), partial} from the collector's `adcs` object. A failed or cut read,
    a template entry posture cannot use, or a published template not read whole is partial: nothing
    retires. One published name with no template object (a deleted template a CA still lists) is no
    template anyone can enrol in, not a doubtful read; but published names and none of them found
    (or a Certificate Templates container the scan account cannot see) is a read that saw nothing."""
    if not isinstance(adcs, dict) or not isinstance(adcs.get("present"), bool) or adcs.get("error"):
        return {"present": True, "published": frozenset(), "templates": [], "dangerous": frozenset(), "partial": True}
    if not adcs["present"]:
        return {"present": False, "published": frozenset(), "templates": [], "dangerous": frozenset(), "partial": False}
    dangerous, schema_whole = _schema(adcs)
    cas_raw = [adcs.get("cas")] if isinstance(adcs.get("cas"), dict) else adcs.get("cas")
    templates_raw = adcs.get("templates")
    templates_raw = [templates_raw] if isinstance(templates_raw, dict) else templates_raw
    published: set[str] = set()
    cas_whole = isinstance(cas_raw, list) and len(cas_raw) <= MAX_CAS
    for ca in cas_raw[:MAX_CAS] if isinstance(cas_raw, list) else []:
        if not isinstance(ca, dict):
            cas_whole = False
            continue
        names = ca.get("templates")
        names = [names] if isinstance(names, str) else names
        try:
            published.update(n.lower() for n in _all_strings(names, _NAME, MAX_TEMPLATES))
        except _Unread:
            cas_whole = False
    templates_whole = isinstance(templates_raw, list) and len(templates_raw) <= MAX_TEMPLATES
    raw_list = templates_raw[:MAX_TEMPLATES] if isinstance(templates_raw, list) else []
    templates = [t for t in map(_template, raw_list) if t]
    dropped = len(templates) != len(raw_list)  # an entry with no usable name: it may be a published one
    by_name = {t.name.lower(): t for t in templates}
    unread = any(by_name[name].aces is None for name in published if name in by_name)
    saw_none = bool(published) and not any(name in by_name for name in published)
    unread = unread or saw_none or adcs.get(UNREADABLE) is not False
    partial = (not cas_whole or not templates_whole or dropped or unread or not schema_whole
               or bool(adcs.get("cas_truncated")) or bool(adcs.get("templates_truncated")))  # fmt: skip
    return {"present": True, "published": frozenset(published), "templates": templates, "dangerous": dangerous,
            "partial": partial}  # fmt: skip


def usable_domain_sid(domain_sid: Any) -> bool:
    return isinstance(domain_sid, str) and bool(_DOMAIN_SID.fullmatch(domain_sid))


def low_privileged(domain_sid: str | None) -> dict[str, str]:
    """SID -> name of the principals any user or computer of the domain is a member of."""
    names = dict(WELL_KNOWN)
    if usable_domain_sid(domain_sid):
        names.update({f"{domain_sid}-{rid}": label for rid, label in DOMAIN_GROUPS.items()})
    return names


def _who(aces: tuple[Ace, ...], low: dict[str, str], wanted: Any) -> list[str]:
    return sorted({low[a.sid] for a in aces if a.allow and a.applies and a.sid in low and wanted(a)})


def _may_enrol(ace: Ace) -> bool:
    return "GenericAll" in ace.rights or ("ExtendedRight" in ace.rights and ace.object_type in ENROLL_RIGHTS)


def template_rules(template: Template, low: dict[str, str], dangerous: frozenset[str] = frozenset()) -> list[
    tuple[str, list[str]]
]:  # fmt: skip
    """(rule, the low-privileged principals that make it so) for one published template;
    `dangerous`: the GUIDs of the attributes whose write access makes ESC4."""
    if template.aces is None:
        return []
    found = []

    def may_write(ace: Ace) -> bool:
        attribute = ace.object_type == ALL_OBJECTS or ace.object_type in dangerous
        return bool(ace.rights & WRITE_RIGHTS) or ("WriteProperty" in ace.rights and attribute)

    writers = set(_who(template.aces, low, may_write))
    if template.owner in low:
        writers.add(f"{low[template.owner]} (owner)")
    if writers:
        found.append(("adcs.esc4", sorted(writers)))
    enrollers = _who(template.aces, low, _may_enrol)
    if not enrollers:
        return found
    unattended = not template.enrollment_flag & PEND_ALL_REQUESTS and template.ra_signatures <= 0
    supplies_subject = bool(template.name_flag & (ENROLLEE_SUPPLIES_SUBJECT | ENROLLEE_SUPPLIES_SAN))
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
        if template.name.lower() not in data["published"]:
            continue
        shown = "".join(c for c in template.name if c.isprintable())  # no bidi or zero-width trickery in titles
        for rule, who in template_rules(template, low, data.get("dangerous", frozenset())):
            severity, title, refs = RULES[rule]
            found.append({
                "host_id": host_id(domain), "layer": LAYER, "confidence": "high",
                "rule": {"id": rule, "name": rule.removeprefix("adcs.").upper(), "ruleset": "posture-ad",
                         "severity": severity},
                "title": title.format(template=shown, who=", ".join(who))[:300],
                "package": {"name": template.name, "type": "adcs_template"},
                "control_refs": list(refs),
            })  # fmt: skip
    return found

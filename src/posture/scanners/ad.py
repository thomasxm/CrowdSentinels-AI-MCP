"""Active Directory posture rules, evaluated on the controller from what
collect_windows_ad.yml read over LDAP as a domain user. Findings belong to the domain, not to the
host that asked: host id `ad:<domain>`, layer `active_directory`, one finding per affected account
(the account is the finding's package) or per domain setting. Rule texts are posture's own (no
third-party rule text is reproduced); references are MITRE ATT&CK techniques.

Everything from the host is untrusted: names and numbers are validated, lists are
capped, and a list the host says it cut short makes the domain partial (nothing then retires).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from src.posture.scanners import adcs

LAYER = "active_directory"
MAX_BYTES = 8 << 20
MAX_ACCOUNTS = 5000
KRBTGT_MAX_AGE = timedelta(days=180)
STALE_ADMIN = timedelta(days=90)
FUNCTIONAL_2016 = 7  # msDS-Behavior-Version of Windows Server 2016
UAC = {"disabled": 0x2, "passwd_notreqd": 0x20, "reversible": 0x80, "server_trust": 0x2000,
       "dont_expire": 0x10000, "trusted_for_delegation": 0x80000, "des_only": 0x200000, "no_preauth": 0x400000}  # fmt: skip
# msDS-SupportedEncryptionTypes bits: the weak ones (DES, RC4) and the strong ones (AES)
ENC = {"des_crc": 0x1, "des_md5": 0x2, "rc4": 0x4, "aes128": 0x8, "aes256": 0x10}
ENC_WEAK = ENC["des_crc"] | ENC["des_md5"] | ENC["rc4"]
ENC_AES = ENC["aes128"] | ENC["aes256"]
MIN_PASSWORD_LENGTH = 8  # below this a password policy is weak
MAX_POLICIES = 200  # fine-grained policies read before the list is cut
MAX_RBCD = 500  # principals configured for resource-based delegation read before the list is cut
_DOMAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
_ACCOUNT = re.compile(r"[^\x00-\x1f\x7f\"/\\\[\]:;|=,+*?<>]{1,104}")
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
# the last tick a datetime can hold (9999-12-31): beyond it a host's value is no date at all
_MAX_TICKS = int((datetime(9999, 12, 31, tzinfo=timezone.utc) - _FILETIME_EPOCH).total_seconds()) * 10_000_000

# rule id -> (severity, title template, ATT&CK refs)
RULES = {
    "ad.asrep_roastable": ("high", "Kerberos pre-authentication is not required for {account}: its AS-REP can be "
                           "requested and cracked offline (AS-REP roasting)", ("attack:T1558.004",)),
    "ad.kerberoastable_privileged": ("high", "Privileged account {account} has a service principal name: its service "
                                     "ticket can be requested and cracked offline (Kerberoasting)", ("attack:T1558.003",)),
    "ad.kerberoastable": ("medium", "User account {account} has a service principal name: its service ticket can be "
                          "requested and cracked offline (Kerberoasting)", ("attack:T1558.003",)),
    "ad.unconstrained_delegation": ("high", "{account} is trusted for unconstrained delegation: it receives forwardable "
                                    "tickets of every user that authenticates to it", ("attack:T1558",)),
    "ad.reversible_password": ("high", "{account} stores its password with reversible encryption",
                               ("attack:T1003.006",)),
    "ad.password_not_required": ("medium", "{account} may have an empty password (PASSWD_NOTREQD)", ("attack:T1078.002",)),
    "ad.des_only": ("medium", "{account} is limited to DES Kerberos keys", ("attack:T1558",)),
    "ad.privileged_password_never_expires": ("medium", "Privileged account {account}'s password never expires",
                                             ("attack:T1078.002",)),
    "ad.stale_privileged_account": ("low", "Privileged account {account} has not logged on for more than 90 days and "
                                    "is still enabled", ("attack:T1078.002",)),
    "ad.krbtgt_password_old": ("medium", "The krbtgt password is older than 180 days: forged tickets (golden tickets) "
                               "made with its old key keep working", ("attack:T1558.001",)),
    "ad.machine_account_quota": ("medium", "Any authenticated user may join {value} computers to the domain "
                                 "(ms-DS-MachineAccountQuota)", ("attack:T1136.002",)),
    "ad.laps_absent": ("medium", "Neither Windows LAPS nor legacy LAPS is in the schema: local administrator passwords "
                       "are not rotated by AD", ("attack:T1078.003",)),
    "ad.guest_enabled": ("medium", "The domain Guest account is enabled", ("attack:T1078.001",)),
    "ad.schema_or_enterprise_admins_not_empty": ("low", "{value} has standing members (they should be empty outside "
                                                 "changes)", ("attack:T1078.002",)),
    "ad.functional_level_old": ("low", "The domain functional level is below Windows Server 2016", ()),
    "ad.rbcd_configured": ("high", "{account} allows another principal to act on its behalf (resource-based "
                           "constrained delegation): that principal can impersonate any user to it", ("attack:T1558.003",)),
    "ad.weak_kerberos_encryption": ("medium", "{account} has a service principal name and permits weak Kerberos "
                                    "encryption (RC4 or DES) without AES: its service ticket is faster to crack",
                                    ("attack:T1558.003",)),
    "ad.weak_password_policy": ("high", "Password policy {value} is weak: {detail}", ("attack:T1110",)),
}  # fmt: skip


class AdDataError(ValueError):
    """The host's answer cannot be used."""


@dataclass(frozen=True)
class Account:
    name: str
    uac: int
    admin: bool
    spn: bool
    pwd_last_set: datetime | None
    last_logon: datetime | None
    enc_types: int | None = None  # msDS-SupportedEncryptionTypes, or None when the account does not set it


def _int(value: Any) -> int | None:
    text = str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
    return int(text) if re.fullmatch(r"-?[0-9]{1,20}", text) else None


def _filetime(value: Any) -> datetime | None:
    ticks = _int(value)
    if ticks is None or ticks <= 0 or ticks > _MAX_TICKS:
        return None
    return _FILETIME_EPOCH + timedelta(microseconds=ticks // 10)


def _account(entry: Any) -> Account | None:
    if not isinstance(entry, dict):
        return None
    name, uac = entry.get("sAMAccountName"), _int(entry.get("userAccountControl"))
    if not isinstance(name, str) or not _ACCOUNT.fullmatch(name) or uac is None:
        return None
    return Account(name, uac, _int(entry.get("adminCount")) == 1, entry.get("servicePrincipalName") is not None,
                   _filetime(entry.get("pwdLastSet")), _filetime(entry.get("lastLogonTimestamp")),
                   _int(entry.get("msDS-SupportedEncryptionTypes")))  # fmt: skip


def parse(stdout: str) -> dict[str, Any]:
    """The validated answer: {joined, domain, users, computers, ..., partial}; raises AdDataError."""
    if len(stdout.encode("utf-8", errors="replace")) > MAX_BYTES:
        raise AdDataError("the AD answer is larger than posture reads")
    try:
        data = json.loads(stdout)
    except (ValueError, RecursionError) as exc:
        raise AdDataError("the AD answer is not JSON posture reads") from exc
    if not isinstance(data, dict) or not isinstance(data.get("joined"), bool):
        raise AdDataError("the AD answer is not posture's directory read")
    if not data["joined"]:
        return {"joined": False}
    domain = data.get("domain")
    if not isinstance(domain, str) or not _DOMAIN.fullmatch(domain):
        raise AdDataError("the AD answer names no usable domain")
    if _dns(data.get("naming_context")) != domain.lower():
        raise AdDataError(
            "the LDAP reads came from another domain than the computer's (a scan account of another domain?)"
        )
    users_raw, computers_raw = _listed(data.get("users")), _listed(data.get("computers"))
    users = [a for a in (map(_account, users_raw[:MAX_ACCOUNTS]) if isinstance(users_raw, list) else []) if a]
    computers = [
        a for a in (map(_account, computers_raw[:MAX_ACCOUNTS]) if isinstance(computers_raw, list) else []) if a
    ]
    groups_raw = data.get("groups")
    groups: dict[str, Any] = groups_raw if isinstance(groups_raw, dict) else {}
    counts = {rid: _int(groups.get(rid)) for rid in ("512", "518", "519", "525")}
    # Schema and Enterprise Admins live in the forest root only: a child domain has neither (a
    # collector that does not say is read as the forest root's, so a missing count stays partial)
    forest_root = data.get("forest_root") is not False
    guest = _int(data.get("guest_uac"))
    laps = data.get("laps")
    sid = data.get("domain_sid")
    # rbcd: a lone name serializes as a bare string, none as null (an older collector also omits it):
    # treat both as "read, nothing found", not as a partial read; only a wrong type is unreadable.
    rb = data.get("rbcd")
    rb_list = [rb] if isinstance(rb, str) else ([] if rb is None else rb)
    rbcd = (
        [n for n in rb_list if isinstance(n, str) and _ACCOUNT.fullmatch(n)][:MAX_RBCD]
        if isinstance(rb_list, list)
        else []
    )
    policies_raw = _listed(data.get("password_policies"))
    policies = [p for p in (map(_policy, policies_raw[:MAX_POLICIES]) if isinstance(policies_raw, list) else []) if p]
    certificates = adcs.parse(data.get("adcs"))  # absent (an older collector) or failed: partial
    return {
        "joined": True,
        "domain": domain.lower(),
        "users": users,
        "computers": computers,
        "krbtgt": _filetime(data.get("krbtgt_pwd_last_set")),
        "quota": _int(data.get("machine_account_quota")),
        "level": _int(data.get("functional_level")),
        "groups": counts,
        "guest_uac": guest,
        "laps": [n for n in laps if isinstance(n, str)][:4] if isinstance(laps, list) else None,
        "domain_sid": sid if isinstance(sid, str) and len(sid) < 128 else None,
        "rbcd": rbcd,
        "password_policies": policies,
        "adcs": certificates,
        "partial": certificates["partial"]
        # published templates, but no domain SID: Domain Users / Domain Computers cannot be judged
        or (bool(certificates["published"]) and not adcs.usable_domain_sid(sid))
        or bool(data.get("users_truncated"))
        or bool(data.get("computers_truncated"))
        or not isinstance(users_raw, list)
        or not isinstance(computers_raw, list)
        or not isinstance(laps, list)
        # a value that could not be read: what it would show must not retire
        or (forest_root and (counts["518"] is None or counts["519"] is None))
        or guest is None
        or not isinstance(rb_list, list)
        or (policies_raw is not None and not isinstance(policies_raw, list))
        or bool(data.get("rbcd_truncated"))
        or bool(data.get("password_policies_partial")),
    }


def _policy(entry: Any) -> dict[str, Any] | None:
    """A password policy the host read: {name, complexity, min_length, lockout}, each validated."""
    if not isinstance(entry, dict):
        return None
    name = entry.get("name")
    if not isinstance(name, str) or not name or len(name) > 256:
        return None
    complexity = entry.get("complexity")
    return {
        "name": name,
        "complexity": complexity if isinstance(complexity, bool) else None,
        "min_length": _int(entry.get("min_length")),
        "lockout": _int(entry.get("lockout")),
    }


def _listed(value: Any) -> Any:
    """A lone result as a one-element list (PowerShell writes a one-element array as an object)."""
    return [value] if isinstance(value, dict) else value


def _dns(naming_context: Any) -> str | None:
    """DC=corp,DC=example -> corp.example (None when it is not a plain domain naming context)."""
    if not isinstance(naming_context, str) or len(naming_context) > 512:
        return None
    parts = [p.strip() for p in naming_context.split(",")]
    if any(not p.upper().startswith("DC=") or not p[3:] for p in parts):
        return None
    return ".".join(p[3:] for p in parts).lower()


def _account_rules(account: Account, now: datetime) -> list[str]:
    if account.uac & UAC["disabled"]:
        return []
    rules = []
    if account.uac & UAC["no_preauth"]:
        rules.append("ad.asrep_roastable")
    if account.spn and account.name.lower() != "krbtgt":
        rules.append("ad.kerberoastable_privileged" if account.admin else "ad.kerberoastable")
        # an account that can be kerberoasted and still permits RC4/DES (set, weak bits on, AES off)
        if account.enc_types and account.enc_types & ENC_WEAK and not account.enc_types & ENC_AES:
            rules.append("ad.weak_kerberos_encryption")
    for flag, rule in (("reversible", "ad.reversible_password"), ("passwd_notreqd", "ad.password_not_required"),
                       ("des_only", "ad.des_only")):  # fmt: skip
        if account.uac & UAC[flag]:
            rules.append(rule)
    if account.admin and account.uac & UAC["dont_expire"]:
        rules.append("ad.privileged_password_never_expires")
    if account.admin and account.last_logon and now - account.last_logon > STALE_ADMIN:
        rules.append("ad.stale_privileged_account")
    if account.uac & UAC["trusted_for_delegation"]:
        rules.append("ad.unconstrained_delegation")
    return rules


def _domain_rules(data: dict[str, Any], now: datetime) -> list[tuple[str, str, str, str]]:
    """(rule, value for the title, package subject when the domain has several, title detail)."""
    found = []
    if data["krbtgt"] and now - data["krbtgt"] > KRBTGT_MAX_AGE:
        found.append(("ad.krbtgt_password_old", "", "", ""))
    if data["quota"]:
        found.append(("ad.machine_account_quota", str(data["quota"]), "", ""))
    if data["laps"] == []:
        found.append(("ad.laps_absent", "", "", ""))
    if data["guest_uac"] is not None and not data["guest_uac"] & UAC["disabled"]:
        found.append(("ad.guest_enabled", "", "", ""))
    for rid, label in (("518", "Schema Admins"), ("519", "Enterprise Admins")):
        if data["groups"].get(rid):
            found.append(("ad.schema_or_enterprise_admins_not_empty", label, label, ""))
    if data["level"] is not None and data["level"] < FUNCTIONAL_2016:
        found.append(("ad.functional_level_old", str(data["level"]), "", ""))
    for policy in data.get("password_policies", []):
        weak = _policy_weakness(policy)
        if weak:
            found.append(("ad.weak_password_policy", policy["name"], policy["name"], weak))
    return found


def _policy_weakness(policy: dict[str, Any]) -> str:
    """What makes a password policy weak, or '' when it is not (unread values do not accuse)."""
    reasons = []
    if policy["complexity"] is False:
        reasons.append("complexity is off")
    if policy["min_length"] is not None and policy["min_length"] < MIN_PASSWORD_LENGTH:
        reasons.append(f"minimum length is {policy['min_length']}")
    if policy["lockout"] == 0:
        reasons.append("no account lockout")
    return ", ".join(reasons)


def host_id(domain: str) -> str:
    return f"ad:{domain}"


def six_digit_fraction(text: str) -> str:
    """.NET writes 1 to 7 fraction digits; Python 3.10's fromisoformat reads exactly 3 or 6: pad
    or cut the first fraction to 6."""
    return re.sub(r"\.([0-9]+)", lambda m: "." + (m.group(1) + "000000")[:6], text, count=1)


def iso_text(text: str) -> str:
    """ISO 8601 as any Python from 3.10 reads it: Z as +00:00, a +0100 zone as +01:00, and the
    fraction padded or cut to six digits."""
    text = re.sub(r"([+-][0-9]{2})([0-9]{2})$", r"\1:\2", text.strip().replace("Z", "+00:00"))
    return six_digit_fraction(text)


def run_label(domain: str) -> str:
    """The domain as part of a run id (at most 128 characters in all): whole up to 60 characters,
    else cut, with a hash of the whole name so two long domains never share one."""
    return domain if len(domain) <= 60 else f"{domain[:51]}-{hashlib.sha256(domain.encode()).hexdigest()[:8]}"


def _finding(domain: str, rule: str, account: str = "", value: str = "", subject: str = "",
             detail: str = "", pkg_type: str = "ad_group") -> dict[str, Any]:  # fmt: skip
    severity, template, refs = RULES[rule]
    finding: dict[str, Any] = {
        "host_id": host_id(domain), "layer": LAYER, "confidence": "high",
        "rule": {"id": rule, "name": rule.removeprefix("ad.").replace("_", " "), "ruleset": "posture-ad",
                 "severity": severity},
        "title": template.format(account=account or domain, value=value, detail=detail)[:300],
        "control_refs": list(refs),
    }  # fmt: skip
    if account:
        finding["package"] = {"name": account, "type": "ad_account"}
    elif subject:  # a value (a quota, a level) is never the identity: it changes while the issue stays
        finding["package"] = {"name": subject, "type": pkg_type}
    return finding


def findings(data: dict[str, Any], now: datetime) -> list[dict[str, Any]]:
    """Every finding for one domain's answer (parse()); computers that are domain controllers are
    expected to hold unconstrained delegation and are skipped for that rule."""
    domain, found = data["domain"], []
    for account in data["users"]:
        found += [_finding(domain, rule, account.name) for rule in _account_rules(account, now)]
    for computer in data["computers"]:
        if computer.uac & UAC["trusted_for_delegation"] and not computer.uac & UAC["server_trust"]:
            found.append(_finding(domain, "ad.unconstrained_delegation", computer.name))
    for name in data.get("rbcd", []):
        found.append(_finding(domain, "ad.rbcd_configured", name))
    pkg = {"ad.weak_password_policy": "ad_policy"}  # pragma: allowlist secret
    found += [
        _finding(domain, rule, value=value, subject=subject, detail=detail, pkg_type=pkg.get(rule, "ad_group"))
        for rule, value, subject, detail in _domain_rules(data, now)
    ]
    return found + adcs.findings(domain, data["adcs"], data["domain_sid"])

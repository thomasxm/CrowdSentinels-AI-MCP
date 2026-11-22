"""HardeningKitty's administrator-only checks, evaluated on the controller from what the
Windows audit identity collected (collect: admin in audit_windows_config.yml): audit policy
(`auditpol /backup`), security options and user rights (`secedit /export`), account policy
(`net accounts`), the built-in Administrator and Guest accounts, Defender ASR rules and service
start types. Each check's value is derived as HardeningKitty 0.9.4 derives it, then compared with
src/posture/scanners/pscompare.py, except where HardeningKitty's own parsing is wrong:

- accountpolicy: HardeningKitty's `net accounts` regex reads "Never"/"None" as blank (0), so a
  lockout threshold of Never passes "<= 3"; posture reads the value after the colon.
- accesschk (user rights): HardeningKitty finds the privilege by substring (SeNetworkLogonRight
  also matches SeDenyNetworkLogonRight, and two matching lines break the read) and sorts only the
  recommendation; posture reads the privilege's own line and sorts both sides.

Everything from the host is untrusted and validated here; a check whose data is not
there is unread (the host is then partial), never guessed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from src.posture.scanners import pscompare

METHODS = ("auditpol", "secedit", "accesschk", "accountpolicy", "localaccount", "MpPreferenceAsr", "service")
MAX_BYTES = 2 << 20
AUDIT_SETTINGS = {"0": "No Auditing", "1": "Success", "2": "Failure", "3": "Success and Failure"}
# HardeningKitty's `net accounts` line for each account policy check (English output, as upstream)
NET_ACCOUNTS = {
    "force user logoff how long after time expires": 0,
    "network security: force logoff when logon hours expires": 0,
    "minimum password age": 1,
    "maximum password age": 2,
    "minimum password length": 3,
    "length of password history maintained": 4,
    "account lockout threshold": 5,
    "account lockout duration": 6,
    "reset account lockout counter": 7,
}
WELL_KNOWN = {
    "builtin\\account operators": "S-1-5-32-548", "builtin\\administrators": "S-1-5-32-544",
    "builtin\\backup operators": "S-1-5-32-551", "builtin\\guests": "S-1-5-32-546",
    "builtin\\power users": "S-1-5-32-547", "builtin\\print operators": "S-1-5-32-550",
    "builtin\\remote desktop users": "S-1-5-32-555", "builtin\\server operators": "S-1-5-32-549",
    "builtin\\users": "S-1-5-32-545", "everyone": "S-1-1-0", "nt authority\\anonymous logon": "S-1-5-7",
    "nt authority\\authenticated users": "S-1-5-11", "nt authority\\enterprise domain controllers": "S-1-5-9",
    "nt authority\\iusr": "S-1-5-17", "nt authority\\local account and member of administrators group": "S-1-5-114",
    "nt authority\\local account": "S-1-5-113", "nt authority\\local service": "S-1-5-19",
    "nt authority\\network service": "S-1-5-20", "nt authority\\service": "S-1-5-6", "nt authority\\system": "S-1-5-18",
    "nt service\\wdiservicehost": "S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420",
    "nt virtual machine\\virtual machines": "S-1-5-83-0",
    "restricted services\\printspoolerservice": "S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229",
    "window manager\\window manager group": "S-1-5-90-0",
}  # fmt: skip
_SID = re.compile(r"S-1-[0-9]+(?:-[0-9]+){1,14}")
_GUID = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
_TEXT = re.compile(r"[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]{0,4096}")
_CONTROL_IN_DOCUMENT = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class AdminDataError(ValueError):
    """The audit identity's answer cannot be used."""


@dataclass(frozen=True)
class AdminData:
    elevated: bool
    domain_sid: str | None  # the audit account's domain (or machine) SID

    audit: dict[str, str] | None  # subcategory GUID (upper) -> setting text
    security: dict[str, dict[str, str]] | None  # secedit section -> key -> value (both lower-cased)
    net: list[str] | None
    accounts: dict[str, dict[str, Any]] | None  # "500"/"501" -> {enabled, name}; None: not readable
    asr: tuple[tuple[str, ...], tuple[Any, ...]] | None
    services: dict[str, dict[str, Any]] = field(default_factory=dict)  # name lower -> {type, start}
    user: str = ""  # the account Windows says ran (DOMAIN\\user)
    machine_sid: str | None = None  # the local accounts' SID (HardeningKitty's $ComputerSid); None on a DC
    values: tuple[dict[str, Any], ...] = ()  # registry reads of the administrator-only keys


def _ini(text: str) -> dict[str, dict[str, str]]:
    sections: dict[str, dict[str, str]] = {}
    current = None
    for line in map(str.strip, text.splitlines()):
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1].strip().lower(), {})
        elif current is not None and "=" in line:
            key, _, value = line.partition("=")
            current[key.strip().lower()] = value.strip()
    return sections


def _audit(text: str) -> dict[str, str]:
    settings = {}
    for line in text.splitlines():
        cells = line.split(",")
        if len(cells) >= 7 and _GUID.fullmatch(cells[3].strip()) and cells[6].strip() in AUDIT_SETTINGS:
            settings[cells[3].strip().upper()] = AUDIT_SETTINGS[cells[6].strip()]
    return settings


def _text(value: Any) -> str | None:
    """A short field (a name, a start type)."""
    return value if isinstance(value, str) and _TEXT.fullmatch(value) else None


def _document(value: Any) -> str | None:
    """A whole exported file (secedit, auditpol): any size up to the answer's, no NUL or other
    control characters but line ends and tabs."""
    return value if isinstance(value, str) and not _CONTROL_IN_DOCUMENT.search(value) else None


def _asr(value: Any) -> tuple[tuple[str, ...], tuple[Any, ...]] | None:
    if not isinstance(value, dict):
        return None
    ids, actions = value.get("ids") or [], value.get("actions") or []
    if not isinstance(ids, list) or not isinstance(actions, list) or len(ids) > 200 or len(actions) > 200:
        return None
    return tuple(str(i) for i in ids if isinstance(i, str)), tuple(a for a in actions if type(a) in (int, str))


def _accounts(value: Any) -> dict[str, dict[str, Any]] | None:
    if not isinstance(value, dict):
        return None
    return {rid: {"enabled": entry.get("enabled") is True, "name": _text(entry.get("name")) or ""}
            for rid, entry in value.items() if rid in {"500", "501"} and isinstance(entry, dict)}  # fmt: skip


def _services(value: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(value, dict):
        return {}
    return {name.lower(): {"type": entry.get("type"), "start": _text(entry.get("start")) or ""}
            for name, entry in list(value.items())[:200] if isinstance(entry, dict) and type(entry.get("type")) is int}  # fmt: skip


def parse(stdout: str) -> AdminData:
    """The audit identity's answer, validated; raises AdminDataError."""
    if len(stdout.encode("utf-8", errors="replace")) > MAX_BYTES:
        raise AdminDataError("the audit answer is larger than posture reads")
    try:
        data = json.loads(stdout)
    except (ValueError, RecursionError) as exc:
        raise AdminDataError("the audit answer is not JSON posture reads") from exc
    if not isinstance(data, dict) or not isinstance(data.get("elevated"), bool):
        raise AdminDataError("the audit answer is not posture's administrator read")
    secedit, auditpol, net = _document(data.get("secedit")), _document(data.get("auditpol")), data.get("net")
    sid = data.get("domain_sid")
    return AdminData(
        elevated=data["elevated"],
        domain_sid=sid if isinstance(sid, str) and _SID.fullmatch(sid) else None,
        audit=_audit(auditpol) if auditpol else None,
        security=_ini(secedit) if secedit else None,
        net=[line for line in net[:20] if isinstance(line, str)] if isinstance(net, list) else None,
        accounts=_accounts(data.get("accounts")),
        asr=_asr(data.get("asr")),
        services=_services(data.get("services")),
        user=(_text(data.get("user")) or "")[:256],
        machine_sid=data["machine_sid"]
        if isinstance(data.get("machine_sid"), str) and _SID.fullmatch(data["machine_sid"])
        else None,
        values=tuple(v for v in data.get("values") or [] if isinstance(v, dict))[:4000]
        if isinstance(data.get("values"), list)
        else (),
    )


def _secedit(check: Any, data: AdminData) -> tuple[pscompare.Result, bool] | None:
    if data.security is None:
        return None
    section, _, key = check.argument.partition("\\")
    value = data.security.get(section.strip().lower(), {}).get(key.strip().lower())
    if value is None:
        return "", False  # `$Value -as [int]` of nothing: $null
    try:
        return pscompare.to_int(value), False
    except pscompare.CastError:
        return "", False


def _rights(check: Any, data: AdminData) -> tuple[pscompare.Result, bool] | None:
    if data.security is None:
        return None
    line = data.security.get("privilege rights", {}).get(check.argument.lower())
    if not line:
        return "", False
    return ";".join(sorted((p.strip().lstrip("*") for p in line.split(",") if p.strip()), key=str.lower)), False


def recommended(check: Any, data: AdminData, result: pscompare.Result) -> str:
    """HardeningKitty translates a user right's recommended names to SIDs (sorted) when the host
    holds any; the built-in Administrator and Guest by the local accounts' SID (the computer's, as
    upstream; on a domain controller, which has none, the domain's)."""
    if check.method != "accesschk" or result == "":
        return check.recommended
    sids = []
    for name in check.recommended.split(";"):
        key = name.strip().lower()
        base = data.machine_sid or data.domain_sid
        if key in {"administrator", "guest"} and base:
            sids.append(f"{base}-{500 if key == 'administrator' else 501}")
        else:
            sids.append(WELL_KNOWN.get(key, name))
    return ";".join(sorted(sids, key=str.lower))


def _account_policy(check: Any, data: AdminData) -> tuple[pscompare.Result, bool] | None:
    index = NET_ACCOUNTS.get(check.name.lower())
    if index is None:
        return check.default, True
    if data.net is None or index >= len(data.net) or ":" not in data.net[index]:
        return None
    return data.net[index].rsplit(":", 1)[1].strip(), False


def _auditpol(check: Any, data: AdminData) -> tuple[pscompare.Result, bool] | None:
    if data.audit is None:
        return None
    return data.audit.get(check.argument.strip().upper(), ""), False


def _local_account(check: Any, data: AdminData) -> tuple[pscompare.Result, bool] | None:
    if data.accounts is None:
        return None  # Get-LocalUser failed: unread, never the default (it could retire a finding)
    account = data.accounts.get(check.argument.strip())
    if account is None or not ("account status" in check.name or "Rename" in check.name):
        return check.default, True  # as upstream: no such account, or another kind of check
    return (str(account["enabled"]) if "account status" in check.name else account["name"]), False


def _asr_rule(check: Any, data: AdminData) -> tuple[pscompare.Result, bool]:
    if data.asr is None:
        return check.default, True  # Defender not readable: HardeningKitty's catch gives the default
    ids, actions = data.asr
    for index, rule in enumerate(ids):
        if rule.lower() == check.argument.lower() and index < len(actions):
            action = actions[index]
            return (action if isinstance(action, int) else str(action)), False
    return check.default, False


def _service(check: Any, data: AdminData) -> tuple[pscompare.Result, bool]:
    service = data.services.get(check.argument.lower())
    if service is None or service["type"] < 16:
        return check.default, True
    return service["start"], False


_READERS = {
    "auditpol": _auditpol,
    "secedit": _secedit,
    "accesschk": _rights,
    "accountpolicy": _account_policy,
    "localaccount": _local_account,
    "MpPreferenceAsr": _asr_rule,
}


def result(check: Any, data: AdminData) -> tuple[pscompare.Result, bool] | None:
    """(the value HardeningKitty would compare, whether it is the list's default), or None when
    the data for it was not read; any other method is a service's start type."""
    return _READERS.get(check.method, _service)(check, data)

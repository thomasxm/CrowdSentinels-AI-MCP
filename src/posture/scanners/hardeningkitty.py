"""Windows configuration checks from HardeningKitty's finding lists (plan §7.3, P4), evaluated on
the controller.

HardeningKitty (scipag, MIT) ships finding lists, Microsoft security baselines and CIS benchmarks
per Windows release, and audits a host by running there as an administrator. Posture's Windows
scan identity is a standard user and nothing third-party runs on the host: posture reads the
lists from its pinned content pack (each list's SHA-256 checked against HardeningKitty's own
manifest too), asks the host only for the registry values the lists name
(collect_windows_config.yml, read-only through Microsoft.Win32.RegistryKey), and evaluates them
here as HardeningKitty does (src/posture/scanners/pscompare.py): a value that is not set counts
as the list's DefaultValue; one the scan identity cannot read is never guessed.

Only `Registry` checks are evaluated (about 80% of every list); the others (auditpol, secedit,
user rights, Defender ASR, services, ...) need an administrator and are counted as not assessed.
Everything from the host is untrusted (plan §12.6) and validated here.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
import tarfile
from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import Any

from src.posture.scanners import pscompare

PACK = "hardeningkitty"
LAYER = "config"
MAX_LIST_BYTES = 2 << 20
MAX_COLLECTED_BYTES = 4 << 20
MAX_VALUES = 4000
MAX_TEXT = 4096
MAX_ITEMS = 256
PREFIX = "hklm:\\"
SEVERITY = {"low": "low", "medium": "medium", "high": "high", "": "unknown"}  # a few CIS rows have none
LEVELS = ("L1", "L2", "NG", "BL")  # the CIS lists' Filter column (levels, next-generation, BitLocker)
JOINED = {"machine", "eccurves", "nullsessionpipes", "nullsessionshares"}  # HardeningKitty joins these with ";"
COLUMNS = {"ID", "Category", "Name", "Method", "RegistryPath", "RegistryItem", "DefaultValue", "RecommendedValue",
           "Operator", "Severity"}  # fmt: skip
PRODUCT_TYPES = {"WinNT": "client", "ServerNT": "member", "LanmanNT": "dc"}
KINDS = {"DWord", "QWord", "String", "ExpandString", "MultiString", "Binary", "None", "Unknown"}
INSTALLATION_TYPES = {"Client", "Server", "Server Core"}
MULTI_SESSION = "ServerRdsh"  # Windows 10/11 Enterprise multi-session: a client with a server product type
# keys Windows lets only administrators open (seen live as the scan identity: the winreg ACL, the
# Security event log's key, and on a domain controller NTDS\Parameters, the LDAP signing and channel
# binding settings), so their checks are not assessed, like the other administrator checks
ADMIN_KEYS = (r"system\currentcontrolset\control\securepipeservers\winreg",
              r"system\currentcontrolset\services\eventlog\security",
              r"system\currentcontrolset\services\ntds\parameters")  # fmt: skip
HARDENED_PATHS = r"software\policies\microsoft\windows\networkprovider\hardenedpaths"
_ID = re.compile(r"[0-9A-Za-z][0-9A-Za-z.]{0,31}")
_MANIFEST = re.compile(r"^\s*'(finding_list_[a-z0-9_.]+\.csv)'\s*=\s*'([0-9A-Fa-f]{64})'\s*$", re.MULTILINE)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SHOWN = re.compile(r"[\x20-\x7e]{1,60}")
_BUILD = re.compile(r"[0-9]{4,5}", re.ASCII)
_UNPRINTABLE = re.compile(r"[^\x20-\x7e]")

# (client | server, build) -> list stem; server lists add `_member` or `_dc` (Microsoft) and every
# list ends in `_machine.csv`: the `_user` lists check the running user's HKCU, the scan account's own.
_LISTS = {
    "msft": {
        ("server", 26100): "msft_security_baseline_windows_server_2025_2602",
        ("server", 20348): "msft_security_baseline_windows_server_2022_21h2",
        ("server", 19042): "msft_security_baseline_windows_server_20h2",
        ("server", 19041): "msft_security_baseline_windows_server_2004",
        ("client", 26200): "msft_security_baseline_windows_11_25h2",
        ("client", 26100): "msft_security_baseline_windows_11_24h2",
        ("client", 22631): "msft_security_baseline_windows_11_23h2",
        ("client", 22621): "msft_security_baseline_windows_11_22h2",
        ("client", 22000): "msft_security_baseline_windows_11_21h2",
        ("client", 19045): "msft_security_baseline_windows_10_22h2",
        ("client", 19044): "msft_security_baseline_windows_10_21h2",
        ("client", 19043): "msft_security_baseline_windows_10_20h2_21h1",
        ("client", 19042): "msft_security_baseline_windows_10_20h2_21h1",
        ("client", 19041): "msft_security_baseline_windows_10_2004",
    },
    "cis": {
        ("server", 26100): "cis_microsoft_windows_server_2025_24h2_1.0.0",
        ("server", 20348): "cis_microsoft_windows_server_2022_22h2_4.0.0",
        ("server", 17763): "cis_microsoft_windows_server_2019_1809_3.0.0",
        ("server", 14393): "cis_microsoft_windows_server_2016_1607_3.0.0",
        ("client", 26100): "cis_microsoft_windows_11_enterprise_24h2",
        ("client", 22631): "cis_microsoft_windows_11_enterprise_23h2",
        ("client", 22621): "cis_microsoft_windows_11_enterprise_22h2",
        ("client", 22000): "cis_microsoft_windows_11_enterprise_21h2",
        ("client", 19045): "cis_microsoft_windows_10_enterprise_22h2_3.0.0",
        ("client", 19044): "cis_microsoft_windows_10_enterprise_21h2",
    },
}
FAMILIES = tuple(_LISTS)


class HardeningKittyError(ValueError):
    """The pack, a list or the host's answer cannot be used."""


@dataclass(frozen=True)
class Check:
    id: str
    category: str
    name: str
    path: str  # below HKLM:\
    item: str
    default: str
    recommended: str
    operator: str
    severity: str
    variant: str = ""  # set only for a later row with the same id and value but another test
    method: str = "Registry"  # or an administrator method (src/posture/scanners/hk_admin.py)
    argument: str = ""  # the list's MethodArgument (an audit subcategory, a privilege, a service)

    @property
    def key(self) -> tuple[str, str]:
        if self.method != "Registry":
            return self.method.lower(), self.argument.lower()
        return self.path.lower(), self.item.lower()

    @property
    def rule_id(self) -> str:
        """List ids repeat (two checks share 10667): the value read tells them apart, and a second
        test of the same value (CIS's cipher-suite order rule: `notcontains TLS_RSA_`, `notcontains _NULL_`) its test."""
        digest = hashlib.sha256("\0".join(self.key + ((self.variant,) if self.variant else ())).encode())
        return f"hardeningkitty.{self.id}:{digest.hexdigest()[:8]}"

    @property
    def admin_only(self) -> bool:
        path = self.key[0]
        return any(path == k or path.startswith(k + "\\") for k in ADMIN_KEYS)


@dataclass(frozen=True)
class FindingList:
    name: str  # the file's stem: finding_list_..._machine
    family: str
    checks: tuple[Check, ...]
    not_assessed: int  # checks that need an administrator (the admin_checks among them can be read by one)
    dropped: int  # malformed rows
    admin_checks: tuple[Check, ...] = ()  # read by the Windows audit identity, when the host has one
    admin_registry: tuple[Check, ...] = ()  # Registry checks under ADMIN_KEYS: that identity reads them too


@dataclass(frozen=True)
class Read:
    state: str  # value | missing | unreadable
    value: pscompare.Result | None = None
    key_missing: bool = False  # missing: the whole key (else the key exists without the value)


def list_file(family: str, build: int, role: str) -> str | None:
    """The list a host of this kind gets, or None (posture never picks a list for another release)."""
    stem = _LISTS.get(family, {}).get(("server" if role in {"member", "dc"} else "client", build))
    if stem is None:
        return None
    suffix = f"_{role}" if family == "msft" and role in {"member", "dc"} else ""
    return f"finding_list_{stem}{suffix}_machine.csv"


def candidate_files(family: str) -> tuple[str, ...]:
    """Every list `list_file` can name for this family (what a run's registry reads cover)."""
    names = set()
    for kind, build in _LISTS[family]:
        for role in ("member", "dc") if kind == "server" else ("client",):
            names.add(list_file(family, build, role))
    return tuple(sorted(n for n in names if n))


def manifest(text: str) -> dict[str, str]:
    return {name: digest.lower() for name, digest in _MANIFEST.findall(text)}


def _member(archive: tarfile.TarFile, name: str, limit: int) -> bytes | None:
    try:
        info = archive.getmember(name)
    except KeyError:
        return None
    if not info.isreg() or info.size > limit:
        raise HardeningKittyError(
            f"{name.rsplit('/', 1)[-1]} in the HardeningKitty pack is not a plain file posture reads"
        )
    handle = archive.extractfile(info)
    return handle.read(limit + 1) if handle else None


def read_pack(archive: bytes, root: str, names: Iterable[str]) -> dict[str, bytes]:
    """{list file: bytes} for the names the pack has, each matching HardeningKitty's manifest."""
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        text = _member(tar, f"{root}/lists/hardeningkitty_lists_manifest.psd1", MAX_LIST_BYTES)
        if text is None:
            raise HardeningKittyError("the HardeningKitty pack has no list manifest")
        digests = manifest(text.decode("utf-8", errors="replace"))
        found = {}
        for name in names:
            data = _member(tar, f"{root}/lists/{name}", MAX_LIST_BYTES)
            if data is None:
                continue
            if hashlib.sha256(data).hexdigest() != digests.get(name):
                raise HardeningKittyError(f"{name} does not match HardeningKitty's list manifest")
            found[name] = data
    return found


def _for_role(name: str, role: str) -> bool:
    """CIS lists hold domain controller and member server checks together, marked in the name."""
    tail = name.rstrip()
    if tail.endswith("(DC)") or tail.endswith("(DC only)"):
        return role == "dc"
    if tail.endswith(("(Member)", "(MS)", "(MS only)")):
        return role != "dc"
    return True


def _clean(row: dict[str, Any], column: str, limit: int = MAX_TEXT) -> str | None:
    value = row.get(column)
    if not isinstance(value, str) or len(value) > limit or _CONTROL.search(value):
        return None
    return value


def _admin_check(row: dict[str, Any]) -> Check | None:
    """An administrator-only row posture can read (hk_admin.METHODS), or None."""
    from src.posture.scanners.hk_admin import METHODS

    columns = ("ID", "Category", "Name", "Method", "MethodArgument", "DefaultValue", "RecommendedValue",
               "Operator", "Severity")  # fmt: skip
    fields = {c: _clean(row, c) for c in columns}
    if any(v is None for v in fields.values()) or fields["Method"] not in METHODS:
        return None
    if (
        not _ID.fullmatch(fields["ID"] or "")
        or fields["Operator"] not in pscompare.OPERATORS
        or (fields["Severity"] or "").lower() not in SEVERITY
    ):
        return None  # fmt: skip
    return Check(str(fields["ID"]), " ".join(str(fields["Category"]).split())[:100], " ".join(str(fields["Name"]).split())[:200],
                 "", "", str(fields["DefaultValue"]), str(fields["RecommendedValue"]), str(fields["Operator"]),
                 SEVERITY[str(fields["Severity"]).lower()], method=str(fields["Method"]),
                 argument=str(fields["MethodArgument"]))  # fmt: skip


def _check(row: dict[str, Any]) -> Check | None:
    cleaned = {c: _clean(row, c) for c in COLUMNS}
    fields = {c: v for c, v in cleaned.items() if v is not None}
    if len(fields) != len(COLUMNS):
        return None
    path, item = fields["RegistryPath"], fields["RegistryItem"]
    if (
        not _ID.fullmatch(fields["ID"])
        or not path.lower().startswith(PREFIX)
        or not item
        or fields["Operator"] not in pscompare.OPERATORS
        or fields["Severity"].lower() not in SEVERITY
    ):
        return None
    return Check(fields["ID"], " ".join(fields["Category"].split())[:100], " ".join(fields["Name"].split())[:200],
                 path[len(PREFIX):].strip("\\"), item, fields["DefaultValue"], fields["RecommendedValue"],
                 fields["Operator"], SEVERITY[fields["Severity"].lower()])  # fmt: skip


def parse_list(name: str, family: str, data: bytes, levels: Iterable[str], role: str) -> FindingList:
    """The list's Registry checks for this role and these levels (rows without a level always)."""
    if len(data) > MAX_LIST_BYTES:
        raise HardeningKittyError(f"{name} is larger than posture reads")
    try:
        reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
        rows = list(reader)
    except (UnicodeDecodeError, csv.Error) as exc:
        raise HardeningKittyError(f"{name} is not a readable finding list") from exc
    if not set(reader.fieldnames or ()) >= COLUMNS:
        raise HardeningKittyError(f"{name} lacks HardeningKitty's columns")
    wanted = set(levels) | ({"L1"} if "L2" in levels else set())  # CIS Level 2 is Level 1 and more
    checks: list[Check] = []
    admin_checks: list[Check] = []
    admin_registry: list[Check] = []
    seen: dict[str, tuple[str, str]] = {}
    not_assessed = dropped = 0
    for row in rows:
        if (row.get("Filter") or "") not in wanted | {""} or not _for_role(str(row.get("Name") or ""), role):
            continue
        if row.get("Method") != "Registry":
            not_assessed += 1
            admin = _admin_check(row)
            if admin is not None and admin.rule_id not in seen:
                seen[admin.rule_id] = (admin.operator, admin.recommended)
                admin_checks.append(admin)
            continue
        check = _check(row)
        if check is None:
            dropped += 1
            continue
        if check.admin_only:
            not_assessed += 1
            admin_registry.append(check)
            continue
        test = (check.operator, check.recommended)
        if seen.get(check.rule_id, test) != test:
            check = replace(check, variant="\0".join(test))
        if check.rule_id not in seen:  # an exact repeat is one check
            seen[check.rule_id] = test
            checks.append(check)
    return FindingList(name.removesuffix(".csv"), family, tuple(checks), not_assessed, dropped, tuple(admin_checks),
                       tuple(admin_registry))  # fmt: skip


def queries(lists: Iterable[FindingList]) -> list[dict[str, str]]:
    """The registry values to read, once each: [{p: path below HKLM, i: value name}]."""
    unique = {c.key: {"p": c.path, "i": c.item} for flist in lists for c in flist.checks}
    return [unique[k] for k in sorted(unique)]


def _text(value: Any, limit: int = 120) -> str:
    return " ".join(value.split())[:limit] if isinstance(value, str) else ""


def _role(product_type: str, installation: str, edition: str) -> str:
    """The list's role: the product type, checked against the installation type."""
    role = PRODUCT_TYPES.get(product_type)
    if role is None or installation not in INSTALLATION_TYPES:
        raise HardeningKittyError("the host's product type or installation type is missing or malformed")
    if (installation == "Client") == (role == "client"):
        return role
    if installation == "Client" and edition == MULTI_SESSION:
        return "client"
    raise HardeningKittyError(f"the host's product type ({product_type}) and installation type ({installation}) "
                              "disagree: no list is chosen")  # fmt: skip


def _identity(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise HardeningKittyError("the host sent no OS identity")
    build = _text(data.get("current_build"), 8)
    if not _BUILD.fullmatch(build):
        raise HardeningKittyError("the host's OS build is missing or malformed")
    role = _role(_text(data.get("product_type"), 16), _text(data.get("installation"), 16),
                 _text(data.get("edition"), 40))  # fmt: skip
    return {"build": int(build), "role": role,
            "product_name": _UNPRINTABLE.sub("", _text(data.get("product_name"))),
            "display_version": _UNPRINTABLE.sub("", _text(data.get("display_version"), 16))}  # fmt: skip


def _typed(kind: Any, value: Any) -> pscompare.Result | None:
    """The value as PowerShell holds it, or None when it is not what the kind says."""
    if kind == "DWord" and type(value) is int and pscompare.INT32[0] <= value <= pscompare.INT32[1]:
        return value
    if kind == "QWord" and type(value) is int and -(1 << 63) <= value < 1 << 63:
        return value
    if kind in {"String", "ExpandString"} and isinstance(value, str) and len(value) <= MAX_TEXT:
        return value
    if kind == "MultiString" and isinstance(value, list) and len(value) <= MAX_ITEMS:
        return value if all(isinstance(v, str) and len(v) <= MAX_TEXT for v in value) else None
    if kind in {"Binary", "None", "Unknown"} and isinstance(value, str) and len(value) <= 2 * MAX_TEXT:
        try:
            return base64.b64decode(value, validate=True)
        except ValueError:
            return None
    return None


def _read(entry: dict[str, Any]) -> Read:
    state, kind = entry.get("s"), entry.get("k")
    if state in ("missing", "nokey"):
        return Read("missing", key_missing=state == "nokey")
    if state == "value" and isinstance(kind, str) and kind in KINDS:
        value = _typed(entry.get("k"), entry.get("v"))
        if value is not None:
            return Read("value", value)
    return Read("unreadable")  # denied, error, truncated, or not what it claims


def parse_collected(stdout: str) -> tuple[dict[str, Any], dict[tuple[str, str], Read]]:
    """(OS identity, {(path, item) lowercased: what the host read}); raises HardeningKittyError."""
    if len(stdout.encode("utf-8", errors="replace")) > MAX_COLLECTED_BYTES:
        raise HardeningKittyError("the host's answer is larger than posture reads")
    try:
        data = json.loads(stdout)
    except (ValueError, RecursionError) as exc:
        raise HardeningKittyError("the host's answer is not JSON posture reads") from exc
    if not isinstance(data, dict) or not isinstance(data.get("values"), list):
        raise HardeningKittyError("the host's answer is not posture's registry read")
    return _identity(data.get("identity")), reads_of(data["values"])


def reads_of(values: Any) -> dict[tuple[str, str], Read]:
    """{(path, item) lowercased: what the host read} from a collector's `values` list."""
    reads: dict[tuple[str, str], Read] = {}
    for entry in values[:MAX_VALUES] if isinstance(values, (list, tuple)) else []:
        if isinstance(entry, dict) and isinstance(entry.get("p"), str) and isinstance(entry.get("i"), str):
            reads[(entry["p"].lower(), entry["i"].lower())] = _read(entry)
    return reads


@dataclass(frozen=True)
class Evaluation:
    failed: tuple[tuple[Check, pscompare.Result, bool], ...]  # check, result, the list's default was used
    passed: int
    unread: int  # values the scan identity could not read (or the host did not answer for)


def _result(check: Check, read: Read) -> tuple[pscompare.Result, bool]:
    if read.state == "missing":  # HardeningKitty spaces a missing Machine default only when the key is missing
        machine = check.item.lower() == "machine" and read.key_missing
        return (check.default.replace(";", " ") if machine else check.default), True
    value = read.value if read.value is not None else ""
    if isinstance(value, list) and check.item.lower() in JOINED:
        return ";".join(value), False
    return value, False


def _compared(check: Check, result: pscompare.Result) -> tuple[pscompare.Result, str]:
    """HardeningKitty drops the spaces of hardened UNC paths on both sides before comparing."""
    if check.path.lower() != HARDENED_PATHS:
        return result, check.recommended
    spaced = result.replace(" ", "") if isinstance(result, str) and result else result
    return spaced, check.recommended.replace(" ", "")


def evaluate(flist: FindingList, reads: dict[tuple[str, str], Read]) -> Evaluation:
    failed, passed, unread = [], 0, 0
    for check in flist.checks:
        read = reads.get(check.key)
        if read is None or read.state == "unreadable":
            unread += 1
            continue
        result, default = _result(check, read)
        if pscompare.passes(check.operator, *_compared(check, result)):
            passed += 1
        else:
            failed.append((check, result, default))
    return Evaluation(tuple(failed), passed, unread)


_WANTED = {"=": "", "!=": "not ", "<=": "at most ", ">=": "at least ", "<=!0": "at most (and not 0) ",
           "contains": "containing ", "notcontains": "not containing ", "=|0": "empty or "}  # fmt: skip


def _shown(result: pscompare.Result, default: bool) -> str:
    """The host's value for a title: numbers and short printable text only, never raw host text."""
    if default:
        return "not set"
    if isinstance(result, int):
        return str(result)
    if isinstance(result, bytes):
        return f"{len(result)} bytes"
    text = pscompare.as_string(result)
    return repr(text) if _SHOWN.fullmatch(text) else f"a value of {len(text)} characters"


def findings(host_id: str, flist: FindingList, evaluation: Evaluation) -> list[dict[str, Any]]:
    found = []
    for check, result, default in evaluation.failed:
        wanted = f"{_WANTED[check.operator]}{check.recommended or 'empty'}"
        refs = [f"hardeningkitty:{flist.name}:{check.id}"] + ([f"cis:{check.id}"] if flist.family == "cis" else [])
        found.append({
            "host_id": host_id, "layer": LAYER, "confidence": "medium" if default else "high",
            "rule": {"id": check.rule_id, "name": check.name, "ruleset": flist.name, "severity": check.severity},
            "title": f"{check.category}: {check.name}: {_shown(result, default)}, recommended {wanted}"[:300],
            "control_refs": [r[:128] for r in refs],
        })  # fmt: skip
    return found


def evaluate_admin(flist: FindingList, data: Any) -> Evaluation:
    """The administrator-only checks against what the audit identity read (hk_admin.AdminData);
    nothing counts unless that identity ran elevated."""
    from src.posture.scanners import hk_admin

    if not data.elevated:
        return Evaluation((), 0, len(flist.admin_checks))
    failed, passed, unread = [], 0, 0
    for check in flist.admin_checks:
        found = hk_admin.result(check, data)
        if found is None:
            unread += 1
            continue
        value, default = found
        if pscompare.passes(check.operator, value, hk_admin.recommended(check, data, value)):
            passed += 1
        else:
            failed.append((check, value, default))
    return Evaluation(tuple(failed), passed, unread)

"""Who may change a Windows object, read from the security descriptor the host sends (SDDL, as
`Get-Acl`, `RegistryKey.GetAccessControl` and `sc.exe sdshow` print it), for
scanners/windows_autostart.py.

Only an account that is not an administrator matters: a program, library, folder, registry key
or service that such an account may change runs that account's code as whoever starts it. Those
accounts are the broad groups every account is in (Everyone, Authenticated Users, Users,
Interactive, Network, Anonymous, Guests, the domain's users, guests and computers, Remote Desktop
and Remote Management Users) and any account the host does not list in its Administrators group
(`admins`); built-in service and system accounts, administrators and accounts posture cannot place
are never counted (no guess). An ACE that only passes to children (IO) does not apply to the object;
a deny ACE for the same group, or for Everyone, removes what it denies.

Host data only: a descriptor that cannot be read gives None (said by the caller), never an exception.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_SDDL = 65536  # characters of one descriptor posture reads
MAX_ACES = 1024
GENERIC_ALL, GENERIC_WRITE = 0x10000000, 0x40000000
WRITE_DAC, WRITE_OWNER, DELETE = 0x40000, 0x80000, 0x10000
# what lets an account change each kind of object (or take it: its owner or its DACL)
_TAKE = WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE
FILE_WRITE = 0x2 | 0x4 | _TAKE  # write or append data
FOLDER_ADD_FILE = 0x2 | _TAKE  # create a file in the folder
FOLDER_ADD_FOLDER = 0x4 | _TAKE  # create a folder in the folder
FOLDER_DELETE_CHILD = 0x40  # delete a file in the folder (with FOLDER_ADD_FILE: replace it)
KEY_WRITE = 0x2 | 0x4 | _TAKE  # set a value, create a subkey
SERVICE_CHANGE = 0x2 | _TAKE  # SERVICE_CHANGE_CONFIG
_RIGHTS = {
    "GA": GENERIC_ALL, "GR": 0x80000000, "GW": GENERIC_WRITE, "GX": 0x20000000,
    "RC": 0x20000, "SD": DELETE, "WD": WRITE_DAC, "WO": WRITE_OWNER,
    "RP": 0x10, "WP": 0x20, "CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "LO": 0x80, "DT": 0x40, "CR": 0x100,
    "FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0,
    "KA": 0xF003F, "KR": 0x20019, "KW": 0x20006, "KX": 0x20019,
}  # fmt: skip
_ALIASES = {
    "WD": "S-1-1-0", "AU": "S-1-5-11", "BU": "S-1-5-32-545", "IU": "S-1-5-4", "AN": "S-1-5-7",
    "BG": "S-1-5-32-546", "NU": "S-1-5-2", "RD": "S-1-5-32-555", "RM": "S-1-5-32-580", "PU": "S-1-5-32-547",
    "SY": "S-1-5-18", "BA": "S-1-5-32-544", "LS": "S-1-5-19", "NS": "S-1-5-20", "CO": "S-1-3-0", "OW": "S-1-3-4",
    "SO": "S-1-5-32-549", "BO": "S-1-5-32-551", "AO": "S-1-5-32-548", "PO": "S-1-5-32-550",
    "AC": "S-1-15-2-1", "PS": "S-1-5-10", "RC": "S-1-5-12", "WR": "S-1-5-33",
}  # fmt: skip
# domain-relative aliases: the RID of a group in the host's domain (DU domain users ...)
_DOMAIN_ALIASES = {"DU": 513, "DG": 514, "DC": 515, "DA": 512, "EA": 519, "SA": 518, "LA": 500, "LG": 501}
_BROAD = frozenset({"S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4", "S-1-5-7", "S-1-5-32-546", "S-1-5-2",
                    "S-1-5-32-555", "S-1-5-32-580", "S-1-5-32-547"})  # fmt: skip
_LOW_RIDS = (513, 514, 515, 501)  # the domain's users, guests, computers; the built-in guest
_ACE = re.compile(r"\(([^()]*)\)")
_SID = re.compile(r"^S-1-\d+(?:-\d+){1,15}$")
_ACCOUNT = re.compile(r"^S-1-5-21-\d+-\d+-\d+-(\d+)$")


@dataclass(frozen=True)
class Ace:
    allow: bool
    inherit_only: bool
    mask: int
    sid: str


@dataclass(frozen=True)
class Descriptor:
    owner: str | None
    aces: tuple[Ace, ...]
    null_dacl: bool = False  # D:NO_ACCESS_CONTROL: everyone may do everything


def _rights(text: str) -> int | None:
    if text.lower().startswith("0x"):
        try:
            return int(text, 16)
        except ValueError:
            return None
    if len(text) % 2:
        return None
    mask = 0
    for i in range(0, len(text), 2):
        right = _RIGHTS.get(text[i : i + 2])
        if right is None:
            return None
        mask |= right
    return mask


def _sid(text: str, domain: str | None) -> str | None:
    if _SID.match(text):
        return text
    if text in _ALIASES:
        return _ALIASES[text]
    if text in _DOMAIN_ALIASES and domain:
        return f"{domain}-{_DOMAIN_ALIASES[text]}"
    return None  # an alias posture cannot place: not counted


def parse(sddl: str | None, domain: str | None = None) -> Descriptor | None:
    """The owner and DACL of an SDDL string (`domain`: the host's domain SID, for DU/DA aliases);
    None for a descriptor posture cannot read (said by the caller)."""
    if not isinstance(sddl, str) or not sddl or len(sddl) > MAX_SDDL:
        return None
    owner = re.match(r"^O:([^:()]+?)(?=[GDS]:|$)", sddl)
    dacl = re.search(r"D:([A-Z]*)((?:\([^()]*\))*)", sddl)
    if dacl is None:
        return None
    if "NO_ACCESS_CONTROL" in dacl[1] or dacl[1].startswith("NO"):
        return Descriptor(owner[1] if owner else None, (), null_dacl=True)
    aces = []
    for raw in _ACE.findall(dacl[2])[:MAX_ACES]:
        fields = raw.split(";")
        if len(fields) < 6 or fields[0] not in ("A", "D", "OA", "OD"):
            continue  # audit, alarm, callback and other kinds are not access a DACL grants
        mask, sid = _rights(fields[2]), _sid(fields[5], domain)
        if mask is None or sid is None:
            continue
        aces.append(Ace(fields[0] in ("A", "OA"), "IO" in fields[1], mask, sid))
    return Descriptor(_sid(owner[1], domain) if owner else None, tuple(aces))


def low(sid: str, admins: frozenset[str] | None) -> bool:
    """Whether `sid` is an account or group that is not an administrator (see the module docstring);
    `admins` None (the host's Administrators were not read): only the broad groups are counted."""
    if sid in _BROAD:
        return True
    account = _ACCOUNT.match(sid)
    if account is None:
        return False
    rid = int(account[1])
    return rid in _LOW_RIDS or (admins is not None and rid >= 1000 and sid not in admins)


def writers(
    descriptor: Descriptor | None, wanted: int, admins: frozenset[str] | None, but: str | None = None
) -> list[str]:
    """The non-administrator accounts and groups the descriptor lets do any of `wanted` (`but`:
    the account the object belongs to, which changing its own object gains nothing)."""
    if descriptor is None:
        return []
    if descriptor.null_dacl:
        return ["S-1-1-0"]
    denied: dict[str, int] = {}
    for ace in descriptor.aces:
        if not ace.allow and not ace.inherit_only:
            denied[ace.sid] = denied.get(ace.sid, 0) | ace.mask
    found = []
    everyone = denied.get("S-1-1-0", 0)
    for ace in descriptor.aces:
        if not ace.allow or ace.inherit_only or ace.sid == but or not low(ace.sid, admins):
            continue
        granted = ace.mask & wanted & ~(denied.get(ace.sid, 0) | everyone)
        if granted:
            found.append(ace.sid)
    owner = descriptor.owner
    if owner and owner != but and low(owner, admins) and wanted & (WRITE_DAC | WRITE_OWNER):
        found.append(owner)  # an owner may always rewrite the DACL
    return list(dict.fromkeys(found))


_NAMES = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users",
          "S-1-5-4": "Interactive", "S-1-5-7": "Anonymous", "S-1-5-32-546": "Guests", "S-1-5-2": "Network",
          "S-1-5-32-555": "Remote Desktop Users", "S-1-5-32-580": "Remote Management Users",
          "S-1-5-32-547": "Power Users"}  # fmt: skip


def name(sid: str, names: dict[str, str]) -> str:
    """A readable name for a SID: the host's own name for it, a well-known group's, or the SID."""
    return names.get(sid) or _NAMES.get(sid) or sid

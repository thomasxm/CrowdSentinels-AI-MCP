"""Write taken away from the accounts that are not administrators, in a Windows security descriptor
(SDDL): the new DACL for a file, folder, registry key or service the autostart check found such an
account may change (src/posture/scanners/windows_acl.py decides who counts, and proves the result).

The new DACL keeps every entry as it is, except that an allow entry for an account that is not an
administrator loses the rights that change the object (write, append, delete, change its
permissions or owner, and the generic all/write rights, which become read and run). An entry
left with no right is dropped. The DACL is made protected: what it inherited becomes its own,
changed the same way, so a parent cannot give the write back.
"""

from __future__ import annotations

import re

from src.posture.scanners import windows_acl as acl

# the rights that change each kind of object, and what a generic grant becomes once they are gone
WRITE = {
    "file": 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | acl.DELETE | acl.WRITE_DAC | acl.WRITE_OWNER,
    "key": 0x2 | 0x4 | 0x20 | acl.DELETE | acl.WRITE_DAC | acl.WRITE_OWNER,
    "service": 0x2 | acl.DELETE | acl.WRITE_DAC | acl.WRITE_OWNER,
}
READ = {"file": 0x1200A9, "key": 0x20019, "service": 0x2008D}  # read and run / read / query
GENERIC = acl.GENERIC_ALL | acl.GENERIC_WRITE
WANTED = {"file": acl.FILE_WRITE | acl.FOLDER_ADD_FILE | acl.FOLDER_ADD_FOLDER | acl.FOLDER_DELETE_CHILD,
          "key": acl.KEY_WRITE, "service": acl.SERVICE_CHANGE}  # fmt: skip
_DACL = re.compile(r"D:([A-Z]*)((?:\([^()]*\))*)")


class Unfixable(ValueError):
    """A descriptor posture cannot rewrite safely (said to the approver as the reason)."""


def narrowed(sddl: str, kind: str, admins: frozenset[str] | None, domain: str | None) -> str:
    """The descriptor's DACL (`D:...` only) with write taken from non-administrators."""
    found = _DACL.search(sddl or "")
    if found is None or "NO_ACCESS_CONTROL" in (sddl or ""):
        raise Unfixable("its descriptor has no DACL posture can read (or a null DACL): set its permissions by hand")
    flags = "P" + found[1].replace("P", "")
    aces = []
    for raw in re.findall(r"\(([^()]*)\)", found[2]):
        ace = _ace(raw, kind, admins, domain)
        if ace is not None:
            aces.append(ace)
    # an inherited read and a narrowed modify for the same account end up the same entry: said once
    new = f"D:{flags}{''.join(dict.fromkeys(aces))}"
    if acl.writers(acl.parse(new, domain), WANTED[kind], admins):
        raise Unfixable("an account that is not an administrator may still change it: set its permissions by hand")
    return new


def _ace(raw: str, kind: str, admins: frozenset[str] | None, domain: str | None) -> str | None:
    fields = raw.split(";")
    if len(fields) < 6:
        raise Unfixable("an entry of its DACL is not one posture can read")
    fields[1] = fields[1].replace("ID", "")  # inherited: kept as its own entry (the DACL is now protected)
    sid = acl._sid(fields[5], domain)
    mask = acl._rights(fields[2])
    # an account posture cannot place is not counted, as the check does not count it: kept as it is
    if fields[0] not in ("A", "OA") or sid is None or not acl.low(sid, admins):
        return f"({';'.join(fields)})"
    if mask is None:
        raise Unfixable("an entry of its DACL grants rights posture cannot read: set its permissions by hand")
    if mask & GENERIC:
        mask = (mask & ~GENERIC) | READ[kind]
    mask &= ~WRITE[kind]
    if not mask:
        return None
    fields[2] = f"0x{mask:x}"
    return f"({';'.join(fields)})"

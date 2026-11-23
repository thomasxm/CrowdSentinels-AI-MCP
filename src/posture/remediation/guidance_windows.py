"""The fix for a Windows finding (the autostart, system-folder and configuration checks): the change,
the PowerShell a person runs as an administrator, and the posture plan that makes it.

Values reach a command only from the finding's own fields (a file path, a registry setting from
posture's pinned HardeningKitty list), each quoted for a single-quoted PowerShell string: every
character PowerShell takes as a single quote is doubled, so a value cannot end its string.
"""

from __future__ import annotations

import re
from typing import Any

QUARANTINE = r"C:\ProgramData\CrowdSentinel\Quarantine"
# the broad groups the autostart check counts (scanners/windows_acl.py): Everyone, Authenticated
# Users, Users, Interactive, Anonymous, Guests, Network
BROAD_SIDS = ("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4", "S-1-5-7", "S-1-5-32-546", "S-1-5-2")
_QUOTES = "'\u2018\u2019\u201a\u201b"
WHY = "posture's Windows plans install updates only: run the commands"
_WINDOWS_PATH = re.compile(r"[A-Za-z]:\\[^\x00-\x1f\"<>|*?]{1,1000}")


def quoted(value: str) -> str:
    """A single-quoted PowerShell string holding `value` exactly."""
    return "'" + "".join(c + c if c in _QUOTES else c for c in value) + "'"


def _path(finding: dict[str, Any]) -> str | None:
    path = str((finding.get("package") or {}).get("path") or "")
    return path if _WINDOWS_PATH.fullmatch(path) else None


def _quarantine(path: str) -> list[str]:
    q = quoted(QUARANTINE)
    return [f"New-Item -ItemType Directory -Force -Path {q} | Out-Null; "
            f"icacls {q} /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null",
            f"Move-Item -LiteralPath {quoted(path)} -Destination (Join-Path {q} ([guid]::NewGuid().Guid))"]  # fmt: skip


def _narrow(path: str) -> str:
    """Write taken from the broad groups on this file or folder (read and run kept)."""
    sids = ",".join(f"'{s}'" for s in BROAD_SIDS)
    return (f"$p = {quoted(path)}; $acl = Get-Acl -LiteralPath $p; $acl.SetAccessRuleProtection($true, $true); "
            "Set-Acl -LiteralPath $p -AclObject $acl; $acl = Get-Acl -LiteralPath $p; "
            f"foreach ($r in @($acl.Access)) {{ $sid = $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value; "
            f"if (@({sids}) -contains $sid -and $r.AccessControlType -eq 'Allow' -and ($r.FileSystemRights -band 0x5C0116)) {{ "
            "[void]$acl.RemoveAccessRuleSpecific($r); $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule("
            "$r.IdentityReference, 'ReadAndExecute', $r.InheritanceFlags, $r.PropagationFlags, 'Allow'))) } }; "
            "Set-Acl -LiteralPath $p -AclObject $acl")  # fmt: skip


def route(finding: dict[str, Any]) -> tuple[str, list[str], str | None, str | None]:
    rule = str((finding.get("rule") or {}).get("id") or "")
    path = _path(finding)
    if rule.startswith("hardeningkitty."):
        return _benchmark()
    if path is None:
        return ("Find the autostart entry the finding names and disable it (Task Scheduler, services.msc, regedit).",
                [], None, "its target is a registry entry or task, not a file posture can name safely")  # fmt: skip
    if rule == "persistence.replaced_program":
        return ("Put Windows' own copy back (System File Checker restores it from the component store).",
                [f"sfc /scanfile={path}"], None, WHY)  # fmt: skip
    if rule in ("persistence.unsigned_autorun", "integrity.unsigned_system_file"):
        return ("Stop what starts it, then move the unsigned program into a quarantine folder only administrators "
                "may read (kept, not deleted). A file Windows protects is restored instead (`sfc /scanfile`).",
                [f"Get-AuthenticodeSignature -LiteralPath {quoted(path)} | Format-List Status, SignerCertificate",
                 f"Get-CimInstance Win32_Service | Where-Object PathName -like ('*' + {quoted(path.rsplit(chr(92), 1)[-1])} + '*')"
                 " | Stop-Service -Force -PassThru | Set-Service -StartupType Disabled",
                 *_quarantine(path)], None, WHY)  # fmt: skip
    if rule == "persistence.hijackable_autorun":
        return ("Take write away from the broad groups (Users, Authenticated Users, Everyone ...) on it; read and "
                "run stay.", [f"icacls {quoted(path)}", _narrow(path)], None,
                WHY)  # fmt: skip
    return ("Disable the autostart entry, or move the program it runs into quarantine.", _quarantine(path), None,
            WHY)  # fmt: skip


def _benchmark() -> tuple[str, list[str], str | None, str | None]:
    return ("Set the setting to the baseline's recommended value (the finding names both), by Group Policy or "
            "in the registry.", [], None, "the recommended value is in the finding's text")  # fmt: skip

"""The fix for a Windows finding (the autostart, system-folder and configuration checks): the change,
the PowerShell a person runs as an administrator, and the posture plan that makes it.

Values reach a command only from the finding's own fields (a file path, a registry setting from
posture's pinned HardeningKitty list), each quoted for a single-quoted PowerShell string: every
character PowerShell takes as a single quote is doubled, so a value cannot end its string.
"""

from __future__ import annotations

import re
from typing import Any

from src.posture.remediation import win_config_behaviour

QUARANTINE = r"C:\ProgramData\CrowdSentinel\Quarantine"
# the broad groups the autostart check counts (scanners/windows_acl.py): Everyone, Authenticated
# Users, Users, Interactive, Anonymous, Guests, Network
BROAD_SIDS = ("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4", "S-1-5-7", "S-1-5-32-546", "S-1-5-2")
_QUOTES = "'\u2018\u2019\u201a\u201b"
AUTOMATED = (
    "persistence.replaced_program",
    "persistence.unsigned_autorun",
    "integrity.unsigned_system_file",
    "persistence.hijackable_autorun",
    "persistence.redirected_program",
    "persistence.encoded_autorun",
)  # the Windows host-fix plan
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


def route(finding: dict[str, Any], checks: dict | None = None) -> tuple[str, list[str], str | None, str | None]:
    """(change, commands, the plan layer that makes it, why not): the Windows host-fix plan
    (`--layer integrity`) for the autostart findings, the baseline plan (`--layer config`) for a
    failed registry check of the baseline (`checks`: posture's pinned lists, by (list, rule id))."""
    rule = str((finding.get("rule") or {}).get("id") or "")
    if rule.startswith("hardeningkitty."):
        return _benchmark(finding, checks)
    if rule in win_config_behaviour.GUIDANCE:  # posture-native config behaviour: the baseline plan fixes it
        change, command = win_config_behaviour.GUIDANCE[rule]
        return change, ([command] if command else []), "config", None
    path = _path(finding)
    layer = "integrity" if rule in AUTOMATED else None
    why = None if layer else "inventory: nothing to fix"
    if rule == "persistence.encoded_autorun":
        return ("Turn the entry off (a task is disabled, a Run value removed, a service disabled; the undo turns it "
                "back on): it runs PowerShell code hidden in an encoded command, quoted in the finding.",
                [], layer, why)  # fmt: skip
    if path is None:
        return ("Disable what the entry starts (a redirect is removed; a service's registry key and its own "
                "permissions lose write for accounts that are not administrators).", [], layer, why)  # fmt: skip
    if rule == "persistence.replaced_program":
        return ("Put Windows' own copy back (System File Checker restores it from the component store); a copy "
                "of a program that is not Windows' own is moved aside and what starts it disabled.",
                [f"sfc.exe /scanfile={quoted(path)}"], layer, why)  # fmt: skip
    if rule in ("persistence.unsigned_autorun", "integrity.unsigned_system_file"):
        return ("Disable what starts it, then move the unsigned program into a folder only SYSTEM and "
                "Administrators may open (kept, not deleted). A file Windows protects is restored instead.",
                [f"Get-AuthenticodeSignature -LiteralPath {quoted(path)} | Format-List Status, SignerCertificate",
                 *_quarantine(path)], layer, why)  # fmt: skip
    if rule == "persistence.hijackable_autorun":
        return ("Take write away from the accounts that are not administrators (Users, Authenticated Users, "
                "Everyone ...) on it and on its folder; read and run stay. A missing folder of the machine PATH "
                "leaves the PATH.", [f"icacls {quoted(path)}", _narrow(path)], layer, why)  # fmt: skip
    return "Review it: posture could not name what it starts.", [], layer, why


def _benchmark(finding: dict[str, Any], checks: dict | None) -> tuple[str, list[str], str | None, str | None]:
    from src.posture.remediation.win_baseline import value_of

    rule = finding.get("rule") or {}
    check = (checks or {}).get((str(rule.get("ruleset") or ""), str(rule.get("id") or "")))
    if check is None:
        return ("Set the setting to the baseline's recommended value (the finding names both), by Group Policy "
                "or in the registry.", [], None, "an administrator check, or the baseline's list is not available")  # fmt: skip
    wanted = value_of(check)
    if wanted is None:
        return "HardeningKitty leaves this setting to Intune: set it there.", [], None, "an Intune setting"
    kind, data = wanted
    value = ("@(" + ", ".join(quoted(v) for v in data.split("\0")) + ")" if kind == "MultiString"
             else data if kind == "DWord" else quoted(data))  # fmt: skip
    key = quoted(f"HKLM:\\{check.path}")
    return (f"Set {check.name} to the baseline's value ({check.recommended}).",
            [f"New-Item -Path {key} -Force | Out-Null; New-ItemProperty -Path {key} -Name {quoted(check.item)} "
             f"-PropertyType {kind} -Value {value} -Force | Out-Null"], "config", None)  # fmt: skip

"""Fixes for posture's Windows security-config behaviour findings (scanner `windows-config`,
src/posture/scanners/windows_hardening.py), folded into `posture remediate plan --layer config`
beside HardeningKitty's baseline fixes (src/posture/remediation/win_baseline.py).

Each rule maps to the registry values that make the behaviour, set to their secure default; the
value as it is now is kept for the undo. The target and its secure value are fixed here, never
taken from a finding's text, and a value is written only when the host still shows the weak state
(the facts run reads it first). The automatic-logon password is never read or written: the fix
turns automatic logon off (AutoAdminLogon 0), which is enough for the finding to clear, and
removing the stored password is left to an administrator with the reason, so no secret enters the
plan. The steps are the Windows host-fix `reg_set` (src/posture/remediation/win_fix_script.py), so
the apply and undo are the shared ones.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Callable
from typing import Any

KINDS = {"DWord", "QWord", "String", "ExpandString", "MultiString"}  # kinds posture writes back on an undo
_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")

_RDP = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
_WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_WU_AU = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
_SVC = r"SYSTEM\CurrentControlSet\Services"

# (path below HKLM, value name, kind to write, secure data, when the value now is the weak one)
_Set = tuple[str, str, str, str, Callable[[object], bool]]

# the registry values set to their secure default per rule; the secure value makes the behaviour
# check pass, so a rescan retires the finding
SET_FIXES: dict[str, tuple[_Set, ...]] = {
    "windows.rdp_weak_authentication": (
        (_RDP, "UserAuthentication", "DWord", "1", lambda v: v != 1),  # require Network Level Authentication
        (_RDP, "SecurityLayer", "DWord", "2", lambda v: v == 0),  # require TLS (only native-RDP 0 is weak)
    ),
    "windows.autologon_password_stored": (
        (_WINLOGON, "AutoAdminLogon", "String", "0", lambda v: str(v) == "1"),  # turn automatic logon off
    ),
    "windows.update_mechanism_disabled": (
        (_WU_AU, "NoAutoUpdate", "DWord", "0", lambda v: v == 1),
        (rf"{_SVC}\wuauserv", "Start", "DWord", "3", lambda v: v == 4),  # back to Manual (trigger-started)
        (rf"{_SVC}\UsoSvc", "Start", "DWord", "3", lambda v: v == 4),
    ),
}

RULES = tuple(SET_FIXES)

# rule id -> (the change, an example command a person may run; the config plan makes the change)
GUIDANCE: dict[str, tuple[str, str | None]] = {
    "windows.rdp_weak_authentication": (
        "Require Network Level Authentication and TLS for Remote Desktop (the baseline plan sets both).",
        "$k = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'; "
        "Set-ItemProperty -Path $k -Name UserAuthentication -Value 1; Set-ItemProperty -Path $k -Name SecurityLayer -Value 2",
    ),
    "windows.autologon_password_stored": (
        "Turn automatic logon off (the baseline plan sets AutoAdminLogon to 0), then remove the stored "
        "DefaultPassword value by hand and rotate that account's password - treat it as exposed.",
        "$k = 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'; "
        "Set-ItemProperty -Path $k -Name AutoAdminLogon -Value '0'; Remove-ItemProperty -Path $k -Name DefaultPassword",
    ),
    "windows.update_mechanism_disabled": (
        "Turn automatic updates back on and let the update services start (the baseline plan does this).",
        "$k = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU'; "
        "Set-ItemProperty -Path $k -Name NoAutoUpdate -Value 0; Set-Service -Name wuauserv -StartupType Manual; "
        "Set-Service -Name UsoSvc -StartupType Manual",
    ),
}


def _request(requests: list[dict[str, str]], path: str, item: str) -> int:
    """The index of the facts request for this value, adding it once."""
    req = {"t": "value", "k": f"HKEY_LOCAL_MACHINE\\{path}", "n": item}
    if req not in requests:
        requests.append(req)
    return requests.index(req)


def intents(
    findings: list[dict[str, Any]], requests: list[dict[str, str]], notes: list[str]
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """(one intent per (finding, registry target), the facts requests extended in place). A rule
    with no automated fix is noted for the guidance."""
    out: list[dict[str, Any]] = []
    for finding in findings:
        rule = str((finding.get("rule") or {}).get("id") or "")
        fp = finding["posture"]["fingerprint"]
        for path, item, kind, secure, is_bad in SET_FIXES.get(rule, ()):
            out.append({"fp": fp, "op": "reg_set", "path": path, "item": item, "kind": kind,
                        "new": secure, "is_bad": is_bad, "ask": _request(requests, path, item)})  # fmt: skip
        if rule not in SET_FIXES:
            notes.append(f"{rule}: no automated fix for this behaviour; see the guidance")
    return out, requests


def _decode(kind: str, data: str) -> object:
    """The value as the weak-state test reads it: an integer for a DWORD/QWORD, else the text."""
    text = base64.b64decode(data).decode("utf-8", "strict")
    if kind in ("DWord", "QWord"):
        try:
            return int(text)
        except ValueError:
            return text
    return text


def steps(intents_in: list[dict[str, Any]], answers: list[Any], notes: list[str]) -> list[dict[str, Any]]:
    """The host-fix steps for the behaviour intents, each written only when the host still shows the
    weak value. Keyed by (key, value) so two findings that fix one value make one step."""
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for intent in intents_in:
        fact = (
            answers[intent["ask"]] if intent["ask"] < len(answers) and isinstance(answers[intent["ask"]], dict) else {}
        )
        key, item = f"HKEY_LOCAL_MACHINE\\{intent['path']}", intent["item"]
        label = f"{key}\\{item}"
        if not fact.get("ok"):
            notes.append(f"{label}: not read ({fact.get('why') or 'no answer'})")
            continue
        if (key, item) in by_key:  # another finding fixes the same value: both count, one step
            by_key[(key, item)]["findings"].append(intent["fp"])
            continue
        if fact.get("exists") is not True:  # the value is not set: already the secure default
            continue
        kind, data = str(fact.get("kind") or ""), str(fact.get("data") or "")
        if kind not in KINDS or not _B64.fullmatch(data):
            notes.append(f"{label}: its value now is of a kind posture cannot write back: set it by hand")
            continue
        try:
            current = _decode(kind, data)
        except (ValueError, UnicodeDecodeError):
            notes.append(f"{label}: its value now cannot be read as text: set it by hand")
            continue
        step = _step(intent, key, item, kind, data, current)
        if step is not None:
            by_key[(key, item)] = step
    return list(by_key.values())


def _step(intent: dict[str, Any], key: str, item: str, kind: str, data: str,
          current: object) -> dict[str, Any] | None:  # fmt: skip
    if not intent["is_bad"](current):  # already secure
        return None
    return {"op": "reg_set", "key": key, "value": item, "kind": intent["kind"],
            "new": base64.b64encode(intent["new"].encode()).decode(), "old_exists": True,
            "old_kind": kind, "old_data": data, "findings": [intent["fp"]]}  # fmt: skip

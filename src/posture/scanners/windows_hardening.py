"""Windows security-configuration behaviour checks for `posture scan --layer config`,
posture-native alongside HardeningKitty's baseline (src/posture/windows_config.py).

HardeningKitty measures a host against a fixed baseline list. These checks judge a small set of
security-relevant Windows settings on the behaviour they produce, from the same read-only HKLM
registry values the config collector already reads as the scan identity (collect_windows_config.yml,
through Microsoft.Win32.RegistryKey): whether remote desktop is reachable without strong
authentication, whether an automatic-logon password is stored in cleartext, and whether Windows
Update delivery is turned off. Each rule fires on the property itself (a flag cleared, a value
present, a service disabled), never on a name, a path or a string, and treats a value that is not
set as the setting's secure Windows default, so nothing here targets a particular host or artefact.

Findings: scanner `windows-config`, layer `config`, rule ids `windows.*`; each ingested apart from
HardeningKitty's, so neither retires the other (src/posture/findings/store.py). A host is complete
for these checks when every value a rule needs was read; a value the scan identity could not read
leaves that rule undetermined and the host partial, never a false pass.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from src.posture.scanners import hardeningkitty as hk

LAYER = "config"
SCANNER = "windows-config"
RULESET = "posture-windows-config"

# registry paths below HKLM, lower-cased to match the reads `hk.reads_of` returns
_TS = r"system\currentcontrolset\control\terminal server"
_RDP = r"system\currentcontrolset\control\terminal server\winstations\rdp-tcp"
_WINLOGON = r"software\microsoft\windows nt\currentversion\winlogon"
_WU_AU = r"software\policies\microsoft\windows\windowsupdate\au"
_SVC_WU = r"system\currentcontrolset\services\wuauserv"
_SVC_USO = r"system\currentcontrolset\services\usosvc"

# the registry values these checks need; the config collector reads them with HardeningKitty's
# (src/posture/windows_config.py merges and de-duplicates), each reported typed or as missing.
QUERIES: tuple[dict[str, str], ...] = (
    {"p": r"SYSTEM\CurrentControlSet\Control\Terminal Server", "i": "fDenyTSConnections"},
    {"p": r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "i": "UserAuthentication"},
    {"p": r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "i": "SecurityLayer"},
    {"p": r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "i": "AutoAdminLogon"},
    # redact: the collector reports only that this value is set, never its data (it is a cleartext
    # password); the rule needs presence, not the secret, so the password never leaves the host.
    {"p": r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "i": "DefaultPassword", "redact": True},
    {"p": r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "i": "NoAutoUpdate"},
    {"p": r"SYSTEM\CurrentControlSet\Services\wuauserv", "i": "Start"},
    {"p": r"SYSTEM\CurrentControlSet\Services\UsoSvc", "i": "Start"},
)

# rule id -> (severity, name). The id names the behaviour, never a host or artefact.
RULES: dict[str, dict[str, str]] = {
    "windows.rdp_weak_authentication": {"severity": "high", "name": "Remote Desktop weak authentication"},
    "windows.autologon_password_stored": {"severity": "high", "name": "Automatic logon password stored in cleartext"},
    "windows.update_mechanism_disabled": {"severity": "medium", "name": "Windows Update delivery disabled"},
}

Reads = dict[tuple[str, str], hk.Read]
Outcome = tuple[dict[str, Any] | None, bool]  # (finding or None, undetermined: a needed value was unreadable)


def _readable(read: hk.Read | None) -> bool:
    """The host answered for this value (a value, or a definite "not set"), so it can be judged."""
    return read is not None and read.state in ("value", "missing")


def _int(read: hk.Read | None) -> int | None:
    return read.value if read is not None and read.state == "value" and isinstance(read.value, int) else None


def _str(read: hk.Read | None) -> str | None:
    return read.value if read is not None and read.state == "value" and isinstance(read.value, str) else None


def _finding(host_id: str, rule_id: str, detail: str) -> dict[str, Any]:
    meta = RULES[rule_id]
    return {
        "host_id": host_id, "layer": LAYER, "confidence": "high",
        "rule": {"id": rule_id, "name": meta["name"], "ruleset": RULESET, "severity": meta["severity"]},
        "title": f"{meta['name']}: {detail}"[:300], "control_refs": [f"{RULESET}:{rule_id}"],
    }  # fmt: skip


def _rdp(host_id: str, r: Reads) -> Outcome:
    """Remote Desktop reachable (fDenyTSConnections explicitly 0) without Network Level
    Authentication (UserAuthentication 0) or without TLS server authentication (SecurityLayer 0).
    A value that is not set keeps Windows' secure default, so only an explicit weakening fires."""
    deny = r.get((_TS, "fdenytsconnections"))
    if not _readable(deny):
        return None, True
    if _int(deny) != 0:  # RDP not reachable through this setting: nothing to judge
        return None, False
    ua, sl = r.get((_RDP, "userauthentication")), r.get((_RDP, "securitylayer"))
    weak = []
    if _int(ua) == 0:
        weak.append("Network Level Authentication is off")
    if _int(sl) == 0:
        weak.append("the server is not authenticated with TLS")
    if weak:
        return _finding(host_id, "windows.rdp_weak_authentication",
                        "Remote Desktop is reachable and " + "; ".join(weak)), False  # fmt: skip
    return None, not (_readable(ua) and _readable(sl))


def _autologon(host_id: str, r: Reads) -> Outcome:
    """Automatic logon turned on (AutoAdminLogon 1) with a password kept beside it
    (DefaultPassword present and not empty): a credential any local user can read."""
    aal, pw = r.get((_WINLOGON, "autoadminlogon")), r.get((_WINLOGON, "defaultpassword"))
    if not (_readable(aal) and _readable(pw)):
        return None, True
    enabled = _str(aal) == "1" or _int(aal) == 1
    stored = pw is not None and pw.state == "value" and bool(_str(pw))
    if enabled and stored:
        return _finding(host_id, "windows.autologon_password_stored",
                        "automatic logon is on with a password stored in cleartext"), False  # fmt: skip
    return None, False


def _update(host_id: str, r: Reads) -> Outcome:
    """Windows Update delivery turned off: automatic updates disabled by policy (NoAutoUpdate 1),
    or the Windows Update / Update Orchestrator service disabled (Start 4)."""
    checks = (
        (r.get((_WU_AU, "noautoupdate")), 1, "automatic updates are turned off by policy"),
        (r.get((_SVC_WU, "start")), 4, "the Windows Update service is disabled"),
        (r.get((_SVC_USO, "start")), 4, "the Update Orchestrator service is disabled"),
    )
    signals = [msg for read, bad, msg in checks if _int(read) == bad]
    if signals:
        return _finding(host_id, "windows.update_mechanism_disabled", "; ".join(signals)), False
    # undetermined unless every signal was readable: one unreadable value could be the disabled one
    return None, not all(_readable(read) for read, _bad, _msg in checks)


# each check and the rule id it judges (one id per check), in report order
_CHECKS: tuple[tuple[str, Callable[[str, Reads], Outcome]], ...] = (
    ("windows.rdp_weak_authentication", _rdp),
    ("windows.autologon_password_stored", _autologon),
    ("windows.update_mechanism_disabled", _update),
)


def judge(host_id: str, reads: Reads) -> tuple[list[dict[str, Any]], list[str]]:
    """(findings, the rule ids left undetermined because a value they need was unreadable). The
    host is complete for these checks when nothing is undetermined."""
    findings: list[dict[str, Any]] = []
    undetermined: list[str] = []
    for rule_id, check in _CHECKS:
        finding, unresolved = check(host_id, reads)
        if finding is not None:
            findings.append(finding)
        elif unresolved:
            undetermined.append(rule_id)
    return findings, undetermined

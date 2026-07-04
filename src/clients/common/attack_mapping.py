"""Authoritative ATT&CK technique/tactic + kill-chain mapping (single source of truth).

Hand-curated reconciliation of the two previously-drifting maps:

- ``ioc_analysis.IoCAnalysisClient.MITRE_ATTACK_MAPPING``
- ``smart_extractor.MITRE_EVENT_MAPPING``

Both keep their names and re-point here (Gap 4). The re-point shims preserve the
exact Title-Case tactic strings and ``{technique, tactic, name}`` dict shape that
today's consumers display (``analyze_search_results``, the dfir_resources
resource). Canonical tactic vocabulary is Title Case; kill-chain inference
normalises via :func:`normalize_tactic` at the cyber_kill_chain boundary only.

Provenance: hand-curated from Sigma rule tags, Velociraptor artefact references,
and the ATT&CK STIX bundle — NOT runtime-ingested. Event 4624 is deliberately
corrected from "Defense Evasion" to "Initial Access" (T1078 Valid Accounts).
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class TechniqueRef:
    """One ATT&CK technique reference with display tactic and kill-chain phase."""

    technique: str  # e.g. "T1053.005"
    tactic: str  # Title-Case display string, e.g. "Persistence"
    name: str
    kill_chain: str = ""  # explicit phase override; "" -> derive from tactic


# Reconciled superset of MITRE_ATTACK_MAPPING (25 entries, names win) and
# MITRE_EVENT_MAPPING (3 Sysmon extras: 7, 11, 13).
EVENT_CODE_MAP: dict[str, TechniqueRef] = {
    # Authentication
    "4624": TechniqueRef("T1078", "Initial Access", "Valid Accounts"),
    "4625": TechniqueRef("T1110", "Credential Access", "Brute Force"),
    "4648": TechniqueRef("T1078", "Privilege Escalation", "Explicit Credential Logon"),
    "4672": TechniqueRef("T1078.002", "Privilege Escalation", "Admin Account"),
    # Process execution
    "1": TechniqueRef("T1059", "Execution", "Process Creation (Sysmon)"),
    "4688": TechniqueRef("T1059", "Execution", "Command and Scripting Interpreter"),
    # PowerShell
    "4103": TechniqueRef("T1059.001", "Execution", "PowerShell Module Logging"),
    "4104": TechniqueRef("T1059.001", "Execution", "PowerShell ScriptBlock Logging"),
    "40961": TechniqueRef("T1059.001", "Execution", "PowerShell Console Start"),
    "40962": TechniqueRef("T1059.001", "Execution", "PowerShell Console Ready"),
    "53504": TechniqueRef("T1059.001", "Execution", "PowerShell IPC Channel"),
    # Persistence
    "4697": TechniqueRef("T1543.003", "Persistence", "Windows Service"),
    "4698": TechniqueRef("T1053.005", "Persistence", "Scheduled Task"),
    "4720": TechniqueRef("T1136.001", "Persistence", "Create Account"),
    "4732": TechniqueRef("T1098", "Persistence", "Account Manipulation"),
    "7045": TechniqueRef("T1543.003", "Persistence", "Service Install"),
    # Discovery
    "4799": TechniqueRef("T1069.001", "Discovery", "Local Group Enumeration"),
    # Lateral movement
    "5140": TechniqueRef("T1021.002", "Lateral Movement", "SMB/Windows Admin Shares"),
    "5145": TechniqueRef("T1021.002", "Lateral Movement", "SMB Share Access"),
    # Credential access
    "10": TechniqueRef("T1003.001", "Credential Access", "LSASS Process Access (Sysmon)"),
    "4663": TechniqueRef("T1003.003", "Credential Access", "NTDS.dit Access"),
    # Defense evasion
    "7": TechniqueRef("T1055", "Defense Evasion", "Image Loaded"),
    "13": TechniqueRef("T1112", "Defense Evasion", "Registry Value Set"),
    "1102": TechniqueRef("T1070.001", "Defense Evasion", "Security Log Cleared"),
    "4657": TechniqueRef("T1112", "Defense Evasion", "Registry Modification"),
    # Network / C2
    "3": TechniqueRef("T1071", "Command and Control", "Network Connection (Sysmon)"),
    "11": TechniqueRef("T1105", "Command and Control", "File Created"),
    "5156": TechniqueRef("T1071", "Command and Control", "Windows Filtering Platform Connection"),
}

# Migrated verbatim from ioc_analysis.MITRE_CONTENT_PATTERNS — keys keep their
# original (mixed) case for shim byte-identity; matching is case-insensitive.
CONTENT_PATTERNS: dict[str, TechniqueRef] = {
    "MiniDumpWriteDump": TechniqueRef("T1003.001", "Credential Access", "LSASS Memory Dump"),
    "lsass": TechniqueRef("T1003.001", "Credential Access", "LSASS Access"),
    "mimikatz": TechniqueRef("T1003.001", "Credential Access", "Mimikatz"),
    "sekurlsa": TechniqueRef("T1003.001", "Credential Access", "Sekurlsa Module"),
    "Invoke-Mimikatz": TechniqueRef("T1003.001", "Credential Access", "Invoke-Mimikatz"),
    "-EncodedCommand": TechniqueRef("T1027", "Defense Evasion", "Encoded PowerShell"),
    "-enc ": TechniqueRef("T1027", "Defense Evasion", "Encoded PowerShell"),
    "FromBase64String": TechniqueRef("T1027", "Defense Evasion", "Base64 Decode"),
    "Net.WebClient": TechniqueRef("T1105", "Command and Control", "PowerShell Download"),
    "DownloadString": TechniqueRef("T1105", "Command and Control", "Remote Download"),
    "DownloadFile": TechniqueRef("T1105", "Command and Control", "Remote Download"),
    "Invoke-WebRequest": TechniqueRef("T1105", "Command and Control", "Web Request Download"),
    "psexec": TechniqueRef("T1021.002", "Lateral Movement", "PsExec"),
    "wmic": TechniqueRef("T1047", "Execution", "WMI Command"),
    "whoami": TechniqueRef("T1033", "Discovery", "System Owner Discovery"),
    "net user": TechniqueRef("T1087.001", "Discovery", "Local Account Discovery"),
    "reg save": TechniqueRef("T1003.002", "Credential Access", "SAM Registry Dump"),
    "ntdsutil": TechniqueRef("T1003.003", "Credential Access", "NTDS.dit Dump"),
    "vssadmin": TechniqueRef("T1003.003", "Credential Access", "Volume Shadow Copy"),
    "procdump": TechniqueRef("T1003.001", "Credential Access", "ProcDump LSASS"),
    # Linux / Unix behaviours (auditd: matched against process.title / process.name).
    # The catalog was Windows/PowerShell-only, so a Linux kill chain mapped to nothing.
    "base64": TechniqueRef("T1140", "Defense Evasion", "Deobfuscate/Decode (base64)"),
    "/dev/tcp/": TechniqueRef("T1059.004", "Execution", "Unix Shell Reverse Shell"),
    "/dev/udp/": TechniqueRef("T1059.004", "Execution", "Unix Shell Reverse Shell"),
    "socat": TechniqueRef("T1059.004", "Execution", "socat"),
    "mkfifo": TechniqueRef("T1059.004", "Execution", "Named Pipe Shell"),
    "chmod +x": TechniqueRef("T1222.002", "Defense Evasion", "Linux File Permissions"),
    "wget ": TechniqueRef("T1105", "Command and Control", "Ingress Tool Transfer (wget)"),
    "curl ": TechniqueRef("T1105", "Command and Control", "Ingress Tool Transfer (curl)"),
    "/etc/shadow": TechniqueRef("T1003.008", "Credential Access", "/etc/passwd and /etc/shadow"),
    "crontab": TechniqueRef("T1053.003", "Persistence", "Cron"),
    "/etc/cron.d": TechniqueRef("T1053.003", "Persistence", "Cron"),
    "uname": TechniqueRef("T1082", "Discovery", "System Information Discovery"),
    "lsb_release": TechniqueRef("T1082", "Discovery", "System Information Discovery"),
}

# Velociraptor artefact (canonical name) -> likely techniques. Hand-curated:
# built-in artefacts have no machine-readable ATT&CK field to auto-seed from.
ARTEFACT_TO_TECHNIQUE: dict[str, list[TechniqueRef]] = {
    "Windows.System.TaskScheduler": [TechniqueRef("T1053.005", "Persistence", "Scheduled Task")],
    "Windows.System.Services": [TechniqueRef("T1543.003", "Persistence", "Windows Service")],
    "Windows.Sysinternals.Autoruns": [TechniqueRef("T1547.001", "Persistence", "Run Keys")],
    "Windows.Forensics.Lnk": [TechniqueRef("T1204.002", "Execution", "Malicious File")],
    "Windows.Forensics.Prefetch": [TechniqueRef("T1059", "Execution", "Execution Evidence")],
    "Windows.Detection.Amcache": [TechniqueRef("T1059", "Execution", "Execution Evidence")],
    "Windows.NTFS.MFT": [TechniqueRef("T1105", "Command and Control", "File Artifact")],
    # osquery virtual tables (Phase 5) — keyed by table name so enrich(artefact=<table>)
    # tags osquery findings when the collecting tool passes its table.
    "scheduled_tasks": [TechniqueRef("T1053.005", "Persistence", "Scheduled Task")],
    "crontab": [TechniqueRef("T1053.003", "Persistence", "Cron")],
    "services": [TechniqueRef("T1543.003", "Persistence", "Windows Service")],
    "startup_items": [TechniqueRef("T1547", "Persistence", "Boot or Logon Autostart")],
    "shell_history": [TechniqueRef("T1059", "Execution", "Command Interpreter")],
    "process_open_sockets": [TechniqueRef("T1071", "Command and Control", "Network Connection")],
    "chrome_extensions": [TechniqueRef("T1176", "Persistence", "Browser Extensions")],
}

# Light IoCType-level hints, used at extraction only when no stronger signal hit.
IOC_TYPE_TO_TECHNIQUE: dict[str, list[TechniqueRef]] = {
    "scheduled_task": [TechniqueRef("T1053.005", "Persistence", "Scheduled Task")],
    "service": [TechniqueRef("T1543.003", "Persistence", "Windows Service")],
    "registry_key": [TechniqueRef("T1112", "Defense Evasion", "Modify Registry")],
}


def _technique_matches(ref_tid: str, query_tid: str) -> bool:
    """True if a TechniqueRef ID matches a query ID (exact or parent/child)."""
    r, q = ref_tid.upper(), query_tid.upper()
    return r == q or r.startswith(q + ".") or q.startswith(r + ".")


def _authoritative_tactics(tid: str) -> list[str]:
    """Title-Case tactic(s) from the full ATT&CK Enterprise catalog (v16.1, 656
    techniques) baked into ``attack_catalog_data``. Exact match first, then the parent
    technique for a sub-technique ID. Returns ``[]`` for IDs absent from the catalog.
    Lazy import keeps this module dependency-free at import time and tolerates the
    generated file being absent (degrades to the curated tables only)."""
    try:
        from src.clients.common.attack_catalog_data import TECHNIQUE_TACTICS
    except Exception:  # noqa: BLE001 - never break tactic resolution on a missing/broken catalog
        return []
    t = tid.upper()
    if t in TECHNIQUE_TACTICS:
        return TECHNIQUE_TACTICS[t]
    if "." in t:  # sub-technique -> inherit the parent technique's tactic(s)
        return TECHNIQUE_TACTICS.get(t.split(".", 1)[0], [])
    return []


def tactics_for_technique(technique_id: str) -> list[str]:
    """Title-Case ATT&CK tactic(s) for a technique ID.

    Resolves exact IDs (``T1110``), sub-techniques (``T1059.001``) and parent IDs
    (``T1059`` picks up sub-technique tactics). Unions the hand-curated tables (which
    carry CrowdSentinel's deliberate display strings) with the FULL authoritative ATT&CK
    catalog, so every real technique resolves its complete tactic set instead of
    "Unknown". Unknown IDs return ``[]`` — never raises — so callers can pass extracted
    IDs blindly.
    """
    if not technique_id:
        return []
    tid = technique_id.strip()
    tactics: set[str] = set()
    singles = list(EVENT_CODE_MAP.values()) + list(CONTENT_PATTERNS.values())
    grouped = list(ARTEFACT_TO_TECHNIQUE.values()) + list(IOC_TYPE_TO_TECHNIQUE.values())
    for ref in singles:
        if _technique_matches(ref.technique, tid):
            tactics.add(ref.tactic)
    for refs in grouped:
        for ref in refs:
            if _technique_matches(ref.technique, tid):
                tactics.add(ref.tactic)
    # Union the authoritative ATT&CK catalog so the full, correct tactic set is returned
    # (and gap techniques the curated tables never had resolve instead of "Unknown").
    tactics.update(_authoritative_tactics(tid))
    return sorted(tactics)


def normalize_tactic(tactic: str) -> str:
    """Fold Title Case / hyphenated STIX-Sigma slugs to the underscore form
    used as keys by ``cyber_kill_chain.MITRE_TO_KILL_CHAIN``."""
    return tactic.lower().replace(" ", "_").replace("-", "_")


def _phase_for(ref: TechniqueRef) -> str:
    """Kill-chain phase name for a technique ref (explicit override wins)."""
    if ref.kill_chain:
        return ref.kill_chain
    # Lazy import keeps this module dependency-free at import time.
    from src.clients.common.cyber_kill_chain import CyberKillChainClient

    stages = CyberKillChainClient.MITRE_TO_KILL_CHAIN.get(normalize_tactic(ref.tactic), [])
    return stages[0].name if stages else ""


def enrich(
    *,
    event_code: str | int | None = None,
    artefact: str | None = None,
    ioc_type: str | None = None,
    content: str | None = None,
) -> tuple[list[str], list[str], list[str]]:
    """Return ``(technique_ids, tactic_display_strings, kill_chain_phases)``.

    Signal priority: event_code > artefact > content match > ioc_type hint.
    The ioc_type hint only fires when no stronger signal matched anything.
    """
    refs: list[TechniqueRef] = []
    if event_code is not None and str(event_code) in EVENT_CODE_MAP:
        refs.append(EVENT_CODE_MAP[str(event_code)])
    if artefact and artefact in ARTEFACT_TO_TECHNIQUE:
        refs += ARTEFACT_TO_TECHNIQUE[artefact]
    if content:
        low = content.lower()
        refs += [ref for pattern, ref in CONTENT_PATTERNS.items() if pattern.lower() in low]
    if not refs and ioc_type and ioc_type in IOC_TYPE_TO_TECHNIQUE:
        refs += IOC_TYPE_TO_TECHNIQUE[ioc_type]

    techniques = sorted({r.technique for r in refs})
    tactics = sorted({r.tactic for r in refs})
    phases = sorted({phase for r in refs if (phase := _phase_for(r))})
    return techniques, tactics, phases

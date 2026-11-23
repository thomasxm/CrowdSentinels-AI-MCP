"""The two PowerShell scripts of a Windows host-fix plan (src/posture/remediation/win_fix.py,
win_baseline.py): the fix and its undo, written here from fixed text.

The scripts are ASCII only: every value from the plan (a path, a key, a name, registry data, a
descriptor) travels in base64 and is decoded on the host (`T`), so no code page (Windows
PowerShell 5.1 reads a file without a BOM in the ANSI code page) can turn a byte of a host's name
into a quote. Each step first checks its target is still what the plan saw (a file's SHA-256, a
value's data, a descriptor, a service's start type) and is skipped and named otherwise.

Nothing is deleted: a file moves into `C:\\ProgramData\\CrowdSentinel\\Quarantine\\<plan>`, a folder
owned by Administrators that only SYSTEM and Administrators may open (refused when another account
owns it or it is a link), with its descriptor recorded. Each step the fix completes is recorded
there with what the target is after it; the undo acts only on recorded steps, only while the
target is still exactly what the fix left, and never puts a file back through a junction.
"""

from __future__ import annotations

import base64
from typing import Any

QUARANTINE = r"C:\ProgramData\CrowdSentinel\Quarantine"

HEAD = r"""# CrowdSentinel posture Windows host fixes (plan {plan}): run as an administrator, once approved.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script:failed = $false
function T([string]$B64) {{ [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($B64)) }}
$Root = T '{root}'
$Q = Join-Path $Root (T '{plan_b64}')
$Done = Join-Path $Q 'done'
function Report([int]$N, [string]$What, [string]$Text) {{ Write-Output "posture: $N $What $Text" }}
function Fail([int]$N, [string]$Text, $Err) {{ $script:failed = $true; Report $N failed "$Text ($($Err.Exception.Message))" }}
function Sha([string]$P) {{ (Get-FileHash -LiteralPath $P -Algorithm SHA256).Hash.ToLower() }}
function Hklm([string]$K) {{ $K -replace '^(HKEY_LOCAL_MACHINE|HKLM)\\', '' }}
function Value([string]$K, [string]$N) {{
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey((Hklm $K))
    if ($null -eq $key -or -not ($key.GetValueNames() -contains $N)) {{ return $null }}
    $data = $key.GetValue($N, $null, 'DoNotExpandEnvironmentNames')
    if ($data -is [array]) {{ return ($data | ForEach-Object {{ [string]$_ }}) -join [char]0 }}
    return [string]$data
}}
function Put-Value([string]$K, [string]$N, [string]$Kind, [string]$Data) {{
    $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey((Hklm $K))
    $value = switch ($Kind) {{
        'MultiString' {{ [string[]]($Data -split [char]0) }}
        'DWord' {{ if ($Data.StartsWith('-')) {{ [int]$Data }} else {{ [int][uint32]$Data }} }}
        'QWord' {{ if ($Data.StartsWith('-')) {{ [long]$Data }} else {{ [long][uint64]$Data }} }}
        default {{ $Data }}
    }}
    $key.SetValue($N, $value, [Microsoft.Win32.RegistryValueKind]$Kind)
}}
function Owner-Ok([string]$P) {{
    $item = Get-Item -LiteralPath $P -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {{ return $false }}
    $owner = (Get-Acl -LiteralPath $P).GetOwner([Security.Principal.SecurityIdentifier]).Value
    return @('S-1-5-32-544', 'S-1-5-18') -contains $owner
}}
function No-Junction([string]$P) {{  # no folder from the drive down to P is a link or junction
    $d = Split-Path -LiteralPath $P -Parent
    while ($d) {{
        if ((Test-Path -LiteralPath $d) -and ((Get-Item -LiteralPath $d -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {{ return $false }}
        $up = Split-Path -LiteralPath $d -Parent
        if ($up -eq $d) {{ break }}
        $d = $up
    }}
    return $true
}}
function Mark([int]$N, [string]$After) {{ Add-Content -LiteralPath $Done -Value ("$N|" + $After) }}
function Left([int]$N) {{
    if (-not (Test-Path -LiteralPath $Done)) {{ return $null }}
    $line = Get-Content -LiteralPath $Done | Where-Object {{ $_.StartsWith("$N|") }} | Select-Object -Last 1
    if ($null -eq $line) {{ return $null }}
    return $line.Substring($line.IndexOf('|') + 1)
}}
function Key-Open([string]$K) {{  # a key of HKLM, open to read and change its permissions
    [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey((Hklm $K), [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [Security.AccessControl.RegistryRights]'ChangePermissions, ReadPermissions')
}}
function Make-Quarantine {{
    foreach ($d in @($Root, $Q)) {{
        if (Test-Path -LiteralPath $d) {{
            if (-not (Owner-Ok $d)) {{ throw "posture: $d is owned by another account, or is a link: nothing changed" }}
        }} else {{
            New-Item -ItemType Directory -Path $d | Out-Null
        }}
    }}
    & icacls.exe $Root /setowner '*S-1-5-32-544' | Out-Null
    & icacls.exe $Root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if (-not (Owner-Ok $Root) -or -not (Owner-Ok $Q)) {{ throw "posture: the quarantine folder is not the administrators' own" }}
}}
"""

FIX_START = """try {{ Make-Quarantine }} catch {{ Write-Output "posture: $($_.Exception.Message)"; exit 3 }}
"""
UNDO_START = """if (-not (Test-Path -LiteralPath $Q) -or -not (Owner-Ok $Root) -or -not (Owner-Ok $Q)) {{
    Write-Output 'posture: no fix of this plan was kept here'; exit 3
}}
"""

TAIL = """
if ($script:failed) {{ Write-Output 'posture: some steps failed'; exit 1 }}
Write-Output 'posture: {done}'
"""


def b64(value: Any) -> str:
    return base64.b64encode(str(value).encode()).decode()


def _t(value: Any) -> str:
    """A value as PowerShell reads it here: decoded from base64 (ASCII on the line)."""
    return f"(T '{b64(value)}')"


def _fix(n: int, s: dict[str, Any]) -> str:
    op = s["op"]
    if op == "quarantine":
        return (f"try {{ $p = {_t(s['path'])}; if ((Test-Path -LiteralPath $p -PathType Leaf) -and (Sha $p) -eq '{s['sha256']}') {{ "
                f"Add-Content -LiteralPath (Join-Path $Q 'manifest') -Value (\"{n}|\" + $p + '|' + (Get-Acl -LiteralPath $p).Sddl); "
                f"Move-Item -LiteralPath $p -Destination (Join-Path $Q '{n}'); Mark {n} (Sha (Join-Path $Q '{n}')); Report {n} done $p }} "
                f"else {{ Report {n} skipped \"$p changed since the plan\" }} }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "sfc":
        return (f"try {{ $p = {_t(s['path'])}; if ((Sha $p) -eq '{s['sha256']}') {{ "
                f"Copy-Item -LiteralPath $p -Destination (Join-Path $Q '{n}'); & sfc.exe /scanfile=$p | Out-Null; "
                f"if ((Sha $p) -ne '{s['sha256']}' -and (Get-AuthenticodeSignature -LiteralPath $p).Status -eq 'Valid') "
                f"{{ Mark {n} (Sha $p); Report {n} done $p }} else {{ $script:failed = $true; Report {n} failed \"$($p): System File Checker did not put Windows' copy back\" }} }} "
                f"else {{ Report {n} skipped \"$p changed since the plan\" }} }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "service_off":
        return (f"try {{ $n = {_t(s['name'])}; $k = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\' + $n; "
                f"if ((Get-ItemProperty -LiteralPath $k -Name Start).Start -eq {int(s['start'])}) {{ "
                f"Set-ItemProperty -LiteralPath $k -Name Start -Value 4; & sc.exe stop $n | Out-Null; Mark {n} '4'; Report {n} done $n }} "
                f"else {{ Report {n} skipped \"$n changed since the plan\" }} }} catch {{ Fail {n} $n $_ }}")  # fmt: skip
    if op == "value_remove":
        return (f"try {{ $k = {_t(s['key'])}; $v = {_t(s['value'])}; if ((Value $k $v) -eq (T '{s['data']}')) {{ "
                f"[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey((Hklm $k), $true).DeleteValue($v); Mark {n} 'gone'; Report {n} done \"$k\\$v\" }} "
                f"else {{ Report {n} skipped \"$k\\$v changed since the plan\" }} }} catch {{ Fail {n} \"$k\\$v\" $_ }}")  # fmt: skip
    if op in ("value_set", "reg_set"):
        seen = f"(T '{s['data']}')" if op == "value_set" else (f"(T '{s['old_data']}')" if s["old_exists"] else "$null")
        return (f"try {{ $k = {_t(s['key'])}; $v = {_t(s['value'])}; if ((Value $k $v) -eq {seen}) {{ "
                f"Put-Value $k $v '{s['kind']}' (T '{s['new']}'); Mark {n} '{s['new']}'; Report {n} done \"$k\\$v\" }} "
                f"else {{ Report {n} skipped \"$k\\$v changed since the plan\" }} }} catch {{ Fail {n} \"$k\\$v\" $_ }}")  # fmt: skip
    if op == "task_off":
        return (f"try {{ $tp = {_t(s['path'])}; $tn = {_t(s['name'])}; Disable-ScheduledTask -TaskPath $tp -TaskName $tn | Out-Null; "
                f"Mark {n} 'off'; Report {n} done ($tp + $tn) }} catch {{ Fail {n} $tn $_ }}")  # fmt: skip
    if op == "acl" and s["kind"] == "key":
        return (f"try {{ $p = {_t(s['path'])}; $rk = Key-Open $p; $sec = $rk.GetAccessControl(); "
                f"if ($sec.GetSecurityDescriptorSddlForm('Access, Owner, Group') -eq {_t(s['sddl'])}) {{ "
                f"$sec.SetSecurityDescriptorSddlForm({_t(s['new'])}, 'Access'); $rk.SetAccessControl($sec); "
                f"Mark {n} $rk.GetAccessControl().GetSecurityDescriptorSddlForm('Access, Owner, Group'); Report {n} done $p }} "
                f"else {{ Report {n} skipped \"$p changed since the plan\" }} }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "acl":
        return (f"try {{ $p = {_t(s['path'])}; $a = Get-Acl -LiteralPath $p; if ($a.Sddl -eq {_t(s['sddl'])}) {{ "
                f"$a.SetSecurityDescriptorSddlForm({_t(s['new'])}, 'Access'); Set-Acl -LiteralPath $p -AclObject $a; "
                f"Mark {n} (Get-Acl -LiteralPath $p).Sddl; Report {n} done $p }} "
                f"else {{ Report {n} skipped \"$p changed since the plan\" }} }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "service_sd":
        return (f"try {{ $n = {_t(s['name'])}; if (((& sc.exe sdshow $n | Where-Object {{ $_ -match '^[DOGS]:' }}) -join '') -eq {_t(s['sddl'])}) {{ "
                f"& sc.exe sdset $n {_t(s['new'])} | Out-Null; if ($LASTEXITCODE -ne 0) {{ throw 'sc.exe sdset failed' }}; "
                f"Mark {n} ((& sc.exe sdshow $n | Where-Object {{ $_ -match '^[DOGS]:' }}) -join ''); Report {n} done $n }} "
                f"else {{ Report {n} skipped \"$n changed since the plan\" }} }} catch {{ Fail {n} $n $_ }}")  # fmt: skip
    raise ValueError(f"unknown step {op!r}")


def _undo(n: int, s: dict[str, Any]) -> str:
    op = s["op"]
    if op in ("quarantine", "sfc"):
        kept = f"(Join-Path $Q '{n}')"
        if op == "quarantine":
            check = f"(Left {n}) -and (Test-Path -LiteralPath {kept}) -and (Sha {kept}) -eq (Left {n}) -and -not (Test-Path -LiteralPath $p) -and (No-Junction $p)"
            back = (f"$a = Get-Acl -LiteralPath {kept}; $a.SetSecurityDescriptorSddlForm({_t(s['sddl'])}, 'Access'); "
                    f"Set-Acl -LiteralPath {kept} -AclObject $a; Move-Item -LiteralPath {kept} -Destination $p")  # fmt: skip
        else:
            check = f"(Left {n}) -and (Test-Path -LiteralPath {kept}) -and (Sha $p) -eq (Left {n})"
            back = (f"& takeown.exe /f $p | Out-Null; & icacls.exe $p /grant '*S-1-5-32-544:F' | Out-Null; "
                    f"Copy-Item -LiteralPath {kept} -Destination $p -Force; & icacls.exe $p /setowner 'NT SERVICE\\TrustedInstaller' | Out-Null; "
                    f"$a = Get-Acl -LiteralPath $p; $a.SetSecurityDescriptorSddlForm({_t(s['sddl'])}, 'Access'); Set-Acl -LiteralPath $p -AclObject $a")  # fmt: skip
        return (f"try {{ $p = {_t(s['path'])}; if ({check}) {{ {back}; Report {n} done $p }} "
                f"else {{ Report {n} skipped \"$p is not as the fix left it\" }} }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "service_off":
        start = "; Start-Service -Name $n" if s.get("running") else ""
        return (f"try {{ $n = {_t(s['name'])}; $k = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\' + $n; "
                f"if ((Left {n}) -and (Get-ItemProperty -LiteralPath $k -Name Start).Start -eq 4) {{ "
                f"Set-ItemProperty -LiteralPath $k -Name Start -Value {int(s['start'])}{start}; Report {n} done $n }} "
                f"else {{ Report {n} skipped \"$n is not as the fix left it\" }} }} catch {{ Fail {n} $n $_ }}")  # fmt: skip
    if op in ("value_remove", "value_set", "reg_set"):
        now = "$null" if op == "value_remove" else f"(T '{s['new']}')"
        if op == "reg_set" and not s["old_exists"]:
            back = "[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey((Hklm $k), $true).DeleteValue($v, $false)"
        else:
            kind = s["old_kind"] if op == "reg_set" else s["kind"]
            data = s["old_data"] if op == "reg_set" else s["data"]
            back = f"Put-Value $k $v '{kind}' (T '{data}')"
        return (f"try {{ $k = {_t(s['key'])}; $v = {_t(s['value'])}; if ((Left {n}) -and (Value $k $v) -eq {now}) {{ {back}; "
                f"Report {n} done \"$k\\$v\" }} else {{ Report {n} skipped \"$k\\$v is not as the fix left it\" }} }} "
                f"catch {{ Fail {n} \"$k\\$v\" $_ }}")  # fmt: skip
    if op == "task_off":
        if not s.get("enabled"):
            return f"Report {n} skipped 'it was disabled before the fix'"
        return (f"try {{ $tp = {_t(s['path'])}; $tn = {_t(s['name'])}; "
                f"if ((Left {n}) -and -not (Get-ScheduledTask -TaskPath $tp -TaskName $tn).Settings.Enabled) {{ "
                f"Enable-ScheduledTask -TaskPath $tp -TaskName $tn | Out-Null; Report {n} done ($tp + $tn) }} "
                f"else {{ Report {n} skipped \"$tn is not as the fix left it\" }} }} catch {{ Fail {n} $tn $_ }}")  # fmt: skip
    if op == "acl" and s["kind"] == "key":
        return (f"try {{ $p = {_t(s['path'])}; $rk = Key-Open $p; $sec = $rk.GetAccessControl(); "
                f"if ((Left {n}) -and $sec.GetSecurityDescriptorSddlForm('Access, Owner, Group') -eq (Left {n})) {{ "
                f"$sec.SetSecurityDescriptorSddlForm({_t(s['sddl'])}, 'Access'); $rk.SetAccessControl($sec); Report {n} done $p }} "
                f"else {{ Report {n} skipped \"$p is not as the fix left it\" }} }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "acl":
        return (f"try {{ $p = {_t(s['path'])}; $a = Get-Acl -LiteralPath $p; if ((Left {n}) -and $a.Sddl -eq (Left {n})) {{ "
                f"$a.SetSecurityDescriptorSddlForm({_t(s['sddl'])}, 'Access'); Set-Acl -LiteralPath $p -AclObject $a; "
                f"Report {n} done $p }} else {{ Report {n} skipped \"$p is not as the fix left it\" }} }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "service_sd":
        return (f"try {{ $n = {_t(s['name'])}; if ((Left {n}) -and ((& sc.exe sdshow $n | Where-Object {{ $_ -match '^[DOGS]:' }}) -join '') -eq (Left {n})) {{ "
                f"& sc.exe sdset $n {_t(s['sddl'])} | Out-Null; if ($LASTEXITCODE -ne 0) {{ throw 'sc.exe sdset failed' }}; Report {n} done $n }} "
                f"else {{ Report {n} skipped \"$n is not as the fix left it\" }} }} catch {{ Fail {n} $n $_ }}")  # fmt: skip
    raise ValueError(f"unknown step {op!r}")


class NotAscii(ValueError):
    """A script that is not ASCII only (a host value outside base64): never stored."""


def scripts(plan_id: str, host: str, steps: list[dict[str, Any]], root: str = QUARANTINE) -> tuple[str, str]:
    """(the fix script, the undo script), the undo in reverse order; both ASCII only."""
    head = HEAD.format(plan=plan_id, root=b64(root), plan_b64=b64(plan_id))
    fix = [
        head,
        FIX_START.format(),
        *(_fix(n, s) + "\n" for n, s in enumerate(steps, 1)),
        TAIL.format(done="host fixes done"),
    ]
    undo = [head, UNDO_START.format(), *reversed([_undo(n, s) + "\n" for n, s in enumerate(steps, 1)]),
            TAIL.format(done="undo done")]  # fmt: skip
    texts = "".join(fix), "".join(undo)
    if not all(text.isascii() for text in texts):
        raise NotAscii(f"the scripts for {host} are not ASCII only")
    return texts

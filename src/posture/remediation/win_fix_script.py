"""The two PowerShell scripts of a Windows host-fix plan (src/posture/remediation/win_fix.py): the
fix and its undo, written here from fixed text. Every value from the plan reaches PowerShell as a
single-quoted string with its quotes doubled (registry data in base64). Each step first checks that
its target is still what the plan saw (a file's SHA-256, a value's data, a descriptor, a service's
start type) and is skipped and named otherwise. Nothing is deleted: a file moves into a folder only
SYSTEM and Administrators may open, with its descriptor recorded, and the undo puts it back.
"""

from __future__ import annotations

from typing import Any

from src.posture.remediation.guidance_windows import quoted

QUARANTINE = r"C:\ProgramData\CrowdSentinel\Quarantine"

HEAD = r"""# CrowdSentinel posture Windows host fixes (plan {plan}) for {host}: run as an administrator, once approved.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script:failed = $false
$Q = Join-Path {root} {plan_q}
function Report([int]$N, [string]$What, [string]$Text) {{ Write-Output "posture: $N $What $Text" }}
function Fail([int]$N, [string]$Text, $Err) {{ $script:failed = $true; Report $N failed "$Text ($($Err.Exception.Message))" }}
function Text([string]$B64) {{ [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($B64)) }}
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
        'DWord' {{ [int][uint32]$Data }}
        'QWord' {{ [long]$Data }}
        default {{ $Data }}
    }}
    $key.SetValue($N, $value, [Microsoft.Win32.RegistryValueKind]$Kind)
}}
function Make-Quarantine {{
    if (-not (Test-Path -LiteralPath $Q)) {{
        New-Item -ItemType Directory -Force -Path $Q | Out-Null
        & icacls.exe (Split-Path $Q) /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    }}
}}
"""

UNDO_HEAD = HEAD.replace("host fixes (plan", "undo of the host fixes (plan")

TAIL = """
if ($script:failed) { Write-Output 'posture: some fixes failed'; exit 1 }
Write-Output 'posture: host fixes done'
"""


def _q(value: Any) -> str:
    return quoted(str(value))


def _fix(n: int, s: dict[str, Any]) -> str:
    op = s["op"]
    if op == "quarantine":
        return (f"try {{ $p = {_q(s['path'])}; if ((Test-Path -LiteralPath $p -PathType Leaf) -and (Sha $p) -eq {_q(s['sha256'])}) "
                f"{{ Make-Quarantine; Add-Content -LiteralPath (Join-Path $Q 'manifest') -Value \"{n}|$p|$((Get-Acl -LiteralPath $p).Sddl)\"; "
                f"Move-Item -LiteralPath $p -Destination (Join-Path $Q '{n}'); Report {n} done $p }} "
                f"else {{ Report {n} skipped \"$p changed since the plan\" }} }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "sfc":
        return (f"try {{ $p = {_q(s['path'])}; if ((Sha $p) -eq {_q(s['sha256'])}) {{ Make-Quarantine; "
                f"Copy-Item -LiteralPath $p -Destination (Join-Path $Q '{n}'); & sfc.exe /scanfile=$p | Out-Null; "
                f"if ((Sha $p) -ne {_q(s['sha256'])} -and (Get-AuthenticodeSignature -LiteralPath $p).Status -eq 'Valid') "
                f"{{ Report {n} done $p }} else {{ $script:failed = $true; Report {n} failed \"$($p): System File Checker did not put Windows' copy back\" }} }} "
                f"else {{ Report {n} skipped \"$p changed since the plan\" }} }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "service_off":
        return (f"try {{ $n = {_q(s['name'])}; $k = \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\$n\"; "
                f"if ((Get-ItemProperty -LiteralPath $k -Name Start).Start -eq {int(s['start'])}) {{ "
                f"Set-ItemProperty -LiteralPath $k -Name Start -Value 4; & sc.exe stop $n | Out-Null; Report {n} done $n }} "
                f"else {{ Report {n} skipped \"$n changed since the plan\" }} }} catch {{ Fail {n} $n $_ }}")  # fmt: skip
    if op == "value_remove":
        return (f"try {{ $k = {_q(s['key'])}; $v = {_q(s['value'])}; if ((Value $k $v) -eq (Text {_q(s['data'])})) {{ "
                f"[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey((Hklm $k), $true).DeleteValue($v); Report {n} done \"$k\\$v\" }} "
                f"else {{ Report {n} skipped \"$k\\$v changed since the plan\" }} }} catch {{ Fail {n} \"$k\\$v\" $_ }}")  # fmt: skip
    if op == "value_set":
        return (f"try {{ $k = {_q(s['key'])}; $v = {_q(s['value'])}; if ((Value $k $v) -eq (Text {_q(s['data'])})) {{ "
                f"Put-Value $k $v {_q(s['kind'])} (Text {_q(s['new'])}); Report {n} done \"$k\\$v\" }} "
                f"else {{ Report {n} skipped \"$k\\$v changed since the plan\" }} }} catch {{ Fail {n} \"$k\\$v\" $_ }}")  # fmt: skip
    if op == "reg_set":  # a baseline setting: written only over the value the plan saw (or its absence)
        seen = f"(Text {_q(s['old_data'])})" if s["old_exists"] else "$null"
        return (f"try {{ $k = {_q(s['key'])}; $v = {_q(s['value'])}; if ((Value $k $v) -eq {seen}) {{ "
                f"Put-Value $k $v {_q(s['kind'])} (Text {_q(s['new'])}); Report {n} done \"$k\\$v\" }} "
                f"else {{ Report {n} skipped \"$k\\$v changed since the plan\" }} }} catch {{ Fail {n} \"$k\\$v\" $_ }}")  # fmt: skip
    if op == "task_off":
        return (f"try {{ Disable-ScheduledTask -TaskPath {_q(s['path'])} -TaskName {_q(s['name'])} | Out-Null; "
                f"Report {n} done {_q(s['path'] + s['name'])} }} catch {{ Fail {n} {_q(s['name'])} $_ }}")  # fmt: skip
    if op == "acl":
        what = "Get-Acl -LiteralPath $p" if s["kind"] == "file" else "Get-Acl -LiteralPath ('Registry::' + $p)"
        where = "$p" if s["kind"] == "file" else "('Registry::' + $p)"
        return (f"try {{ $p = {_q(s['path'])}; $a = {what}; if ($a.Sddl -eq {_q(s['sddl'])}) {{ "
                f"$a.SetSecurityDescriptorSddlForm({_q(s['new'])}, 'Access'); Set-Acl -LiteralPath {where} -AclObject $a; Report {n} done $p }} "
                f"else {{ Report {n} skipped \"$p changed since the plan\" }} }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "service_sd":
        return (f"try {{ $n = {_q(s['name'])}; if (((& sc.exe sdshow $n | Where-Object {{ $_ -match '^[DOGS]:' }}) -join '') -eq {_q(s['sddl'])}) {{ "
                f"& sc.exe sdset $n {_q(s['new'])} | Out-Null; if ($LASTEXITCODE -ne 0) {{ throw 'sc.exe sdset failed' }}; Report {n} done $n }} "
                f"else {{ Report {n} skipped \"$n changed since the plan\" }} }} catch {{ Fail {n} $n $_ }}")  # fmt: skip
    raise ValueError(f"unknown step {op!r}")


def _undo(n: int, s: dict[str, Any]) -> str:
    op = s["op"]
    if op in ("quarantine", "sfc"):
        back = ("Move-Item -LiteralPath (Join-Path $Q '{n}') -Destination $p" if op == "quarantine" else
                "& takeown.exe /f $p | Out-Null; & icacls.exe $p /grant '*S-1-5-32-544:F' | Out-Null; "
                "Copy-Item -LiteralPath (Join-Path $Q '{n}') -Destination $p -Force").format(n=n)  # fmt: skip
        return (f"try {{ $p = {_q(s['path'])}; if (Test-Path -LiteralPath (Join-Path $Q '{n}')) {{ {back}; "
                f"$a = Get-Acl -LiteralPath $p; $a.SetSecurityDescriptorSddlForm({_q(s['sddl'])}, 'Access'); Set-Acl -LiteralPath $p -AclObject $a; "
                f"Report {n} done $p }} else {{ Report {n} skipped \"nothing kept for $p\" }} }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "service_off":
        start = "; Start-Service -Name $n" if s.get("running") else ""
        return (f"try {{ $n = {_q(s['name'])}; Set-ItemProperty -LiteralPath \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\$n\" "
                f"-Name Start -Value {int(s['start'])}{start}; Report {n} done $n }} catch {{ Fail {n} $n $_ }}")  # fmt: skip
    if op in ("value_remove", "value_set"):
        return (f"try {{ $k = {_q(s['key'])}; $v = {_q(s['value'])}; Put-Value $k $v {_q(s['kind'])} (Text {_q(s['data'])}); "
                f"Report {n} done \"$k\\$v\" }} catch {{ Fail {n} \"$k\\$v\" $_ }}")  # fmt: skip
    if op == "reg_set":
        back = (f"Put-Value $k $v {_q(s['old_kind'])} (Text {_q(s['old_data'])})" if s["old_exists"] else
                "[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey((Hklm $k), $true).DeleteValue($v, $false)")  # fmt: skip
        return (f"try {{ $k = {_q(s['key'])}; $v = {_q(s['value'])}; {back}; Report {n} done \"$k\\$v\" }} "
                f"catch {{ Fail {n} \"$k\\$v\" $_ }}")  # fmt: skip
    if op == "task_off":
        if not s.get("enabled"):
            return f"Report {n} skipped 'it was disabled before the fix'"
        return (f"try {{ Enable-ScheduledTask -TaskPath {_q(s['path'])} -TaskName {_q(s['name'])} | Out-Null; "
                f"Report {n} done {_q(s['path'] + s['name'])} }} catch {{ Fail {n} {_q(s['name'])} $_ }}")  # fmt: skip
    if op == "acl":
        where = "$p" if s["kind"] == "file" else "('Registry::' + $p)"
        return (f"try {{ $p = {_q(s['path'])}; $a = Get-Acl -LiteralPath {where}; $a.SetSecurityDescriptorSddlForm({_q(s['sddl'])}, 'Access'); "
                f"Set-Acl -LiteralPath {where} -AclObject $a; Report {n} done $p }} catch {{ Fail {n} $p $_ }}")  # fmt: skip
    if op == "service_sd":
        return (f"try {{ $n = {_q(s['name'])}; & sc.exe sdset $n {_q(s['sddl'])} | Out-Null; Report {n} done $n }} "
                f"catch {{ Fail {n} $n $_ }}")  # fmt: skip
    raise ValueError(f"unknown step {op!r}")


def scripts(plan_id: str, host: str, steps: list[dict[str, Any]], root: str = QUARANTINE) -> tuple[str, str]:
    """(the fix script, the undo script), the undo in reverse order."""
    head = {"plan": plan_id, "host": host, "root": quoted(root), "plan_q": quoted(plan_id)}
    fix = [HEAD.format(**head), *(_fix(n, s) + "\n" for n, s in enumerate(steps, 1)), TAIL]
    undo = [UNDO_HEAD.format(**head), *reversed([_undo(n, s) + "\n" for n, s in enumerate(steps, 1)]), TAIL]
    return "".join(fix), "".join(undo)

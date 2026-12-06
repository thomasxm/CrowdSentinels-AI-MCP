#!/usr/bin/env bash
# PSScriptAnalyzer over the PowerShell the posture playbooks run, as CI does
# (.github/workflows/ci.yml). Needs `pwsh`; installs PSScriptAnalyzer on demand.
# CI pins 1.22.0 (needs pwsh >= 7.2.11); older pwsh falls back to 1.21.0.
# Exit 1 on any Error/Warning finding.
set -euo pipefail

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

uv run --no-project --with pyyaml python scripts/ci/extract_posture_powershell.py "$out"

# shellcheck disable=SC2016  # $PSVersionTable is PowerShell syntax, not a bash variable
pwsh_ver=$(pwsh -NoProfile -Command '$PSVersionTable.PSVersion.ToString()')
if [ "$(printf '%s\n7.2.11\n' "$pwsh_ver" | sort -V | head -1)" = "7.2.11" ]; then
    psa_ver="1.22.0"
else
    psa_ver="1.21.0"
fi

pwsh -NoProfile -Command "
    \$v = '$psa_ver'
    if (-not (Get-Module -ListAvailable PSScriptAnalyzer | Where-Object { \$_.Version -eq \$v })) {
        Install-Module PSScriptAnalyzer -RequiredVersion \$v -Force -Scope CurrentUser -AllowClobber | Out-Null
    }
    Import-Module PSScriptAnalyzer -RequiredVersion \$v -ErrorAction Stop
    \$found = @(Invoke-ScriptAnalyzer -Path '$out' -Severity Error,Warning)
    if (\$found.Count -gt 0) {
        \$found | Format-Table RuleName,Severity,ScriptName,Line,Message -AutoSize | Out-String -Width 220
        throw \"PSScriptAnalyzer: \$(\$found.Count) finding(s) in posture's PowerShell\"
    }
    \"PSScriptAnalyzer: no findings in \$(@(Get-ChildItem '$out').Count) scripts (PSScriptAnalyzer \$v on pwsh $pwsh_ver)\"
"

<#
    SPDX-License-Identifier: MIT

    Test-NemesIIS.ps1  —  CVE-2026-142748 (NemesIIS) patch-state validator
    ---------------------------------------------------------------------
    Read-only, local. Reports the patch state of on-disk System.Web.dll copies by
    comparing their FileVersion to Microsoft's fixed builds. A below-fixed assembly
    is unpatched; network exploitability also depends on IIS/ASP.NET reachability and
    path-handling configuration. No exploitation, no network traffic.

    Run on the IIS/ASP.NET host (or against a remote host via Invoke-Command).
    Requires no admin for the file checks (reading version info); HotFix check is best-effort.

    Fixed builds (System.Web.dll FileVersion) per branch, from the MSRC advisory:
        .NET 4.8.1  : 4.8.9366.0
        .NET 4.8    : 4.8.4813.0
        .NET 4.6.2 / 4.7 / 4.7.1 / 4.7.2 : 4.7.4152.0
        .NET 3.5 (CLR2 System.Web, v2.0.50727) : 2.0.50727.8990 / .9077 / .9192 (OS-dependent)
#>

[CmdletBinding()]
param()

function Get-Branch([version]$v) {
    if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 9000) { return '4.8.1' }
    if ($v.Major -eq 4 -and $v.Minor -eq 8)                        { return '4.8'   }
    if ($v.Major -eq 4 -and ($v.Minor -eq 7 -or $v.Minor -eq 6))   { return '4.7'   }
    if ($v.Major -eq 2)                                            { return '3.5'   }
    return 'unknown'
}

# Minimum FIXED version per 4.x branch. The CLR2/3.5 fixed build is OS-dependent,
# so it is deliberately reported as UNKNOWN rather than risking a false-safe result.
$Fixed = @{
    '4.8.1' = [version]'4.8.9366.0'
    '4.8'   = [version]'4.8.4813.0'
    '4.7'   = [version]'4.7.4152.0'
}

# Candidate on-disk copies of System.Web.dll (the vulnerable component).
$paths = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\System.Web.dll"
    "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"
    "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\System.Web.dll"
) + @(
    Get-ChildItem "$env:WINDIR\Microsoft.NET\assembly\GAC_*\System.Web\*\System.Web.dll" -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty FullName
) | Select-Object -Unique

$results = foreach ($p in $paths) {
    if (-not (Test-Path $p)) { continue }
    $raw = (Get-Item $p).VersionInfo.FileVersion
    if ($raw -notmatch '^\s*(\d+\.\d+\.\d+\.\d+)') { continue }
    $v      = [version]$Matches[1]
    $branch = Get-Branch $v
    $fix    = $Fixed[$branch]
    $status = if ($null -eq $fix) { 'UNKNOWN' } elseif ($v -lt $fix) { 'UNPATCHED' } else { 'PATCHED' }
    [pscustomobject]@{
        Path        = $p
        FileVersion = $v
        Branch      = $branch
        FixedBuild  = $fix
        Status      = $status
    }
}

if (-not $results) {
    Write-Host "No System.Web.dll found — classic ASP.NET (.NET Framework) does not appear to be installed." -ForegroundColor Yellow
    Write-Host "VERDICT: INDETERMINATE — no candidate assembly was readable." -ForegroundColor Yellow
    exit 3
}

$results | Sort-Object Status, Path | Format-Table -AutoSize

# .NET 4.x release (context only)
try {
    $rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release
    Write-Host ("NDP v4 Full Release key: {0}" -f $rel)
} catch { }

# Relevant December 2026 KBs (best effort; KB varies by OS/branch)
$kbs = 'KB5134786','KB5137290','KB5137289','KB5137288','KB5137287','KB5137285',
       'KB5137282','KB5137284','KB5137295','KB5137297','KB5137299','KB5138063'
$hot = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $kbs -contains $_.HotFixID }
if ($hot) { Write-Host "Relevant NemesIIS KB(s) installed:" ($hot.HotFixID -join ', ') -ForegroundColor Green }

# Overall verdict
$unpatched = @($results | Where-Object Status -eq 'UNPATCHED')
$unknown = @($results | Where-Object Status -eq 'UNKNOWN')
Write-Host ""
if ($unpatched) {
    Write-Host "VERDICT: UNPATCHED System.Web.dll for CVE-2026-142748." -ForegroundColor Red
    Write-Host ("  {0} System.Web.dll copy/copies below the fixed build. Apply the Dec 2026 .NET Framework update." -f $unpatched.Count)
    Write-Host "  This is patch-state evidence; validate IIS/ASP.NET exposure separately."
    exit 2
} elseif ($unknown.Count -gt 0) {
    Write-Host "VERDICT: INDETERMINATE for one or more copies (notably 3.5/CLR2) — confirm against the per-OS KB." -ForegroundColor Yellow
    exit 3
} else {
    Write-Host "VERDICT: PATCHED — all System.Web.dll copies meet or exceed the fixed build." -ForegroundColor Green
    exit 0
}

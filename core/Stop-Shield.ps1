# =====================================================================
# Security Sentinel Ultra v8.0 - Stop Shield (Authenticated & Elevated)
# Enforces Administrator Elevation, Clamped Pause (1-60 min), EventLog,
# Auto-Resume & Self-Termination via Token (Zero Force-Kill!)
# =====================================================================
param(
    [ValidateRange(1, 60)]
    [int]$PauseMinutes = 15,
    [ValidateSet("Pause", "Thaw", "RestoreQuarantine", "AllowHash", "RemoveHash")]
    [string]$Action = "Pause",
    [int]$TargetPid = 0,
    [string]$TargetSha256 = "",
    [string]$TargetLabel = "",
    [string]$QuarantinedPath = "",
    [switch]$NoElevate,
    [switch]$Confirmed
)
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security

$RegInstallDir = $null
foreach ($rp in @("HKLM:\SOFTWARE\SecuritySentinel\PublicHashes", "HKLM:\SOFTWARE\SecuritySentinel\IntegrityAnchor")) {
    if (Test-Path $rp) {
        $d = (Get-ItemProperty -Path $rp -Name "InstallDir" -ErrorAction SilentlyContinue).InstallDir
        if ($d -and (Test-Path (Join-Path $d "SentinelWatchdog.ps1"))) { $RegInstallDir = $d; break }
    }
}

$ProgDir       = "$env:ProgramFiles\SecuritySentinel"
$StateDir      = Join-Path $env:LOCALAPPDATA "SecuritySentinel"
$SentinelDir   = if ($RegInstallDir) {
    $RegInstallDir
} elseif (Test-Path (Join-Path $ProgDir "SentinelWatchdog.ps1")) {
    $ProgDir
} elseif ($PSScriptRoot -and (Test-Path (Join-Path $PSScriptRoot "SentinelWatchdog.ps1"))) {
    $PSScriptRoot
} else {
    $StateDir
}

$PidFile       = Join-Path $StateDir "sentinel.pid"
$GuardianPidF  = Join-Path $StateDir "guardian.pid"
$StopTokenFile = Join-Path $StateDir "graceful_stop.token"
$AdminActFile  = Join-Path $StateDir "admin_action.token"
$AllowedSecF   = Join-Path $StateDir "allowed_hashes.sec"
$QuarDir       = Join-Path $StateDir "quarantine"
$QuarManifest  = Join-Path $QuarDir "quarantine_manifest.json"
$PauseFile     = Join-Path $StateDir "paused_until.txt"
$StartScript   = Join-Path $SentinelDir "Start-Shield.ps1"

# 1. Enforce Administrator Elevation (A1)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    if ($NoElevate) {
        Write-Host "[DENIED] Elevation required: Stopping Security Sentinel Shield requires Administrator privileges." -ForegroundColor Red
        exit 1
    }
    Write-Host "[UAC] Administrator privileges are required for Security Sentinel action ($Action)..." -ForegroundColor Yellow
    try {
        $argStr = "-NoProfile -File `"$PSCommandPath`" -PauseMinutes $PauseMinutes -Action $Action"
        if ($TargetPid -gt 0) { $argStr += " -TargetPid $TargetPid" }
        if ($TargetSha256)    { $argStr += " -TargetSha256 `"$TargetSha256`"" }
        if ($TargetLabel)     { $argStr += " -TargetLabel `"$TargetLabel`"" }
        if ($QuarantinedPath) { $argStr += " -QuarantinedPath `"$QuarantinedPath`"" }
        # Security: Never forward -Confirmed for AllowHash, RemoveHash, RestoreQuarantine, or Thaw!
        if ($Confirmed -and ($Action -eq "Pause")) { $argStr += " -Confirmed" }
        $elevProc = Start-Process -FilePath "powershell.exe" -ArgumentList $argStr -Verb RunAs -Wait -PassThru -ErrorAction Stop
        exit $elevProc.ExitCode
    } catch {
        Write-Host "[DENIED] UAC elevation was declined or cancelled." -ForegroundColor Red
        exit 1
    }
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   SECURITY SENTINEL ULTRA v8.0 - ADMIN SECURITY ACTION   " -ForegroundColor Yellow
Write-Host "==========================================================" -ForegroundColor Cyan

function Confirm-ElevatedSensitiveAction {
    param(
        [string]$ActionTitle,
        [hashtable]$Details
    )
    Write-Host "`n[SECURITY VERIFICATION] Review details carefully before authorizing:" -ForegroundColor Yellow
    Write-Host "  Action : $ActionTitle" -ForegroundColor Cyan
    foreach ($k in $Details.Keys) {
        Write-Host ("  {0,-12}: {1}" -f $k, $Details[$k]) -ForegroundColor White
    }
    Write-Host ""
    $ans = Read-Host "Type 'YES' (exact uppercase) to authorize this action"
    if ($ans -cne "YES") {
        Write-Host "[ABORTED] Operation cancelled by Administrator." -ForegroundColor Yellow
        exit 1
    }
}

# 2. Require Explicit Confirmation (AllowHash, RemoveHash, RestoreQuarantine & Thaw ALWAYS prompt interactively ignoring -Confirmed!)
if ($Action -eq "Pause" -and (-not $Confirmed)) {
    $ans = Read-Host "Confirm pausing Security Sentinel Shield for $PauseMinutes minutes? Type 'YES' to confirm"
    if ($ans -cne "YES") {
        Write-Host "[ABORTED] Operation cancelled by user." -ForegroundColor Yellow
        exit 1
    }
}

# 3. Retrieve Secret via Unified Fail-Closed Loader (Never falls back to vault.sec when HKLM IntegrityAnchor exists!)
function Get-SentinelSecret {
    Remove-Item -Path "HKCU:\Software\SecuritySentinel" -Recurse -Force -ErrorAction SilentlyContinue
    $regPath = "HKLM:\SOFTWARE\SecuritySentinel\IntegrityAnchor"
    if (Test-Path $regPath) {
        try {
            $b64 = (Get-ItemProperty -Path $regPath -Name "InstallSecret" -ErrorAction Stop).InstallSecret
            if ($b64) {
                $bytes = [Convert]::FromBase64String($b64)
                if ($bytes -and $bytes.Length -ge 16) { return $bytes }
            }
        } catch {}
        return $null
    }
    $vaultFile = Join-Path $StateDir "vault.sec"
    if (Test-Path $vaultFile) {
        try {
            $encB64 = (Get-Content $vaultFile -Raw -Encoding UTF8 -ErrorAction Stop).Trim()
            $encBytes = [Convert]::FromBase64String($encB64)
            $decBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($encBytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
            if ($decBytes -and $decBytes.Length -ge 16) { return $decBytes }
        } catch {}
    }
    return $null
}

$entropy = Get-SentinelSecret
if (-not $entropy) {
    Write-Host "[FAIL] Integrity Anchor secret unavailable. Cannot issue authenticated stop token." -ForegroundColor Red
    exit 1
}

function Write-AdminAuditEvent([int]$EventId, [string]$Msg) {
    try {
        $evSource = if ([System.Diagnostics.EventLog]::SourceExists("SecuritySentinel")) { "SecuritySentinel" } else { "Windows PowerShell" }
        $actualId = if ($evSource -eq "SecuritySentinel") { $EventId } else { 800 }
        Write-EventLog -LogName Application -Source $evSource -EventId $actualId -EntryType Warning -Message $Msg -ErrorAction SilentlyContinue
    } catch {}
}

function Remove-FirewallContainmentRule([string]$FilePath = "", [string]$Sha256 = "") {
    try {
        $h = if ($Sha256 -and $Sha256.Length -ge 12) {
            $Sha256
        } elseif ($FilePath -and (Test-Path $FilePath -PathType Leaf)) {
            (Get-FileHash -Path $FilePath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        } else { "" }
        if ($h -and $h.Length -ge 12) {
            Remove-NetFirewallRule -DisplayName "SecuritySentinel_Block_$($h.Substring(0, 12).ToUpper())" -ErrorAction SilentlyContinue
            Remove-NetFirewallRule -DisplayName "SecuritySentinel_Block_$($h.Substring(0, 12).ToLower())" -ErrorAction SilentlyContinue
        }
    } catch {}
}

function Add-SealedAllowedHash([string]$Sha256) {
    if (-not $Sha256 -or ($Sha256.Trim() -notmatch '^[0-9a-fA-F]{64}$')) { return $false }
    $norm = $Sha256.Trim().ToLower()
    $all = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if (Test-Path $AllowedSecF -PathType Leaf) {
        try {
            $rawEnc = [Convert]::FromBase64String((Get-Content $AllowedSecF -Raw -Encoding UTF8).Trim())
            $decStr = [System.Text.Encoding]::UTF8.GetString([System.Security.Cryptography.ProtectedData]::Unprotect($rawEnc, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser))
            ($decStr -split '[,;\r\n\s]+') | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' } | ForEach-Object { [void]$all.Add($_.ToLower()) }
        } catch {}
    }
    $pubReg = "HKLM:\SOFTWARE\SecuritySentinel\PublicHashes"
    if (Test-Path $pubReg) {
        try {
            $curReg = (Get-ItemProperty -Path $pubReg -Name "AllowedHashes" -ErrorAction SilentlyContinue).AllowedHashes
            if ($curReg) {
                ($curReg -split '[,;\r\n\s]+') | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' } | ForEach-Object { [void]$all.Add($_.ToLower()) }
            }
            [void]$all.Add($norm)
            Set-ItemProperty -Path $pubReg -Name "AllowedHashes" -Value ($all -join ",") -Force
        } catch {}
    }
    [void]$all.Add($norm)
    $encBytes = [System.Security.Cryptography.ProtectedData]::Protect([System.Text.Encoding]::UTF8.GetBytes(($all -join "`n")), $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    [System.IO.File]::WriteAllText($AllowedSecF, [Convert]::ToBase64String($encBytes), [System.Text.Encoding]::UTF8)
    return $true
}

function Remove-SealedAllowedHash([string]$Sha256) {
    if (-not $Sha256 -or ($Sha256.Trim() -notmatch '^[0-9a-fA-F]{64}$')) { return $false }
    $norm = $Sha256.Trim().ToLower()
    $all = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if (Test-Path $AllowedSecF -PathType Leaf) {
        try {
            $rawEnc = [Convert]::FromBase64String((Get-Content $AllowedSecF -Raw -Encoding UTF8).Trim())
            $decStr = [System.Text.Encoding]::UTF8.GetString([System.Security.Cryptography.ProtectedData]::Unprotect($rawEnc, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser))
            ($decStr -split '[,;\r\n\s]+') | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' } | ForEach-Object { [void]$all.Add($_.ToLower()) }
        } catch {}
    }
    $pubReg = "HKLM:\SOFTWARE\SecuritySentinel\PublicHashes"
    if (Test-Path $pubReg) {
        try {
            $curReg = (Get-ItemProperty -Path $pubReg -Name "AllowedHashes" -ErrorAction SilentlyContinue).AllowedHashes
            if ($curReg) {
                ($curReg -split '[,;\r\n\s]+') | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' } | ForEach-Object { [void]$all.Add($_.ToLower()) }
            }
        } catch {}
    }
    $wasPresent = $all.Remove($norm)
    if (Test-Path $pubReg) {
        try {
            Set-ItemProperty -Path $pubReg -Name "AllowedHashes" -Value ($all -join ",") -Force
        } catch {}
    }
    if ($all.Count -eq 0) {
        Remove-Item -Path $AllowedSecF -Force -ErrorAction SilentlyContinue
    } else {
        $encBytes = [System.Security.Cryptography.ProtectedData]::Protect([System.Text.Encoding]::UTF8.GetBytes(($all -join "`n")), $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        [System.IO.File]::WriteAllText($AllowedSecF, [Convert]::ToBase64String($encBytes), [System.Text.Encoding]::UTF8)
    }
    return $wasPresent
}

function Test-SafeRestoreDestination([string]$TargetPath) {
    if ([string]::IsNullOrWhiteSpace($TargetPath)) { return $false }
    if ($TargetPath -match '^\\\\') { return $false }
    if ($TargetPath -notmatch '^[a-zA-Z]:\\') { return $false }
    if (Test-Path -LiteralPath $TargetPath) { return $false }
    try {
        $fullPath = [System.IO.Path]::GetFullPath($TargetPath)
        $root = [System.IO.Path]::GetPathRoot($fullPath)
        if ([string]::IsNullOrWhiteSpace($root) -or (-not (Test-Path -LiteralPath $root))) { return $false }
        $rel = $fullPath.Substring($root.Length)
        $segments = @($rel.Split('\') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($segments.Count -lt 1) { return $false }
        $curr = $root.TrimEnd('\')
        for ($i = 0; $i -lt ($segments.Count - 1); $i++) {
            $curr = "$curr\$($segments[$i])"
            if (Test-Path -LiteralPath $curr) {
                $itemInfo = Get-Item -LiteralPath $curr -Force -ErrorAction Stop
                if ($itemInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                    return $false
                }
            }
        }
        return $true
    } catch {
        return $false
    }
}

# Handle Elevated Authenticated Admin Sub-Actions (Thaw, RestoreQuarantine, AllowHash, RemoveHash)
# Always display verified details and require interactive 'YES' regardless of -Confirmed!
if ($Action -eq "Thaw") {
    if ($TargetPid -le 0) { Write-Host "[FAIL] Valid TargetPid required for Thaw." -ForegroundColor Red; exit 1 }
    $liveProc = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
    $livePath = if ($liveProc) { try { $liveProc.Path } catch { "(inaccessible)" } } else { "(process not found)" }
    $liveName = if ($liveProc) { $liveProc.ProcessName } else { "(unknown)" }
    $liveHash = if ($livePath -and (Test-Path -LiteralPath $livePath -PathType Leaf)) {
        (Get-FileHash -LiteralPath $livePath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    } else { "(unavailable)" }
    Confirm-ElevatedSensitiveAction -ActionTitle "THAW (Resume Frozen Process)" -Details ([ordered]@{
        "Target PID"   = "$TargetPid"
        "Process Name" = $liveName
        "Binary Path"  = $livePath
        "SHA-256"      = if ($TargetSha256) { $TargetSha256 } else { $liveHash }
    })

    Write-AdminAuditEvent -EventId 4007 -Msg "[SecuritySentinel][THAW][EventID:4007] Administrator ($env:USERNAME) issued authenticated THAW for PID $TargetPid ($liveName | $livePath)."
    $payload = "THAW|$TargetPid|$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
    $enc = [System.Security.Cryptography.ProtectedData]::Protect([System.Text.Encoding]::UTF8.GetBytes($payload), $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    [System.IO.File]::WriteAllText($AdminActFile, [Convert]::ToBase64String($enc), [System.Text.Encoding]::UTF8)

    # Also resume directly via NtResumeProcess in case Watchdog is offline, and clear firewall containment
    try {
        if (-not ("SentinelStopNative.ResumeHelper" -as [type])) {
            Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
namespace SentinelStopNative {
    public static class ResumeHelper {
        [DllImport("ntdll.dll")] private static extern int NtResumeProcess(IntPtr h);
        [DllImport("kernel32.dll")] private static extern IntPtr OpenProcess(uint a, bool i, int pid);
        [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr h);
        public static bool Resume(int pid) {
            IntPtr h = OpenProcess(0x0800, false, pid);
            if (h == IntPtr.Zero) return false;
            try { return NtResumeProcess(h) == 0; } finally { CloseHandle(h); }
        }
    }
}
"@ -ErrorAction SilentlyContinue
        }
        [void][SentinelStopNative.ResumeHelper]::Resume($TargetPid)
    } catch {}
    $tp = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
    if ($tp -and $tp.Path) { Remove-FirewallContainmentRule -FilePath $tp.Path }
    Remove-Item (Join-Path $StateDir "last_frozen.pid") -Force -ErrorAction SilentlyContinue
    if ($TargetSha256) { [void](Add-SealedAllowedHash -Sha256 $TargetSha256) }
    Write-Host "[OK] Authenticated THAW completed for PID $TargetPid." -ForegroundColor Green
    exit 0
}

if ($Action -eq "RestoreQuarantine") {
    if (-not (Test-Path $QuarManifest -PathType Leaf)) {
        Write-Host "[FAIL] Quarantine manifest not found." -ForegroundColor Red
        exit 1
    }
    $mItems = @(Get-Content $QuarManifest -Raw -Encoding UTF8 | ConvertFrom-Json)
    if ($mItems.Count -eq 0) {
        Write-Host "[INFO] Quarantine manifest is empty." -ForegroundColor Yellow
        exit 1
    }
    $targetIdx = -1
    if ([string]::IsNullOrWhiteSpace($QuarantinedPath)) {
        $targetIdx = $mItems.Count - 1
    } else {
        for ($i = $mItems.Count - 1; $i -ge 0; $i--) {
            if ($mItems[$i].QuarantinedPath -eq $QuarantinedPath) { $targetIdx = $i; break }
        }
    }
    if ($targetIdx -lt 0) { Write-Host "[FAIL] Requested quarantined file not found in manifest." -ForegroundColor Red; exit 1 }
    $item = $mItems[$targetIdx]
    if (-not (Test-Path $item.QuarantinedPath -PathType Leaf)) { Write-Host "[FAIL] Quarantined file missing on disk." -ForegroundColor Red; exit 1 }
    if ($item.OriginalPath -match '^\\\\') { Write-Host "[TAMPER-BLOCKED] Refusing to restore to UNC path." -ForegroundColor Red; exit 1 }

    $qInfo = Get-Item -LiteralPath $item.QuarantinedPath -Force
    if ($qInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        Write-Host "[TAMPER-BLOCKED] Quarantined item is a ReparsePoint!" -ForegroundColor Red; exit 1
    }
    $actualSha = (Get-FileHash -LiteralPath $item.QuarantinedPath -Algorithm SHA256).Hash
    if ($item.SHA256 -and ($item.SHA256 -ne "N/A")) {
        if (-not $actualSha -or ($actualSha.ToLower() -ne $item.SHA256.ToLower())) {
            Write-Host "[TAMPER-BLOCKED] SHA-256 mismatch on quarantined item!" -ForegroundColor Red; exit 1
        }
    }

    # Check ALL path levels for ReparsePoint/Junction AND reject overwriting existing file BEFORE creating any directory!
    if (-not (Test-SafeRestoreDestination -TargetPath $item.OriginalPath)) {
        Write-Host "[TAMPER-BLOCKED] Unsafe restore destination (ReparsePoint/Junction in path hierarchy or destination already exists): $($item.OriginalPath)" -ForegroundColor Red
        exit 1
    }

    Confirm-ElevatedSensitiveAction -ActionTitle "RESTORE QUARANTINED FILE (+ Whitelist SHA-256)" -Details ([ordered]@{
        "File Name"   = $item.FileName
        "Quarantined" = $item.QuarantinedPath
        "Destination" = $item.OriginalPath
        "SHA-256"     = $actualSha
    })

    $parentDir = Split-Path $item.OriginalPath -Parent
    if ($parentDir -and (-not (Test-Path -LiteralPath $parentDir))) {
        New-Item -ItemType Directory -Path $parentDir -Force -ErrorAction Stop | Out-Null
        if (-not (Test-SafeRestoreDestination -TargetPath $item.OriginalPath)) {
            Write-Host "[TAMPER-BLOCKED] Post-mkdir ReparsePoint verification failed for $($item.OriginalPath)" -ForegroundColor Red
            exit 1
        }
    }

    Write-AdminAuditEvent -EventId 4008 -Msg "[SecuritySentinel][RESTORE][EventID:4008] Administrator ($env:USERNAME) restored quarantined file '$($item.FileName)' to '$($item.OriginalPath)' (SHA256: $actualSha)."
    [System.IO.File]::Move($item.QuarantinedPath, $item.OriginalPath)
    Remove-FirewallContainmentRule -FilePath $item.OriginalPath -Sha256 $item.SHA256
    if ($item.SHA256 -and $item.SHA256 -match '^[0-9a-fA-F]{64}$') {
        [void](Add-SealedAllowedHash -Sha256 $item.SHA256)
    }
    if (Test-Path "$($item.QuarantinedPath).meta.txt") {
        Remove-Item "$($item.QuarantinedPath).meta.txt" -Force -ErrorAction SilentlyContinue
    }
    $remaining = @()
    for ($j = 0; $j -lt $mItems.Count; $j++) {
        if ($j -ne $targetIdx) { $remaining += $mItems[$j] }
    }
    [System.IO.File]::WriteAllText($QuarManifest, ($remaining | ConvertTo-Json -Depth 4), [System.Text.Encoding]::UTF8)
    Write-Host "[OK] Restored '$($item.FileName)' to '$($item.OriginalPath)' and whitelisted SHA-256." -ForegroundColor Green
    exit 0
}

if ($Action -eq "AllowHash") {
    if (-not $TargetSha256 -or ($TargetSha256.Trim() -notmatch '^[0-9a-fA-F]{64}$')) {
        Write-Host "[FAIL] Invalid SHA-256 hash provided." -ForegroundColor Red
        exit 1
    }
    $normSha = $TargetSha256.Trim().ToLower()
    $fileDisplay = if ($TargetLabel) { $TargetLabel } else { "(Not specified - manual SHA-256 entry)" }
    $fileLeaf    = if ($TargetLabel) { Split-Path $TargetLabel -Leaf } else { "(Unknown)" }
    if ($TargetLabel -and (Test-Path -LiteralPath $TargetLabel -PathType Leaf)) {
        $diskHash = (Get-FileHash -LiteralPath $TargetLabel -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        if ($diskHash -and ($diskHash.ToLower() -ne $normSha)) {
            Write-Host "[TAMPER-BLOCKED] Supplied TargetSha256 does NOT match on-disk file '$TargetLabel'!" -ForegroundColor Red
            exit 1
        }
    }
    Confirm-ElevatedSensitiveAction -ActionTitle "WHITELIST FILE BY SHA-256 (Permanent Exclusion)" -Details ([ordered]@{
        "File Name" = $fileLeaf
        "File Path" = $fileDisplay
        "SHA-256"   = $normSha
    })
    if (-not (Add-SealedAllowedHash -Sha256 $normSha)) {
        Write-Host "[FAIL] Unable to seal SHA-256 whitelist." -ForegroundColor Red
        exit 1
    }
    Write-AdminAuditEvent -EventId 4009 -Msg "[SecuritySentinel][ALLOW-HASH][EventID:4009] Administrator ($env:USERNAME) whitelisted SHA-256: $normSha ($fileDisplay)."
    Write-Host "[OK] Whitelisted SHA-256: $normSha" -ForegroundColor Green
    exit 0
}

if ($Action -eq "RemoveHash") {
    if (-not $TargetSha256 -or ($TargetSha256.Trim() -notmatch '^[0-9a-fA-F]{64}$')) {
        Write-Host "[FAIL] Invalid SHA-256 hash provided." -ForegroundColor Red
        exit 1
    }
    $normSha = $TargetSha256.Trim().ToLower()
    Confirm-ElevatedSensitiveAction -ActionTitle "REMOVE SHA-256 FROM WHITELIST" -Details ([ordered]@{
        "SHA-256" = $normSha
    })
    $removed = Remove-SealedAllowedHash -Sha256 $normSha
    Write-AdminAuditEvent -EventId 4010 -Msg "[SecuritySentinel][REMOVE-HASH][EventID:4010] Administrator ($env:USERNAME) removed SHA-256 from whitelist: $normSha (Existed=$removed)."
    Write-Host "[OK] Removed SHA-256 from whitelist: $normSha" -ForegroundColor Green
    exit 0
}

# 4. Identify Active Watchdog PID
$wdPid = "0"
if (Test-Path $PidFile) {
    $rawPid = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
    if ($rawPid -and ($rawPid.Trim() -match '^\d+$')) {
        $wdPid = $rawPid.Trim()
    }
}

if ($wdPid -eq "0") {
    Write-Host "[INFO] Security Sentinel Shield is already stopped." -ForegroundColor Yellow
    exit 0
}

# 5. Write Windows Event Log Entry & Schedule Auto-Resume (A1)
$resumeAt = (Get-Date).AddMinutes($PauseMinutes)
$resumeUnix = ([DateTimeOffset]$resumeAt).ToUnixTimeSeconds()
try {
    [System.IO.File]::WriteAllText($PauseFile, "$resumeUnix", [System.Text.Encoding]::UTF8)
} catch {}

try {
    $evSource = if ([System.Diagnostics.EventLog]::SourceExists("SecuritySentinel")) { "SecuritySentinel" } else { "Windows PowerShell" }
    $evId     = if ($evSource -eq "SecuritySentinel") { 4006 } else { 800 }
    Write-EventLog -LogName Application -Source $evSource -EventId $evId -EntryType Warning -Message "[SecuritySentinel][PAUSE][EventID:4006] Shield paused by Administrator ($env:USERNAME) for $PauseMinutes minutes (Watchdog PID: $wdPid). Scheduled auto-resume at $($resumeAt.ToString('yyyy-MM-dd HH:mm:ss'))." -ErrorAction SilentlyContinue
} catch {}

if (Test-Path $StartScript -PathType Leaf) {
    try {
        # Security (EoP Defense): Register RunLevel Highest ONLY if Start-Shield.ps1 resides under Program Files or HKLM-verified InstallDir (never user-writable AppData/Temp) AND passes SHA-256 check!
        $startFull = [System.IO.Path]::GetFullPath($StartScript)
        $startInfo = Get-Item -LiteralPath $startFull -Force -ErrorAction Stop
        $isReparse = [bool]($startInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
        $isInProtectedDir = ($startFull.StartsWith("$env:ProgramFiles\", [System.StringComparison]::OrdinalIgnoreCase)) -or
                            ($RegInstallDir -and $startFull.StartsWith(($RegInstallDir.TrimEnd('\') + '\'), [System.StringComparison]::OrdinalIgnoreCase) -and
                             (-not $startFull.StartsWith(($env:USERPROFILE.TrimEnd('\') + '\'), [System.StringComparison]::OrdinalIgnoreCase)))

        $hashVerified = $false
        $pubRegPath = "HKLM:\SOFTWARE\SecuritySentinel\PublicHashes"
        if (Test-Path $pubRegPath) {
            $expectedStartHash = (Get-ItemProperty -Path $pubRegPath -Name "Start-Shield.ps1" -ErrorAction SilentlyContinue)."Start-Shield.ps1"
            if ($expectedStartHash) {
                $actualStartHash = (Get-FileHash -LiteralPath $startFull -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                if ($actualStartHash -and ($actualStartHash.ToUpper() -eq "$expectedStartHash".Trim().ToUpper())) {
                    $hashVerified = $true
                }
            }
        }

        $resumeAction   = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -File `"$startFull`" -Quiet"
        $resumeTrigger  = New-ScheduledTaskTrigger -Once -At $resumeAt
        $resumeSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        Unregister-ScheduledTask -TaskName "SecuritySentinelAutoResume" -Confirm:$false -ErrorAction SilentlyContinue
        $curPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        if ($curPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and $isInProtectedDir -and $hashVerified -and (-not $isReparse)) {
            $resumePrincipal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
            Register-ScheduledTask -TaskName "SecuritySentinelAutoResume" -Action $resumeAction -Trigger $resumeTrigger -Settings $resumeSettings -Principal $resumePrincipal -Description "Auto-resume Security Sentinel Ultra Shield after pause" -ErrorAction SilentlyContinue | Out-Null
        } elseif (-not $isReparse) {
            $resumePrincipal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
            Register-ScheduledTask -TaskName "SecuritySentinelAutoResume" -Action $resumeAction -Trigger $resumeTrigger -Settings $resumeSettings -Principal $resumePrincipal -Description "Auto-resume Security Sentinel Ultra Shield after pause (Limited)" -ErrorAction SilentlyContinue | Out-Null
            if (-not $isInProtectedDir) {
                Write-Host "[WARN] Skipped RunLevel Highest on SecuritySentinelAutoResume because Start-Shield.ps1 is not in a protected Program Files / InstallDir path." -ForegroundColor Yellow
            }
        }
    } catch {}
}

# 6. Issue CSPRNG Authenticated Stop Token & Signal Named Event (Watchdog & Guardian self-terminate)
try {
    $payload = "STOP|$wdPid|$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
    $bytes   = [System.Text.Encoding]::UTF8.GetBytes($payload)
    $enc     = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    [System.IO.File]::WriteAllText($StopTokenFile, [Convert]::ToBase64String($enc), [System.Text.Encoding]::UTF8)
    Write-Host "[TOKEN] Authenticated Stop-Token issued for Watchdog PID $wdPid." -ForegroundColor Cyan

    try {
        $ev = [System.Threading.EventWaitHandle]::OpenExisting("Local\SecuritySentinelStopSignal")
        [void]$ev.Set()
        $ev.Close()
    } catch {}
} catch {
    Write-Host "[FAIL] Failed to generate stop token: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# 7. Wait for Watchdog & Guardian to verify token and exit gracefully (Zero force-kill fallback!)
$stoppedCleanly = $false
$wdPidInt = [int]$wdPid

for ($w = 0; $w -lt 16; $w++) {
    Start-Sleep -Milliseconds 400
    $wProc = Get-Process -Id ([int]$wdPidInt) -ErrorAction SilentlyContinue
    $gAlive = $false
    if (Test-Path $GuardianPidF) {
        $gRaw = (Get-Content $GuardianPidF -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($gRaw -and ($gRaw.Trim() -match '^\d+$')) {
            $gProc = Get-Process -Id ([int]$gRaw.Trim()) -ErrorAction SilentlyContinue
            if ($gProc) { $gAlive = $true }
        }
    }
    if (-not $wProc -and -not $gAlive) {
        $stoppedCleanly = $true
        break
    }
}

if (Test-Path $StopTokenFile) { Remove-Item $StopTokenFile -Force -ErrorAction SilentlyContinue }

if ($stoppedCleanly) {
    Write-Host "`n>>> SECURITY SENTINEL SHIELD PAUSED FOR $PauseMinutes MINUTES <<<" -ForegroundColor Yellow
    Write-Host "Auto-resume scheduled at: $($resumeAt.ToString('HH:mm:ss'))" -ForegroundColor Green
    exit 0
} else {
    Write-Host "`n[FAIL] Watchdog (PID: $wdPid) did not acknowledge stop token within timeout." -ForegroundColor Red
    exit 1
}

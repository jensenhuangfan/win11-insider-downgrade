<#
.SYNOPSIS
    Step 1: Unenroll local Windows Insider / OfflineInsiderEnroll configuration and check BitLocker.
.DESCRIPTION
    Clears WindowsSelfHost, SLS\Programs\Ring*, PreviewBuilds policies, and BCD flightsigning.
    Optionally cleans C:\Windows.old via cleanmgr if -CleanWindowsOld is specified.
    A reboot is required afterward so the kernel drops flight signing before running Windows Setup.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$CleanWindowsOld,
    [switch]$SuspendBitLocker
)

$ErrorActionPreference = 'Continue'

Write-Host "[1/4] Checking BitLocker status across fixed volumes..." -ForegroundColor Cyan
Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' } | ForEach-Object {
    $dl = $_.DriveLetter
    $status = & manage-bde -status "${dl}:" 2>&1
    $protLine = ($status | Select-String 'Protection Status' | Select-Object -First 1).ToString().Trim()
    Write-Host "  Drive ${dl}: $protLine"
    if ($dl -eq 'C' -and $protLine -match 'Protection On') {
        if ($SuspendBitLocker) {
            Write-Host "  Suspending BitLocker on C: for 3 reboots..." -ForegroundColor Yellow
            & manage-bde -protectors -disable C: -RebootCount 3
        } else {
            Write-Warning "BitLocker is ON for C:. Back up your recovery key or re-run with -SuspendBitLocker before running Windows Setup."
        }
    }
}

Write-Host "`n[2/4] Clearing Windows Insider / OfflineInsiderEnroll configuration..." -ForegroundColor Cyan
$regDeletes = @(
    'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\FIDs',
    'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\OneSettings',
    'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\Account',
    'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\Applicability',
    'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\Cache',
    'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\ClientState',
    'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\UI',
    'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\Restricted',
    'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\ToastNotification',
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\SLS\Programs\WUMUDCat',
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\SLS\Programs\RingExternal',
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\SLS\Programs\RingPreview',
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\SLS\Programs\RingInsiderSlow',
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\SLS\Programs\RingInsiderFast'
)
foreach ($key in $regDeletes) {
    & reg.exe delete $key /f 2>&1 | Out-Null
}

$regValueDeletes = @(
    @('HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings', 'FlightSettingsMaxPauseDays'),
    @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection', 'AllowTelemetry'),
    @('HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'AllowTelemetry'),
    @('HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'AllowTelemetry_PolicyManager'),
    @('HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'DisableOneSettingsDownloads'),
    @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PreviewBuilds', 'AllowBuildPreview'),
    @('HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'BranchReadinessLevel'),
    @('HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'ManagePreviewBuilds'),
    @('HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'ManagePreviewBuildsPolicyValue'),
    @('HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'TargetReleaseVersion'),
    @('HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'TargetReleaseVersionInfo'),
    @('HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'ProductVersion')
)
foreach ($pair in $regValueDeletes) {
    & reg.exe delete $pair[0] /v $pair[1] /f 2>&1 | Out-Null
}

& reg.exe add 'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\ClientState' /f /t REG_DWORD /v UserDidOptOut /d 1 2>&1 | Out-Null
& reg.exe add 'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\UI\Selection' /f /t REG_DWORD /v OptOutState /d 25 2>&1 | Out-Null

$fsWasOn = (& bcdedit /enum '{current}' 2>$null | Select-String -Pattern '^\s*flightsigning\s+Yes') -ne $null
& bcdedit /deletevalue '{current}' flightsigning 2>&1 | Out-Null

& sc.exe config DiagTrack start= auto 2>&1 | Out-Null
& sc.exe config wisvc start= demand 2>&1 | Out-Null
@(
    '\Microsoft\Windows\Flighting\OneSettings\RefreshCache',
    '\Microsoft\Windows\Flighting\FeatureConfig\GovernedFeatureUsageProcessing',
    '\Microsoft\Windows\Flighting\FeatureConfig\ReconcileConfigs'
) | ForEach-Object {
    & schtasks /Change /ENABLE /TN $_ 2>&1 | Out-Null
}

Write-Host "  Insider configuration cleared (flightsigning removed from BCD)." -ForegroundColor Green

if ($CleanWindowsOld) {
    Write-Host "`n[3/4] Cleaning C:\Windows.old via Windows Disk Cleanup..." -ForegroundColor Cyan
    if (Test-Path 'C:\Windows.old') {
        $vcKey = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\Previous Installations'
        & reg.exe add $vcKey /v StateFlags0716 /t REG_DWORD /d 2 /f 2>&1 | Out-Null
        & cleanmgr.exe /sagerun:716 | Out-Null
        & reg.exe delete $vcKey /v StateFlags0716 /f 2>&1 | Out-Null
    } else {
        Write-Host "  C:\Windows.old does not exist."
    }
} else {
    Write-Host "`n[3/4] Skipping C:\Windows.old cleanup (pass -CleanWindowsOld if C: is low on space)."
}

Write-Host "`n[4/4] Next step:" -ForegroundColor Cyan
$cFree = [math]::Round((Get-Volume -DriveLetter C).SizeRemaining / 1GB, 2)
Write-Host "  C: free space: $cFree GiB"
if ($fsWasOn) {
    Write-Host "  Flight signing was enabled in BCD. REBOOT ONCE before running Step 2." -ForegroundColor Yellow
} else {
    Write-Host "  If you have not rebooted since clearing Insider, reboot once before running Step 2." -ForegroundColor Yellow
}
Write-Host "  Also: after upgrading, open Settings > Windows Update > Windows Insider Program and click 'Stop getting preview builds' if your Microsoft Account is enrolled online."

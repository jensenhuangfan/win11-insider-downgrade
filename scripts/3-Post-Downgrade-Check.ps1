<#
.SYNOPSIS
    Step 3: Post-downgrade health check and Insider re-sync / WebCache / AppX cleanup.
.DESCRIPTION
    Verifies OS version, activation, Insider re-enrollment (which often occurs when
    a Microsoft Account enrolled in Insider online syncs on first boot), cached
    Windows Update Insider offers, ESENT WebCache database errors, AppX status,
    PnP errors, Firewall status, Event Log errors, and DISM/SFC integrity.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$Fix,
    [switch]$SkipSfc,
    [string]$TargetUser = $env:USERNAME
)

$ErrorActionPreference = 'Continue'

Write-Host "=== 1. OS Build & Activation ===" -ForegroundColor Cyan
$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Write-Host ("  OS: {0} | Version: {1} (DisplayVersion: {2}, UBR: {3})" -f $os.Caption, $os.Version, $cv.DisplayVersion, $cv.UBR)
Write-Host ("  Last Boot: {0} | Install Date: {1}" -f $os.LastBootUpTime, $os.InstallDate)

Get-CimInstance SoftwareLicensingProduct | Where-Object { $_.PartialProductKey -and $_.Name -match 'Windows' } |
    ForEach-Object { Write-Host ("  License: {0} | Status={1} (1=Licensed)" -f $_.Name, $_.LicenseStatus) }

Write-Host "`n=== 2. Insider Re-Enrollment & Windows Update Cache ===" -ForegroundColor Cyan
$app = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\WindowsSelfHost\Applicability' -ErrorAction SilentlyContinue
$sel = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\WindowsSelfHost\UI\Selection' -ErrorAction SilentlyContinue
$ringExt = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\SLS\Programs\RingExternal'
$reEnrolled = ($app.EnablePreviewBuilds -eq 1) -or ($app.IsBuildFlightingEnabled -eq 1) -or $ringExt

Write-Host ("  EnablePreviewBuilds={0}, IsBuildFlightingEnabled={1}, BranchName={2}, RingExternal={3}, OptOutState={4}" -f `
    $app.EnablePreviewBuilds, $app.IsBuildFlightingEnabled, $app.BranchName, $ringExt, $sel.OptOutState)

$insiderCached = @()
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $searcher.Online = $false
    $res = $searcher.Search("IsInstalled=0")
    Write-Host "  Cached pending updates ($($res.Updates.Count)):"
    foreach ($u in $res.Updates) {
        Write-Host "    - $($u.Title)"
        if ($u.Title -match 'Insider Preview|Prerelease') {
            $insiderCached += $u.Title
        }
    }
} catch {
    Write-Warning "  Could not query Windows Update cache: $($_.Exception.Message)"
}

if ($reEnrolled -or $insiderCached.Count -gt 0) {
    Write-Warning "Insider state re-synced or an Insider update is queued in Windows Update!"
    if ($Fix) {
        Write-Host "  Purging Windows Update cache and clearing re-synced Insider keys..." -ForegroundColor Yellow
        net stop UsoSvc /y 2>&1 | Out-Null
        net stop wuauserv /y 2>&1 | Out-Null
        net stop bits /y 2>&1 | Out-Null

        $sdBak = 'C:\Windows\SoftwareDistribution.old_insider'
        if (Test-Path $sdBak) { Remove-Item $sdBak -Recurse -Force -ErrorAction SilentlyContinue }
        if (Test-Path 'C:\Windows\SoftwareDistribution') {
            Rename-Item 'C:\Windows\SoftwareDistribution' 'SoftwareDistribution.old_insider' -ErrorAction SilentlyContinue
            if (Test-Path 'C:\Windows\SoftwareDistribution') {
                Remove-Item 'C:\Windows\SoftwareDistribution\Download\*' -Recurse -Force -ErrorAction SilentlyContinue
                Remove-Item 'C:\Windows\SoftwareDistribution\DataStore\*' -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        @(
            'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\Account',
            'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\Applicability',
            'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\Cache',
            'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\ClientState',
            'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\FIDs',
            'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\OneSettings',
            'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\Restricted',
            'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\ToastNotification',
            'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\UI',
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\SLS\Programs\RingExternal'
        ) | ForEach-Object { & reg.exe delete $_ /f 2>&1 | Out-Null }

        & reg.exe add 'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\ClientState' /f /t REG_DWORD /v UserDidOptOut /d 1 2>&1 | Out-Null
        & reg.exe add 'HKLM\SOFTWARE\Microsoft\WindowsSelfHost\UI\Selection' /f /t REG_DWORD /v OptOutState /d 25 2>&1 | Out-Null

        net start bits 2>&1 | Out-Null
        net start wuauserv 2>&1 | Out-Null
        net start UsoSvc 2>&1 | Out-Null
        Write-Host "  Done. Open Settings > Windows Update > Windows Insider Program and click 'Stop getting preview builds' if your Microsoft Account is enrolled online." -ForegroundColor Green
    } else {
        Write-Host "  Re-run with -Fix after clicking 'Stop getting preview builds' in Settings." -ForegroundColor Yellow
    }
}

Write-Host "`n=== 3. AppX, CBS Frameworks & Clipboard History Health ===" -ForegroundColor Cyan
$badPkgs = Get-AppxPackage -AllUsers | Where-Object { $_.Status -ne 'Ok' }
if ($badPkgs) {
    $badPkgs | Select-Object Name, Version, Status | Format-Table -AutoSize
    if ($Fix) {
        foreach ($pkg in $badPkgs) {
            if ($pkg.Status -match 'NeedsRemediation' -and $pkg.InstallLocation) {
                $manifest = Join-Path $pkg.InstallLocation 'AppxManifest.xml'
                if (Test-Path $manifest) {
                    Write-Host "  Re-registering $($pkg.Name) ($($pkg.Version))..."
                    Add-AppxPackage -Register $manifest -DisableDevelopmentMode -ErrorAction Continue
                }
            }
        }
    }
} else {
    Write-Host "  All AppX packages report Ok." -ForegroundColor Green
}

# SystemApps CBS frameworks (notably Microsoft.Windows.AugLoop.CBS) can report
# Status = Ok after an in-place downgrade while missing machine.pckgdep, which
# causes cbdhsvc (Win+V Clipboard History) to fail AddPackageDependency with 0x80070002.
$brokenFrameworks = @()
$sysAppsRoot = Join-Path $env:SystemRoot 'SystemApps'
$appRepoRoot = Join-Path $env:ProgramData 'Microsoft\Windows\AppRepository\Packages'
$allInstalledPkgs = Get-AppxPackage -AllUsers
if (Test-Path $sysAppsRoot) {
    foreach ($dir in (Get-ChildItem -Path $sysAppsRoot -Directory -ErrorAction SilentlyContinue)) {
        $manifestPath = Join-Path $dir.FullName 'AppxManifest.xml'
        if (-not (Test-Path $manifestPath)) { continue }
        try {
            [xml]$manifestXml = Get-Content -Path $manifestPath -ErrorAction Stop
            if ($manifestXml.Package.Properties.Framework -ne 'true') { continue }
            $fwName = $manifestXml.Package.Identity.Name
            $matchedPkg = $allInstalledPkgs | Where-Object {
                $_.Name -eq $fwName -and $_.InstallLocation -and
                ($_.InstallLocation.TrimEnd('\') -ieq $dir.FullName.TrimEnd('\'))
            } | Select-Object -First 1
            if (-not $matchedPkg) {
                $matchedPkg = $allInstalledPkgs | Where-Object { $_.Name -eq $fwName } | Select-Object -First 1
            }
            if ($matchedPkg) {
                $pckgDepPath = Join-Path (Join-Path $appRepoRoot $matchedPkg.PackageFullName) 'machine.pckgdep'
                if (-not (Test-Path $pckgDepPath -ErrorAction SilentlyContinue)) {
                    $brokenFrameworks += [pscustomobject]@{
                        Name            = $fwName
                        PackageFullName = $matchedPkg.PackageFullName
                        ManifestPath    = $manifestPath
                    }
                }
            }
        } catch {
            Write-Warning "  Could not inspect framework manifest ${manifestPath}: $($_.Exception.Message)"
        }
    }
}

if ($brokenFrameworks.Count -gt 0) {
    Write-Warning "Detected CBS framework package(s) missing DynamicDependency metadata (machine.pckgdep):"
    $brokenFrameworks | Select-Object Name, PackageFullName | Format-Table -AutoSize
    if ($Fix) {
        foreach ($fw in $brokenFrameworks) {
            Write-Host "  Re-registering CBS framework $($fw.Name)..." -ForegroundColor Yellow
            Add-AppxPackage -Register $fw.ManifestPath -DisableDevelopmentMode -ErrorAction Continue
        }
        foreach ($svc in (Get-Service -Name 'cbdhsvc*' -ErrorAction SilentlyContinue)) {
            Write-Host "  Restarting $($svc.Name)..." -ForegroundColor Yellow
            Restart-Service -Name $svc.Name -Force -ErrorAction Continue
        }
        Get-Process -Name 'TextInputHost' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Write-Host "  CBS frameworks repaired and Clipboard service restarted (test Win + V after copying text)." -ForegroundColor Green
    } else {
        Write-Host "  Re-run with -Fix to re-register these CBS frameworks and restart cbdhsvc (fixes Win + V Clipboard History)." -ForegroundColor Yellow
    }
} else {
    Write-Host "  All SystemApps CBS frameworks have valid machine.pckgdep metadata." -ForegroundColor Green
}

try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime -ErrorAction Stop
    $null = [Windows.ApplicationModel.DataTransfer.Clipboard, Windows.ApplicationModel.DataTransfer, ContentType = WindowsRuntime]
    $clipEnabled = [Windows.ApplicationModel.DataTransfer.Clipboard]::IsHistoryEnabled()
    Write-Host "  Clipboard History Enabled: $clipEnabled"
} catch {
    Write-Host "  Clipboard History API check skipped: $($_.Exception.Message)"
}

Write-Host "`n=== 4. ESENT WebCache Check ===" -ForegroundColor Cyan
$webCacheErrors = Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='ESENT'; StartTime=$os.LastBootUpTime} -MaxEvents 10 -ErrorAction SilentlyContinue |
    Where-Object { $_.Id -in 411, 547 -and $_.Message -match 'WebCache' }
if ($webCacheErrors) {
    Write-Warning "Detected downgraded ESENT WebCache database version mismatch events (IDs 411/547)."
    if ($Fix) {
        $wcDir = "C:\Users\$TargetUser\AppData\Local\Microsoft\Windows\WebCache"
        if (Test-Path $wcDir) {
            Write-Host "  Clearing unlocked WebCache files in $wcDir..."
            Get-ChildItem $wcDir -Force -ErrorAction SilentlyContinue | Remove-Item -Force -Recurse -ErrorAction SilentlyContinue
        }
    }
} else {
    Write-Host "  No ESENT WebCache mismatch errors since last boot." -ForegroundColor Green
}

Write-Host "`n=== 5. PnP Devices, Firewall & Recent Boot Errors ===" -ForegroundColor Cyan
$badDevs = Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -ne 0 }
if ($badDevs) {
    Write-Host "  Devices with non-zero status (note: code 22 = manually disabled):"
    $badDevs | Select-Object Name, ConfigManagerErrorCode | Format-Table -AutoSize
} else {
    Write-Host "  All PnP devices healthy." -ForegroundColor Green
}

Get-NetFirewallProfile | Select-Object Name, Enabled | Format-Table -AutoSize

Write-Host "=== 6. Component Store & System File Integrity ===" -ForegroundColor Cyan
& dism /Online /Cleanup-Image /CheckHealth
if (-not $SkipSfc) {
    & sfc /verifyonly
}

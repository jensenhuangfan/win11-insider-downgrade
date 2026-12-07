<#
.SYNOPSIS
    Step 2: Copy Windows 11 ISO, dynamically patch setupcompat.dll, and launch Setup.
.DESCRIPTION
    Mounts the provided retail Windows 11 ISO, checks language/edition info via DISM,
    copies the media to an extracted working directory (removing read-only flags),
    runs src/patch_setupcompat.py to bypass Setup_HostIsNewer, clears any stale
    CompatScanCache.dat hardblock, and optionally launches setup.exe /DynamicUpdate Disable.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$IsoPath,

    [string]$ExtractDir = '',
    [string]$PythonExe = 'python',
    [switch]$LaunchSetup
)

$ErrorActionPreference = 'Stop'

$resolvedIso = (Resolve-Path -LiteralPath $IsoPath).Path
if (-not $ExtractDir) {
    $isoDrive = Split-Path -Qualifier $resolvedIso
    $ExtractDir = Join-Path $isoDrive 'Win11_Patched'
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$patcher = Join-Path $repoRoot 'src\patch_setupcompat.py'
if (-not (Test-Path -LiteralPath $patcher)) {
    throw "Missing patcher script: $patcher"
}

Write-Host "[1/6] Checking Python and dependencies..." -ForegroundColor Cyan
& $PythonExe -c "import pefile, capstone" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "Python '$PythonExe' requires 'pefile' and 'capstone'. Install via: $PythonExe -m pip install -r `"$repoRoot\requirements.txt`""
}

Write-Host "[2/6] Checking disk space and BCD flightsigning..." -ForegroundColor Cyan
$cFreeGiB = [math]::Round((Get-Volume -DriveLetter C).SizeRemaining / 1GB, 2)
Write-Host "  C: free space: $cFreeGiB GiB"
if ($cFreeGiB -lt 35) {
    Write-Warning "C: has less than 35 GiB free. In-place Setup may fail for lack of disk space."
}
$fsOn = (& bcdedit /enum '{current}' 2>$null | Select-String -Pattern '^\s*flightsigning\s+Yes') -ne $null
if ($fsOn) {
    Write-Warning "BCD flightsigning is still Yes. Run Step 1 (1-Unenroll-Insider.ps1) and reboot before installing."
}

Write-Host "[3/6] Mounting ISO: $resolvedIso" -ForegroundColor Cyan
$img = Get-DiskImage -ImagePath $resolvedIso -ErrorAction SilentlyContinue
if (-not $img -or -not $img.Attached) {
    Mount-DiskImage -ImagePath $resolvedIso | Out-Null
    Start-Sleep -Milliseconds 800
    $img = Get-DiskImage -ImagePath $resolvedIso
}
$isoLetter = ($img | Get-Volume).DriveLetter
if (-not $isoLetter) {
    throw "Failed to resolve drive letter for mounted ISO."
}
Write-Host "  Mounted at ${isoLetter}:"

try {
    $wim = Get-ChildItem "${isoLetter}:\sources" -Filter 'install.*' | Where-Object { $_.Extension -in '.esd', '.wim' } | Select-Object -First 1
    if ($wim) {
        Write-Host "  Image file: $($wim.Name)"
        & dism /Get-WimInfo /WimFile:"$($wim.FullName)" /Index:1 | Select-String -Pattern 'Name|Version|Architecture|Language' | ForEach-Object { Write-Host "    $($_.Line.Trim())" }
    }

    Write-Host "[4/6] Copying ISO contents to $ExtractDir (stripping ReadOnly attribute)..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    & robocopy "${isoLetter}:\" $ExtractDir /E /A-:R /MT:8 /NFL /NDL /NP /NJH | Out-Null
    if ($LASTEXITCODE -ge 8) {
        throw "robocopy failed copying ISO contents (exit code $LASTEXITCODE)."
    }
}
finally {
    Write-Host "  Dismounting ISO..."
    Dismount-DiskImage -ImagePath $resolvedIso -ErrorAction SilentlyContinue | Out-Null
}

Write-Host "[5/6] Patching setupcompat.dll dynamically..." -ForegroundColor Cyan
& $PythonExe $patcher --target $ExtractDir --patch
if ($LASTEXITCODE -ne 0) {
    throw "patch_setupcompat.py failed with exit code $LASTEXITCODE"
}

Write-Host "[6/6] Clearing stale CompatScanCache.dat (if present)..." -ForegroundColor Cyan
@(
    'C:\$WINDOWS.~BT\Sources\Panther\CompatScanCache.dat',
    'C:\$WINDOWS.~BT\Sources\Panther\CompatData_*.xml'
) | ForEach-Object {
    Remove-Item -Path $_ -Force -ErrorAction SilentlyContinue
}
if (Test-Path 'C:\$WINDOWS.~BT') {
    Remove-Item -Path 'C:\$WINDOWS.~BT' -Recurse -Force -ErrorAction SilentlyContinue
}

$setupExe = Join-Path $ExtractDir 'setup.exe'
Write-Host ""
Write-Host "Ready! Patched setup is at: $setupExe" -ForegroundColor Green
if ($LaunchSetup) {
    Write-Host "Launching: `"$setupExe`" /DynamicUpdate Disable" -ForegroundColor Cyan
    Start-Process -FilePath $setupExe -ArgumentList '/DynamicUpdate', 'Disable'
} else {
    Write-Host "Run as Administrator:"
    Write-Host "  `"$setupExe`" /DynamicUpdate Disable"
}

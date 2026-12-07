<#
.SYNOPSIS
    Backs up the current user's profile and system inventory before an Insider downgrade.
.DESCRIPTION
    Uses robocopy (/XJ to skip NTFS junctions) to safely copy personal folders,
    dotfiles, and AppData (excluding huge disposable caches like pip, Temp,
    shader/browser caches, and re-downloadable game binaries) to a backup folder.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$DestinationRoot,

    [switch]$SkipDownloads,
    [switch]$SkipAppData,
    [int]$Threads = 4
)

$ErrorActionPreference = 'Continue'
$timestamp = Get-Date -Format 'yyyy-MM-dd_HHmm'
$backupDir = Join-Path $DestinationRoot "Insider_Exit_Backup_$timestamp"
$invDir = Join-Path $backupDir 'system_inventory'
$userBackup = Join-Path $backupDir "Users_$($env:USERNAME)"
$logFile = Join-Path $backupDir 'backup_robocopy.log'

New-Item -ItemType Directory -Path $invDir -Force | Out-Null
New-Item -ItemType Directory -Path $userBackup -Force | Out-Null

"Backup started: $(Get-Date -Format 'o')" | Out-File -FilePath $logFile -Encoding utf8

# Save registry and installed program inventory for reference
reg export "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" (Join-Path $invDir 'CurrentVersion.reg') /y 2>&1 | Out-Null
reg export "HKLM\SOFTWARE\Microsoft\WindowsSelfHost" (Join-Path $invDir 'WindowsSelfHost.reg') /y 2>&1 | Out-Null

Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,
                 HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*,
                 HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName } |
    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate |
    Sort-Object DisplayName |
    Export-Csv -Path (Join-Path $invDir 'InstalledPrograms.csv') -NoTypeInformation -Encoding utf8

$userProfile = $env:USERPROFILE
Get-ChildItem -Path $userProfile -File -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notmatch '^ntuser\.dat' } |
    ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination $userBackup -Force -ErrorAction SilentlyContinue
    }

function Invoke-RoboBackup {
    param(
        [string]$Source,
        [string]$Dest,
        [string[]]$ExcludeDirs = @()
    )
    if (-not (Test-Path -LiteralPath $Source)) { return }
    New-Item -ItemType Directory -Path $Dest -Force | Out-Null
    $roboArgs = @(
        $Source, $Dest,
        '/E', '/XJ', '/COPY:DAT', '/DCOPY:DAT',
        '/R:1', '/W:1', "/MT:$Threads",
        '/NP', '/NFL', '/NDL',
        "/UNILOG+:$logFile"
    )
    if ($ExcludeDirs.Count -gt 0) {
        $roboArgs += '/XD'
        $roboArgs += $ExcludeDirs
    }
    Write-Host "Backing up $Source -> $Dest ..."
    & robocopy @roboArgs | Out-Null
    Write-Host "  Finished (robocopy exit: $LASTEXITCODE)"
}

$commonCacheExcludes = @(
    'Cache', 'Code Cache', 'GPUCache', 'DawnCache', 'DawnGraphiteCache', 'DawnWebGPUCache',
    'ShaderCache', 'D3DSCache', 'GrShaderCache', 'GraphiteDawnCache',
    'Service Worker', 'CacheStorage', 'ScriptCache', 'CrashDumps', 'Crashpad', 'INetCache'
)

$folders = @(
    'Desktop', 'Documents', 'Music', 'Pictures', 'Videos',
    'OneDrive', 'Saved Games', 'Favorites', 'Contacts', 'Links', 'Searches', 'source',
    '.ssh', '.vscode', '.config', '.cursor'
)
if (-not $SkipDownloads) {
    $folders += 'Downloads'
}

foreach ($f in $folders) {
    Invoke-RoboBackup -Source (Join-Path $userProfile $f) -Dest (Join-Path $userBackup $f) -ExcludeDirs $commonCacheExcludes
}

if (-not $SkipAppData) {
    Invoke-RoboBackup -Source (Join-Path $userProfile 'AppData\Roaming') -Dest (Join-Path $userBackup 'AppData\Roaming') -ExcludeDirs ($commonCacheExcludes + @('CachedData', 'logs', 'blob_storage'))
    Invoke-RoboBackup -Source (Join-Path $userProfile 'AppData\LocalLow') -Dest (Join-Path $userBackup 'AppData\LocalLow') -ExcludeDirs $commonCacheExcludes

    $localExcludes = $commonCacheExcludes + @(
        'pip', 'Programs', 'Temp', 'NVIDIA', 'NVIDIA Corporation', 'pnpm', 'ms-playwright',
        'Epic Games', 'UnrealEngine', 'FortniteGame', 'Roblox',
        'Application Data', 'Temporary Internet Files', 'History'
    )
    Invoke-RoboBackup -Source (Join-Path $userProfile 'AppData\Local') -Dest (Join-Path $userBackup 'AppData\Local') -ExcludeDirs $localExcludes
}

"Backup finished: $(Get-Date -Format 'o')" | Out-File -FilePath $logFile -Append -Encoding utf8
Write-Host ""
Write-Host "Backup complete: $backupDir"
Write-Host "Note: Robocopy exit 9 on OneDrive/AppData typically reflects cloud-only placeholders (ERROR 362) or locked temp files (ERROR 32). Inspect $logFile to review any skipped files."

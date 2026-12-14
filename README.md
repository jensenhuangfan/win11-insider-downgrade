# win11-insider-downgrade

Tools and a dynamic binary patcher to exit Windows 11 Insider Preview builds (**Dev / Canary / Experimental**, e.g. `29xxx` `rs_prerelease`) back to a retail Windows 11 release (**24H2 / 25H2 / 26H2**) **in-place while keeping personal files and installed apps**.

> **Warning — Read Before Running**
> Forcing an in-place downgrade across Windows branches (`rs_prerelease` -> `ge_release`) is **unsupported by Microsoft**. While traditional Win32 apps and personal files normally migrate cleanly, cross-branch downgrades carry a risk of setup rollback, Microsoft Store/UWP app glitches, or database mismatches. **Always make a full personal backup before attempting this.**

---

## Why Registry Spoofing Alone Fails on Modern Windows 11

On older Windows builds, temporarily changing `CurrentBuild`, `CurrentBuildNumber`, and `DisplayVersion` under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` fooled `setup.exe` into unlocking **"Keep personal files and apps"**.

On Windows 11 **24H2 / 25H2 / 26H2+**, `sources\setupcompat.dll` (`ConX::Compatibility::CSystemAbstraction::HostIsNewer`) calls **`ntdll!RtlGetVersion`** directly instead of trusting registry build strings. When `HostOS > TargetOS`, `CHostIsNewerChecker` triggers `Setup_HostIsNewer` (`HardBlock`) and Setup forces `[CleanInstall]` only.

## How This Toolkit Works

1. **`src/patch_setupcompat.py`** inspects an extracted Windows 11 x64 ISO's `sources\setupcompat.dll` dynamically using PE exception metadata (`.pdata`) and `capstone` x86-64 disassembly (no hardcoded RVAs or offsets):
   - Finds `CSystemAbstraction::HostIsNewer` via its log string references (`"Host is newer than target."` / `"Host is not newer than target."`).
   - Locates the `call CompareOSVersion` (`E8 rel32`) right before the `test eax, eax; je <not_newer>` guard.
   - Replaces that 5-byte call with `xor eax, eax; nop; nop; nop` (`31 C0 90 90 90`) and updates the PE `CheckSum`.
2. **`scripts/1-Unenroll-Insider.ps1`** clears `OfflineInsiderEnroll` / `WindowsSelfHost` / `SLS\Programs\Ring*` keys, disables BCD `flightsigning`, and checks BitLocker status.
3. **`scripts/2-Prepare-And-Patch-ISO.ps1`** mounts your retail ISO, copies it to an extracted folder, runs `patch_setupcompat.py`, purges any stale `CompatScanCache.dat` hardblock from `C:\$WINDOWS.~BT`, and launches `setup.exe /DynamicUpdate Disable`.
4. **`scripts/3-Post-Downgrade-Check.ps1`** audits your downgraded system and fixes common post-downgrade quirks:
   - **Microsoft Account Insider Re-Sync Trap:** If your Microsoft Account is enrolled in Insider online (e.g., to keep another device like a laptop in Insider), Windows may phone home on first boot, re-create `BranchName = Dev`, and silently queue an Insider Preview Feature Update in Windows Update. The script detects and purges this cleanly (`-Fix`).
   - **Broken `Win + V` Clipboard History (`Microsoft.Windows.AugLoop.CBS`):** Even when `Get-AppxPackage` reports `Status = Ok`, `Microsoft.Windows.AugLoop.CBS` (or other `SystemApps` CBS frameworks) can miss its DynamicDependency `machine.pckgdep` file after an in-place downgrade, causing `cbdhsvc` (`Clipboard User Service`) to fail initialization with `0x80070002` (`ERROR_FILE_NOT_FOUND`). The script detects missing `machine.pckgdep` metadata on `SystemApps` frameworks, re-registers them (`Add-AppxPackage -Register`), and restarts `cbdhsvc*` + `TextInputHost`.
   - **ESENT `WebCache` Version Mismatch:** Resets `WebCache` if the newer Insider ESE log stamp conflicts with retail Windows (Event IDs `411` / `547`).
   - **AppX Remediation & Integrity:** Re-registers any `NeedsRemediation` Store packages and runs `DISM /CheckHealth` + `sfc /verifyonly`.

---

## Prerequisites

- **Windows 11 x64** retail ISO matching your installed **Edition** (e.g., Home vs. Pro) and **System Language** (e.g., `en-US`) — obtainable from [Microsoft Software Download](https://www.microsoft.com/en-us/software-download/windows11).
- **Administrator privileges** (elevated PowerShell).
- **Python 3.10+** with dependencies:
  ```powershell
  pip install -r requirements.txt
  ```
- **Comfortable free space** on `C:` (recommend 40+ GiB free for staging + `Windows.old`).

---

## Step-by-Step Usage

### Step 0 — Back Up Your Personal Data (Recommended)
Copy personal folders, dotfiles, and non-cache `AppData` to a secondary or external drive:
```powershell
.\scripts\Backup-UserProfile.ps1 -DestinationRoot "D:\"
# Optional flags: -SkipDownloads  -SkipAppData
```

### Step 1 — Unenroll Local Insider Settings & Reboot
Run from an **Administrator PowerShell** prompt:
```powershell
.\scripts\1-Unenroll-Insider.ps1
# Optional flags: -SuspendBitLocker  -CleanWindowsOld
```
**Reboot once** afterward so the Windows kernel drops `flightsigning`.

### Step 2 — Extract ISO, Patch `setupcompat.dll`, and Run Setup
Run from an **Administrator PowerShell** prompt:
```powershell
.\scripts\2-Prepare-And-Patch-ISO.ps1 -IsoPath "D:\Win11_26H2.iso" -LaunchSetup
```
*(You can also inspect any `setupcompat.dll` without modifying it via `python .\src\patch_setupcompat.py --target <path> --check`, or restore the `.orig` backup with `--restore`.)*

On the **"Choose what to keep"** screen, **"Keep personal files and apps"** should now be selectable. Proceed through the install and automatic reboots.

### Step 3 — Verify Post-Downgrade Health & Prevent Re-Enrollment
Once back on the desktop, **before installing Windows Updates or rebooting**:
1. Open **Settings → Windows Update → Windows Insider Program** and click **Stop getting preview builds** (this opts *this device* out per-device without requiring you to leave Insider on other PCs sharing the same Microsoft Account; or leave the program at `https://insider.windows.com/` if you have no other Insider PCs).
2. Run the post-downgrade check from an **Administrator PowerShell** prompt:
   ```powershell
   .\scripts\3-Post-Downgrade-Check.ps1 -Fix
   ```
3. Open **Settings → Windows Update** and click **Check for updates** to verify only normal retail updates appear.

---

## Limitations & Notes
- Only tested against x64 Windows 11 builds (`24H2` / `25H2` / `26H2` servicing base `26100+`).
- Your ISO **must** match your host OS **Edition** (`Pro` / `Home`) and **Language** (`en-US`, etc.); mismatched editions/languages will still grey out keeping apps.
- `C:\Windows.old` is kept by Windows for ~10 days after the downgrade; once your PC runs cleanly for a few days, you can remove `C:\Windows.old`, the extracted `Win11_Patched` folder, and your backup.

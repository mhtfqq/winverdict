# Security & Transparency Policy

**WinVerdict** is a read-only-by-default Windows 11 performance auditor written in pure Rust. Because system diagnostic tools invoke low-level Win32 APIs, this document transparently lists our security guarantees and every Windows API category used.

## Core Security Guarantees

1. **Read-Only Audits by Default & Strictly Opt-In Safe Remediator:** Auditing never modifies system state. Optional `Safe`-tier actions in `winverdict-remediate` (vetted cache cleanup, moving selected files to the Recycle Bin, `HKCU` `StartupApproved` toggle, `.wslconfig` memory cap, System Restore Point) always require a **Dry-Run Preview** confirmation, record to a persistent **Undo Journal**, and never touch system-wide `HKLM` tweaks, Windows Services, or kernel drivers.
2. **100% Offline Execution:** No HTTP client or networking library is included in the dependency tree. WinVerdict sends zero telemetry and opens zero outbound connections.
3. **Standard User by Default:** WinVerdict ships with an `asInvoker` manifest and runs without UAC elevation. Administrator elevation is strictly opt-in when the user clicks **"Relaunch as Admin"** for deeper hardware IOCTLs and protected process metrics.
4. **No Shell / PowerShell Subprocesses:** WinVerdict never invokes `powershell.exe`, `cmd.exe`, or `wmic.exe`.
5. **Privacy Redaction on Export:** JSON, Markdown and HTML exports can remove the user name, computer name, profile folder names (including 8.3 short names) and account SIDs, in any letter case. The **Copy Summary** button always redacts them. Collected text that may contain other private data, such as window titles or documents, is never read during an audit. The Storage Analyzer reads the content of files that may be duplicates only to compare them; its results are not stored or exported. Review a report before publishing it: names of installed programs remain visible.
6. **Whitelisted Settings Deep-Links:** The "Open Windows Settings" button accepts only exact matches from a fixed list of `ms-settings:` and `windowsdefender:` pages, so a report file from someone else cannot pass its own parameters to a protocol handler.
7. **Cleanup Limits:** Cleanup accepts only exact matches from a fixed list of cache folders. It never follows junctions or symbolic links, holds a lock on each folder so it cannot be swapped during the run, skips files in use, and keeps files younger than 24 hours in shared temporary folders.
8. **Storage Analyzer Limits:** Files outside the cache folders can only be deleted if the user selected each one, and only by moving them to the Recycle Bin. Files stay where they are if the drive is not a fixed drive, or if its Recycle Bin is turned off or too full. Windows, Program Files, ProgramData, AppData, `.git` folders and system files are protected, also behind links. A file that changed since the analysis is skipped, and so is a duplicate without an unchanged remaining copy. "Unchanged" means the same size and modification time.
9. **Local Files Are Untrusted Input:** Loaded reports, settings, history, the search index and the Undo Journal are size-limited. A rollback only writes to the startup entry or `.wslconfig` of the current user, or moves an item from the Recycle Bin to an unprotected location on the same drive without overwriting anything, whatever path the journal contains.
10. **`unsafe` Isolation:** `unsafe` code exists only in `winverdict-collectors` and `winverdict-remediate`. The app crate forbids it at compile time.

## Local Data

WinVerdict writes only to `%LOCALAPPDATA%\WinVerdict\`: `settings.json`, `undo_journal.json`, `history\` (scan summaries without names or file paths) and, once the File Search tab was opened, `search_index\`. The search index contains the names of all files and folders on the fixed drives that your account can list, the file IDs of the folders, and a position in the change journal of the drive, but no file contents. It never leaves the PC and can be deleted while WinVerdict is closed. The Undo Journal contains the paths of files moved to the Recycle Bin. History can be turned off in Settings and deleted on the History & Trends tab.

## Win32 API Inventory

| Subsystem | Win32 APIs Used | Access Mode |
| :--- | :--- | :--- |
| Privilege & Identity | `OpenProcessToken`, `GetTokenInformation(TokenElevation)`, `GetTickCount64` | Read-only |
| Boot & Persistence | `EvtQuery` / `EvtNext` / `EvtRender` (`Diagnostics-Performance/Operational`), `RegOpenKeyExW(KEY_READ)`, `SHGetKnownFolderPath`, `OpenSCManagerW(SC_MANAGER_ENUMERATE_SERVICE)`, `EnumServicesStatusExW`, `QueryServiceConfigW`, `ITaskService` (COM) | Read-only |
| Shell Extensions | `RegEnumKeyExW` / `RegQueryValueExW` (`ContextMenuHandlers`, `ShellIconOverlayIdentifiers`, `CLSID`), `GetFileVersionInfoW`, `VerQueryValueW`; extension DLLs are never loaded | Read-only |
| CPU & Topology | `GetLogicalProcessorInformationEx`, `CallNtPowerInformation(ProcessorInformation)`, `PdhAddEnglishCounterW` | Read-only |
| Memory & SMBIOS | `GlobalMemoryStatusEx`, `GetPerformanceInfo`, `GetSystemFirmwareTable('RSMB')`, PDH `\Memory\*` | Read-only |
| Process & I/O Profiler | `NtQuerySystemInformation(SystemProcessInformation)`, `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `QueryFullProcessImageNameW`, `GetGuiResources`, `GetProcessInformation(ProcessPowerThrottling)` | Read-only |
| Storage & Hygiene | `GetLogicalDrives`, `GetDiskFreeSpaceExW`, `GetVolumeInformationW`, `DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS)`, `SHQueryRecycleBinW`, PDH `\PhysicalDisk\*` | Read-only |
| Kernel & Timer Latency | PDH `\Processor(_Total)\% DPC Time` & `% Interrupt Time`, `ntdll!NtQueryTimerResolution` (read-only query), `EnumDeviceDrivers`, System Event Log (`WHEA-Logger`, `Kernel-Power` 41, `BugCheck` 1001) | Read-only |
| GPU & Display Pipeline | DXGI (`CreateDXGIFactory1`, `IDXGIAdapter3::QueryVideoMemoryInfo`), GDI (`EnumDisplayDevicesW`, `EnumDisplaySettingsW`), Registry `HwSchMode`, System Event Log (`Display` 4101) | Read-only |
| Power & Battery | `PowerGetActiveScheme`, `PowerReadFriendlyName`, `GetSystemPowerStatus`, `SetupDiGetClassDevsW` + `IOCTL_BATTERY_QUERY_TAG`/`INFORMATION`/`STATUS`, System Event Log (`Kernel-Power` 506/507, `Power-Troubleshooter`) | Read-only |
| Network & Reliability | `GetIfTable2`, `FreeMibTable`, `GetExtendedTcpTable`, PDH `\Network Interface(*)\Bytes Total/sec`, Application & System Event Logs (`1000`, `1002`, `7/51/55/153`), `%USERPROFILE%\.wslconfig` | Read-only |
| File Search | `GetFileInformationByHandleEx` (directory listing), `ReadDirectoryChangesW` (names only), `DeviceIoControl(FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL)`, `GetDriveTypeW`, `SHOpenFolderAndSelectItems` (opens Explorer) | Read-only |
| Storage Analyzer | Directory listing, `GetFileInformationByHandle`, `BCryptHashData` (SHA-256), `GetDriveTypeW`, `SHOpenFolderAndSelectItems` (opens Explorer) | Read-only |
| Tray Icon (optional) | `Shell_NotifyIconW`, `CreateWindowExW` (hidden window), `TrackPopupMenu` | User interface only |
| Opt-In Safe Remediator (`winverdict-remediate`) | `RegCreateKeyExW`/`RegSetValueExW` (`HKCU\...\StartupApproved\Run` only), `SHEmptyRecycleBinW`, `IFileOperation::DeleteItem` (Recycle Bin only), `MoveFileExW` (restore), `srclient.dll!SRSetRestorePointW`, allowlisted cache file cleanup, `%USERPROFILE%\.wslconfig` | Opt-in write (after explicit Dry-Run Preview) |

## Reporting a Vulnerability

If you discover a security bug or unsafe FFI boundary in WinVerdict, please open a private security advisory on GitHub rather than a public issue.

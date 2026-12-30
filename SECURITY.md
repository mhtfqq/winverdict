# Security & Transparency Policy

**WinVerdict** is a read-only-by-default Windows 11 performance auditor written in pure Rust. Because system diagnostic tools invoke low-level Win32 APIs, this document transparently lists our security guarantees and every Windows API category used.

## Core Security Guarantees

1. **Read-Only Audits by Default & Strictly Opt-In Safe Remediator (`v0.3`):** Auditing never modifies system state. Optional `Safe`-tier actions in `winverdict-remediate` (vetted cache cleanup, `HKCU` `StartupApproved` toggle, `.wslconfig` memory cap) always require a **Dry-Run Preview** confirmation, record to a persistent **Undo Journal**, and never touch system-wide `HKLM` tweaks, Windows Services, or kernel drivers.
2. **100% Offline Execution:** No HTTP client or networking library is included in the dependency tree. WinVerdict sends zero telemetry and opens zero outbound connections.
3. **Standard User by Default:** WinVerdict ships with an `asInvoker` manifest and runs without UAC elevation. Administrator elevation is strictly opt-in when the user clicks **"Relaunch as Administrator"** for deeper hardware IOCTLs and protected process metrics.
4. **No Shell / PowerShell Subprocesses:** WinVerdict never invokes `powershell.exe`, `cmd.exe`, or `wmic.exe`.
5. **Privacy Redaction on Export:** Exporting JSON, Markdown, or HTML reports includes an **"Anonymize username & computer name"** option to scrub personal paths before sharing publicly.
6. **Whitelisted Settings Deep-Links:** The "Open Windows Setting" action strictly accepts only `ms-settings:` and `windowsdefender:` URIs.

## Win32 API Inventory (v0.2 — All 9 Domains)

| Subsystem | Win32 APIs Used | Access Mode |
| :--- | :--- | :--- |
| Privilege & Identity | `OpenProcessToken`, `GetTokenInformation(TokenElevation)`, `GetTickCount64` | Read-only |
| Boot & Persistence | `EvtQuery` / `EvtNext` / `EvtRender` (`Diagnostics-Performance/Operational`), `RegOpenKeyExW(KEY_READ)`, `SHGetKnownFolderPath`, `OpenSCManagerW(SC_MANAGER_ENUMERATE_SERVICE)`, `ITaskService` (COM) | Read-only |
| CPU & Topology | `GetLogicalProcessorInformationEx`, `CallNtPowerInformation(ProcessorInformation)`, `PdhAddEnglishCounterW` | Read-only |
| Memory & SMBIOS | `GlobalMemoryStatusEx`, `GetPerformanceInfo`, `GetSystemFirmwareTable('RSMB')`, PDH `\Memory\*` | Read-only |
| Process & I/O Profiler | `CreateToolhelp32Snapshot`, `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `GetProcessTimes`, `GetProcessMemoryInfo`, `GetProcessIoCounters`, `GetProcessHandleCount`, `GetGuiResources`, `GetProcessInformation(ProcessPowerThrottling)` | Read-only |
| Storage & Hygiene | `GetLogicalDrives`, `GetDiskFreeSpaceExW`, `GetVolumeInformationW`, `DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS)`, `SHQueryRecycleBinW`, PDH `\PhysicalDisk\*` | Read-only |
| Kernel & Timer Latency | PDH `\Processor(_Total)\% DPC Time` & `% Interrupt Time`, `ntdll!NtQueryTimerResolution` (read-only query), `EnumDeviceDrivers`, System Event Log (`WHEA-Logger`, `Kernel-Power` 41, `BugCheck` 1001) | Read-only |
| GPU & Display Pipeline | DXGI (`CreateDXGIFactory1`, `IDXGIAdapter3::QueryVideoMemoryInfo`), GDI (`EnumDisplayDevicesW`, `EnumDisplaySettingsW`), Registry `HwSchMode`, System Event Log (`Display` 4101) | Read-only |
| Power & Battery | `PowerGetActiveScheme`, `PowerReadFriendlyName`, `GetSystemPowerStatus`, `SetupDiGetClassDevsW` + `IOCTL_BATTERY_QUERY_TAG`/`INFORMATION`/`STATUS`, System Event Log (`Kernel-Power` 506/507, `Power-Troubleshooter`) | Read-only |
| Network & Reliability | `GetIfTable2`, `FreeMibTable`, `GetExtendedTcpTable`, PDH `\Network Interface(*)\Bytes Total/sec`, Application & System Event Logs (`1000`, `1002`, `7/51/55/153`), `%USERPROFILE%\.wslconfig` | Read-only |
| Opt-In Safe Remediator (`winverdict-remediate`) | `RegCreateKeyExW`/`RegSetValueExW` (`HKCU\...\StartupApproved\Run` only), `SHEmptyRecycleBinW`, `srclient.dll!SRSetRestorePointW`, allowlisted cache file cleanup, `%USERPROFILE%\.wslconfig` | Opt-in write (after explicit Dry-Run Preview) |

## Reporting a Vulnerability

If you discover a security bug or unsafe FFI boundary in WinVerdict, please open a private security advisory on GitHub rather than a public issue.

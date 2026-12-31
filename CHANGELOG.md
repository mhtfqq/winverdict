# Changelog

All notable changes to **WinVerdict** are documented in this file.

## [1.4.1] - 2026-12-31

### Changed
- **Crashes are identified:** `KERN-003` shows the stop code of the latest blue screen, such as `0x113 VIDEO_DXGKRNL_FATAL_ERROR`, instead of only reporting that there was one. If a crash of the graphics kernel refers to an installed graphics card, its name is shown as well. All stop codes with their parameters are listed as evidence, and in System Forensics.
- System Forensics states whether Windows recorded a crash code for an unexpected shutdown.

## [1.4.0] - 2026-12-31

### Changed
- **File Search finds words 10 to 40 times faster.** On the test laptop, most words are found among 3.1 million names on two drives in 3 to 10 ms. Version 1.3.0 took 80 to 140 ms on the same day. All names are kept in one lower-case text that is searched with SIMD instructions, and while you type on, only the previous results are searched. Single letters take 30 to 50 ms, because they match millions of names. Patterns without a longer fixed part, such as `*a?b*`, are hardly faster than before.
- **File Search is ready within seconds after a restart.** Only folders that changed since the last session are listed again, according to the change journal of NTFS. A few minutes after the last session, this took less than one second for an SSD with 2.2 million names and a few seconds for a hard disk. Listing the SSD completely takes 18 to 64 seconds. Administrator mode is not needed. The journal has a limited size: if it does not reach back to the last session, the drive is listed completely as before.
- If Windows loses change notifications because too many files changed at once, the journal is used as well, instead of listing the whole drive.

The format of the stored index changed, so the first start of File Search after the update lists all drives once more. With 3.1 million names, it takes 120 MB on the drive instead of 100 MB.

## [1.3.0] - 2026-12-31

### Added
- **File Search** tab, in English, Indonesian and Thai. It finds files and folders by name while you type, without Administrator mode and without the Windows search index. Several words, `*` and `?` are supported.
  - Names are kept in an index in memory, which follows the change notifications of Windows. On the test laptop, searching 2.2 million names on one drive takes about 0.1 seconds.
  - Indexing starts when the tab is opened for the first time, and results appear while it runs. The index is stored in `%LOCALAPPDATA%\WinVerdict\search_index`, so later sessions can search right away. With 3.1 million names it takes about 200 MB of memory and 100 MB on the drive.

### Documentation
- New [user guide](docs/user-guide.md), infographic and screenshots, and a shorter README. It now states clearly that cache cleanup cannot be undone.
- `Cargo.lock` is part of the repository, so every build uses the same dependency versions.

## [1.2.1] - 2026-12-31

### Added
- The Storage Analyzer refreshes its lists every few seconds while the tab is visible, and with the new **Refresh** button. Files deleted or changed outside WinVerdict disappear. A selected file whose other copies are gone is deselected. New files still need another analysis.

## [1.2.0] - 2026-12-31

### Added
- **Storage Analyzer** tab, in English, Indonesian and Thai. It analyzes a drive or folder of your choice, only when you start it, and can be cancelled.
  - **Duplicate files:** files of the same type and size are candidates; only files whose complete content has the same SHA-256 hash are listed. Hard links to one file are not duplicates.
  - **Largest files** with size, modification and creation time.
  - **Largest folders** with their share, size and file count, opened level by level.
- Selected files can be moved to the **Recycle Bin** after a dry-run preview, and restored from the Undo Journal. Nothing is selected in advance, one copy of each duplicate always remains, and files of Windows and applications are protected.
- Files that exist only in the cloud, such as OneDrive placeholders, are skipped, so an analysis never downloads them.

## [1.1.0] - 2026-12-31

### Added
- **English, Indonesian and Thai** interface, verdicts, recommendations and Markdown/HTML reports. Toolbar selector `EN | ID | TH`, CLI option `--lang`. Language and theme are saved in `%LOCALAPPDATA%\WinVerdict\settings.json`.
- **History & Trends** tab with charts for Health Score, boot duration, battery health and reclaimable storage. Retention is configurable (off, 10, 30 or 90 scans).
- **Preview Safe Fix ->** on `STOR-005`, `BOOT-003` and the WSL2 variant of `REL-003` opens the Safe Remediator with the matching dry run.
- **Shell Extension Auditor** with rule `SHELL-001` and a System Forensics table. It only reads the registry and file version data.
- **Live process table** that refreshes every two seconds and stops when the tab or window is not visible.
- **Copy Summary** on the Overview copies an anonymized Markdown summary.
- **Optional tray mode** with opt-in alerts for hot drives and memory thrashing.
- System Forensics now also lists scheduled tasks, recent kernel events and network throughput.

### Changed
- Health Score: a Critical finding caps the score at 89, and a scan without any data scores 0 instead of 100.
- Before/After comparison matches findings by rule variant and affected object, no longer by their title, which contained measured values. Reclaimable storage is compared only across locations that both scans covered.
- `DryRunPreview`, exporters and `ExportOptions` have a new API. JSON reports from earlier versions can still be loaded.
- Dry runs, cleanup and rollback no longer block the window.
- Lower footprint: the window renders with Direct3D 12 on the integrated GPU and reserves less memory (about 190 MB instead of 410 MB private memory on the test laptop). The Vulkan backend, which crashed with an old Intel driver, and the unused link opener are gone.
- Starting the app from Explorer no longer opens a console window (Windows 11 24H2 and later; closed immediately on older versions).

### Fixed
- Fewer false positives: `CPU-001` on hybrid CPUs, `CPU-002` at low load, `BOOT-001`/`BOOT-002` with outdated events, `STOR-002` on large drives, `STOR-003` on SSDs, `GPU-001` on integrated graphics, `GPU-002` and `KERN-002` depending on the power source, `NET-001` after long uptimes, and `PROC-*` for kernel and VM processes.
- `PWR-001` works on every Windows display language, because power plans are recognized by GUID.
- `KERN-003` separates corrected from uncorrected hardware errors.
- Buffers that were too small for some systems (event logs, registry values, services, SMBIOS, battery data) now grow as needed.
- Cleanup no longer follows junctions, keeps files younger than 24 hours in shared temporary folders, and holds a lock against folder swapping.
- The Undo Journal is written before a change is made. A damaged journal is set aside instead of being overwritten.
- Anonymization is case-insensitive and also covers 8.3 folder names, account SIDs and all export formats. HTML and Markdown output is escaped.
- Settings links must match a fixed list exactly.
- The chosen dark or light theme is applied even if Windows uses the other one.
- The layout adapts to small windows, and accent colors are readable in the light theme.

## [1.0.0] - 2026-12-31

### Added & Polished for Stable Release
- Crisp pure-Rust 64x64 procedural application icon (`egui::IconData`) for taskbar and titlebar branding across x64 & ARM64 builds.
- Updated Windows 11 `asInvoker` / PerMonitorV2 DPI manifest and workspace packages to `1.0.0`.
- Complete end-to-end verification across all 5 crates (`cargo fmt`, `cargo clippy -- -D warnings`, 13 unit/integration tests, release binary build, and live 9-domain Windows 11 audit).
- Updated [README.md](README.md), [docs/architecture.md](docs/architecture.md), [docs/rules-catalog.md](docs/rules-catalog.md), and [SECURITY.md](SECURITY.md) for public GitHub release.

## [0.3.0] - 2026-12-31

### Added
- **Opt-In Safe Remediator (`winverdict-remediate` crate):**
  - **Selective Safe Cache & Temp Hygiene:** Strictly allowlist-gated directory cleaner (`%TEMP%`, GPU shader caches, crash dumps, Windows Update cache, dev caches) plus `SHEmptyRecycleBinW` — rejects any path outside the vetted allowlist or containing `..` traversal.
  - **Reversible Current-User Startup Manager:** Toggles `HKCU\...\Explorer\StartupApproved\Run` using Windows 11's native 12-byte Task Manager flag without deleting `Run` entries, storing exact prior bytes for 100% lossless rollback.
  - **Reversible WSL2 `.wslconfig` Generator:** Safely writes or updates `memory=` and `autoMemoryReclaim=` while preserving unrelated user sections and storing original contents for 100% lossless rollback.
  - **Mandatory Dry-Run Preview & Persistent Undo Journal:** Every remediation action requires explicit preview confirmation and records to `%LOCALAPPDATA%\WinVerdict\undo_journal.json` with one-click Rollback.
  - **Windows System Restore Point Checkpoint:** Optional pre-flight `srclient.dll!SRSetRestorePointW` restore point button when running as Administrator.
- **GUI Polish:**
  - Added **Safe Remediator** navigation tab with live Dry-Run Preview card and Undo Journal history.
  - Added **Inspect ->** drill-down buttons on Overview **Top Priority Bottlenecks** cards to jump straight to the matching rule in Findings Explorer.
- **Automated Rollback Test Suite:** 5 new unit tests verifying path allowlist rejections, non-destructive dry-runs, and lossless `.wslconfig` rollback.

## [0.2.0] - 2026-12-31

### Added
- **Full 9-Domain Diagnostic Coverage** (all 4 Deep Scan domains now live using native `windows-rs` primitives):
  - **Domain 6 — Kernel, Driver & Timer Latency (`KERN-001`..`KERN-003`):** PDH `% DPC Time` / `% Interrupt Time` / `DPCs Queued/sec`, read-only `NtQueryTimerResolution`, `EnumDeviceDrivers`, 30-day WHEA-Logger / BugCheck 1001 / Kernel-Power 41 Event Log & Minidump/LiveKernelReports forensics.
  - **Domain 7 — GPU, VRAM & Display Pipeline (`GPU-001`..`GPU-004`):** DXGI `IDXGIAdapter3::QueryVideoMemoryInfo` (dedicated VRAM budget vs. shared system RAM spillover), `EnumDisplaySettingsW` refresh-rate mismatch detection (e.g., 144 Hz panel stuck at 60 Hz), HAGS status, 30-day Display TDR Event 4101, and `dwm.exe` memory tracking.
  - **Domain 8 — Power, Battery & Modern Standby (`PWR-001`..`PWR-003`):** `PowerGetActiveScheme` / `PowerReadFriendlyName`, `GetSystemPowerStatus`, native `IOCTL_BATTERY_QUERY_INFORMATION` & `IOCTL_BATTERY_QUERY_STATUS` (battery health %, cycles, live W discharge), and 7-day Modern Standby S0ix Events `506`/`507` + `Power-Troubleshooter` wake sources.
  - **Domain 9 — Network & OS Reliability (`NET-001`, `REL-001`..`REL-003`):** `GetIfTable2` NIC link speed & packet error/discard audit, `GetExtendedTcpTable`, 14-day Storage Controller/NTFS errors (`7`, `51`, `55`, `153`), Application Crash/Hang clusters (`1000`, `1002`), Windows Defender (`MsMpEng.exe`) pressure, and WSL2 (`vmmem` + `.wslconfig`) audit.
- **Live Monitor Upgrade:** Added real-time 1 Hz **Kernel DPC & Interrupt Overhead (%)** KPI card and rolling 60-second `egui_plot` chart.
- **System Forensics Upgrade:** Added **Kernel, GPU & Display** and **Power, Network & Reliability** drill-down tabs.
- **Hardware Strip Upgrade:** Overview Dashboard now displays primary DXGI GPU adapter VRAM and live laptop battery health badges.
- **Backward-Compatible Snapshot Schema (`v2`):** JSON snapshots exported from `v0.1.0` deserialize cleanly in `v0.2.0` for Before/After comparison.

## [0.1.0] - 2026-12-30

### Added
- Initial pure-Rust Cargo Workspace (`winverdict-core`, `winverdict-collectors`, `winverdict-engine`, `winverdict-app`).
- 5 Core read-only Win32 diagnostic domains (Boot/Startup/Persistence, CPU/Topology/Throttling, Memory/SMBIOS Type 17/Leak Forensics, Live Process & I/O Profiler with EcoQoS, Storage Health/Latency/Hygiene).
- Native `egui` / `eframe` + `egui_plot` Desktop GUI, Before/After snapshot diffing, and anonymized JSON/Markdown/HTML report exports.

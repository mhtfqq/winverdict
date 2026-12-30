# Changelog

All notable changes to **WinVerdict** are documented in this file.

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

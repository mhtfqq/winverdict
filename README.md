# WinVerdict

> **Evidence-based Windows 11 performance auditor, bottleneck doctor, and safe opt-in remediator written in pure Rust.**

WinVerdict diagnoses real Windows 11 performance bottlenecks directly from native Win32, PDH, DXGI, COM, Event Log, and storage/battery IOCTL primitives—without PowerShell wrappers, without placebo Registry tweaks, and without touching system state during audits.

## Highlights

- **Diagnose-First, Zero Placebo:** 35 deterministic diagnostic rules across **9 Windows 11 domains**. Every verdict cites measurable proof (Event ID `100`/`101` boot delays in ms, hard page faults/sec, kernel pool bytes, SMBIOS Type 17 RAM configuration, disk latency ms, DPC/ISR overhead %, DXGI VRAM spillover, refresh-rate mismatches, or battery wear %).
- **Read-Only Audits by Default:** Auditing never mutates Registry keys, Windows Services, or user files.
- **Opt-In Safe Remediator (`winverdict-remediate`):** Strictly limited to `Safe`-tier actions (allowlisted cache/temp/Recycle Bin cleanup, moving files you selected to the Recycle Bin, reversible `HKCU\...\StartupApproved\Run` toggle identical to Task Manager, reversible `.wslconfig` memory cap generator, and optional `SRSetRestorePointW` System Restore Points). Every action requires a **Dry-Run Preview** and logs to a persistent JSON **Undo Journal** with 1-click **Rollback**.
- **Native Win32 in Pure Rust (`windows-rs`):** Direct Win32/PDH/DXGI/EventLog/COM/IOCTL calls with RAII handle cleanup and locale-invariant `PdhAddEnglishCounterW` queries (works on every Windows 11 display language).
- **Graceful Privilege Degradation:** Launches cleanly as a **Standard User** (`asInvoker`, no forced UAC prompt), with an optional **"Relaunch as Admin"** button for raw NVMe SMART/thermal IOCTLs and System Restore Points.
- **English, Indonesian and Thai:** Switch between `EN`, `ID` and `TH` in the toolbar. The interface, verdicts, recommendations and Markdown/HTML reports are translated; rule IDs and JSON stay language-neutral. Thai uses the fonts that ship with Windows.
- **History & Trends:** Every scan stores a small local summary. Charts show Health Score, boot duration, battery health and reclaimable storage over time.
- **From Finding to Fix:** "Preview Safe Fix ->" opens the matching dry run directly from a finding.
- **File Search:** Finds files and folders by name while you type, from an index in memory that stays current. Works as a Standard User.
- **Storage Analyzer:** Finds files with identical content, the largest files and the largest folders in a drive or folder you choose. Files you select go to the Recycle Bin after a preview, and at least one copy of every duplicate remains.
- **Shell Extension Auditor:** Lists third-party context menu and icon overlay DLLs that Explorer loads, including leftovers of uninstalled programs.
- **Optional Tray Mode:** Off by default. Keeps WinVerdict in the notification area, with optional alerts for hot drives (`>= 70 °C`, needs Administrator mode) and memory thrashing.
- **Lightweight Desktop GUI (`egui` / `eframe` + `egui_plot`):** Native GPU dashboard with 1 Hz rolling charts, a live process table, a one-click anonymized summary for forums and tickets, Before/After snapshot diffing, and anonymized JSON/Markdown/HTML report exports.
- **100% Offline:** Zero outbound network dependencies, zero telemetry. See [SECURITY.md](SECURITY.md) for the full Win32 API audit.

---

## All 9 Diagnostic Domains

1. **Boot, Startup & Persistence** — Diagnostics-Performance Event IDs `100` & `101`, Registry `Run` + `StartupApproved` state, Startup folders, third-party `AUTO_START` services, Task Scheduler 2.0 logon/boot/high-frequency tasks, and Explorer shell extensions.
2. **CPU, Topology & Throttling** — Physical/logical/hybrid P-core & E-core topology (`GetLogicalProcessorInformationEx`), processor MHz limits (`CallNtPowerInformation`), PDH frequency/queue contention, and neutral VBS/HVCI transparency.
3. **Memory & Leak Forensics** — Hard page faults/sec vs. harmless Standby caching, Commit Charge pressure, Kernel Non-Paged/Paged Pool leak detection, Handle/GDI/USER object leaks, and pure-Rust **SMBIOS Type 17** single-channel / underclocked RAM detection.
4. **Live Process & I/O Profiler** — Multi-second Win32 profiler measuring per-process CPU %, Private RAM, Disk Read/Write MB/s, Handle/GDI counts, and Windows 11 **EcoQoS / Efficiency Mode** status (automatically excluding WinVerdict's own PID).
5. **Storage Health, Latency & Hygiene** — Volume capacity & SSD <15% SLC degradation alerts, `IOCTL_STORAGE_QUERY_PROPERTY` Seek Penalty (HDD vs. SSD), TRIM & drive temperature probes, PDH disk read/write latency & queue depth, and parallel reclaimable cache/temp/dump/Recycle Bin breakdown.
6. **Kernel, Driver & Timer Latency** — PDH `% DPC Time` / `% Interrupt Time` / `DPCs Queued/sec`, read-only `NtQueryTimerResolution` sub-millisecond timer check, `EnumDeviceDrivers`, and 30-day WHEA-Logger / BugCheck `1001` / Kernel-Power `41` / Minidump forensics.
7. **GPU, VRAM & Display Pipeline** — DXGI `IDXGIAdapter3::QueryVideoMemoryInfo` (dedicated VRAM budget vs. shared system RAM spillover), `EnumDisplaySettingsW` refresh-rate mismatch detection (e.g., 144 Hz display stuck at 60 Hz), HAGS status, 30-day Display TDR Event `4101`, and `dwm.exe` memory tracking.
8. **Power, Battery & Modern Standby** — Active power scheme (`PowerGetActiveScheme`), battery capacity wear % & live wattage discharge (`IOCTL_BATTERY_QUERY_INFORMATION` / `IOCTL_BATTERY_QUERY_STATUS`), and 7-day Modern Standby (S0ix) Events `506`/`507` + wake sources.
9. **Network & OS Reliability** — Physical NIC link speeds & packet errors/discards (`GetIfTable2`), active TCP connections (`GetExtendedTcpTable`), 14-day Storage/NTFS error events (`7`, `51`, `55`, `153`), Application crash/hang storms (`1000`, `1002`), Defender (`MsMpEng.exe`) and WSL2 `.wslconfig` memory audit.

See [docs/rules-catalog.md](docs/rules-catalog.md) for the complete 35-rule reference.

---

## Building & Running

### Prerequisites
- Windows 11 (`x86_64` or `aarch64`)
- [Rust stable toolchain](https://rustup.rs/) (`1.95+`) with Visual Studio C++ Build Tools

### Launch Desktop GUI
```powershell
cargo run --release -p winverdict-app
```

### Headless CLI Export & Before/After Snapshot Comparison
The same executable supports scriptable CLI flags:
```powershell
# Run a quick read-only audit and export anonymized reports
winverdict.exe --scan --quick --anonymize --export-json before.json --export-md report.md --export-html report.html

# Write the Markdown and HTML reports in Indonesian (en, id or th)
winverdict.exe --scan --quick --lang id --export-md laporan.md --export-html laporan.html

# Compare two saved audit snapshots objectively
winverdict.exe --compare before.json after.json
```

### Quality Gates
```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## Workspace Structure

```text
winverdict/
├── crates/
│   ├── winverdict-core/        # Platform-agnostic domain models, translations, report & diff schemas
│   ├── winverdict-collectors/  # Safe RAII Win32/PDH/DXGI/EventLog/COM/IOCTL probes (9 domains)
│   ├── winverdict-engine/      # 35 deterministic rules, weighted scoring, diff, history & exporters
│   ├── winverdict-remediate/   # Opt-in Safe Remediator, allowlist, Dry-Run, Undo Journal & Restore Point
│   └── winverdict-app/         # Native egui/eframe desktop GUI + headless CLI flags
├── docs/
│   ├── architecture.md         # Layered design & Win32 FFI safety invariants
│   └── rules-catalog.md        # Complete 35-rule diagnostic catalog
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md                 # Complete Win32 API audit & offline guarantee
└── .github/workflows/          # CI & reproducible x64/ARM64 GitHub Release pipelines
```

---

## License

Dual-licensed under either of:
- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.

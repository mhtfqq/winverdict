# WinVerdict

> **Evidence-based Windows 11 performance auditor and bottleneck doctor written in pure Rust.**

WinVerdict diagnoses real Windows 11 performance bottlenecks directly from native Win32, PDH, COM, Event Log, and storage IOCTL primitives—without PowerShell wrappers, without placebo Registry tweaks, and without touching system state during audits.

## Why WinVerdict?

- **Diagnose-First, Zero Placebo:** Every finding (*Verdict*) cites concrete measurements (boot delay in ms from Event ID 101, hard page faults/sec, kernel non-paged pool bytes, SMBIOS Type 17 RAM configuration, disk latency ms, or process PID/I/O rates).
- **Read-Only by Default (`v0.1`):** Zero Registry mutations, zero deleted files, zero disabled services—100% safe to run on production or personal machines.
- **Native Win32 in Pure Rust (`windows-rs`):** Direct Win32/PDH/EventLog/COM/IOCTL calls with RAII handle cleanup and locale-invariant `PdhAddEnglishCounterW` queries (works accurately on every Windows 11 language).
- **Graceful Privilege Degradation:** Starts cleanly as a **Standard User** with no forced UAC prompt, while clearly marking deeper hardware probes that unlock via an optional **"Relaunch as Administrator"** button.
- **Ultra-Low Footprint Desktop GUI (`egui` / `eframe`):** Lightweight native GPU UI with real-time `egui_plot` charts, Before/After snapshot diffing, and privacy-redacted JSON/Markdown/HTML report exports.
- **100% Offline:** Zero outbound network dependencies, zero telemetry. See [SECURITY.md](SECURITY.md) for the complete Win32 API inventory.

---

## Diagnostic Domains (All 9 Active in `v0.2`)

1. **Boot, Startup & Persistence** — Diagnostics-Performance Event IDs `100` & `101`, Registry `Run` + `StartupApproved` state, Startup folders, third-party `AUTO_START` services, and Task Scheduler 2.0 logon/boot/high-frequency tasks.
2. **CPU, Topology & Throttling** — Physical/logical/hybrid P-core & E-core topology (`GetLogicalProcessorInformationEx`), processor MHz limits (`CallNtPowerInformation`), PDH frequency/queue contention, and neutral VBS/HVCI transparency.
3. **Memory & Leak Forensics** — Hard page faults/sec vs. harmless Standby caching, Commit Charge pressure, Kernel Non-Paged/Paged Pool leak detection, Handle/GDI/USER object leaks, and pure-Rust **SMBIOS Type 17** single-channel / underclocked RAM detection.
4. **Live Process & I/O Profiler** — Non-intrusive multi-second Win32 profiler measuring per-process CPU %, Private RAM, Disk Read/Write MB/s, Handle/GDI counts, and Windows 11 **EcoQoS / Efficiency Mode** status (automatically excluding WinVerdict's own PID).
5. **Storage Health, Latency & Hygiene** — Volume capacity & SSD <15% SLC degradation alerts, `IOCTL_STORAGE_QUERY_PROPERTY` Seek Penalty (HDD vs. SSD), TRIM & drive temperature probes, PDH disk read/write latency & queue depth, and parallel reclaimable cache/temp/dump/Recycle Bin breakdown.
6. **Kernel, Driver & Timer Latency** — PDH `% DPC Time` / `% Interrupt Time` / `DPCs Queued/sec`, read-only `NtQueryTimerResolution` sub-millisecond timer check, `EnumDeviceDrivers`, and 30-day WHEA-Logger / BugCheck `1001` / Kernel-Power `41` / Minidump forensics.
7. **GPU, VRAM & Display Pipeline** — DXGI `IDXGIAdapter3::QueryVideoMemoryInfo` (dedicated VRAM budget vs. shared system RAM spillover), `EnumDisplaySettingsW` refresh-rate mismatch detection (e.g., 144 Hz display stuck at 60 Hz), HAGS status, 30-day Display TDR Event `4101`, and `dwm.exe` memory tracking.
8. **Power, Battery & Modern Standby** — Active power scheme (`PowerGetActiveScheme`), battery capacity wear % & live wattage discharge (`IOCTL_BATTERY_QUERY_INFORMATION` / `IOCTL_BATTERY_QUERY_STATUS`), and 7-day Modern Standby (S0ix) Events `506`/`507` + wake sources.
9. **Network & OS Reliability** — Physical NIC link speeds & packet errors/discards (`GetIfTable2`), active TCP connections (`GetExtendedTcpTable`), 14-day Storage/NTFS error events (`7`, `51`, `55`, `153`), Application crash/hang storms (`1000`, `1002`), Defender (`MsMpEng.exe`) and WSL2 `.wslconfig` memory audit.

---

## Building from Source

### Prerequisites
- Windows 11 (`x86_64` or `aarch64`)
- [Rust stable toolchain](https://rustup.rs/) (`1.95+`) with MSVC Build Tools

### Run Desktop GUI
```powershell
cargo run --release -p winverdict-app
```

### Headless CLI Export & Snapshot Comparison
The same binary supports scriptable headless flags for automated benchmarking or before/after checks:
```powershell
# Run a quick audit and export anonymized Markdown & JSON
winverdict.exe --scan --quick --anonymize --export-json before.json --export-md report.md

# Compare two saved audit snapshots
winverdict.exe --compare before.json after.json
```

### Run Tests & Lints
```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

---

## Workspace Structure

```text
winverdict/
├── crates/
│   ├── winverdict-core/        # Platform-agnostic domain models, evidence, report & diff schemas
│   ├── winverdict-collectors/  # Safe RAII Win32/PDH/EventLog/COM/IOCTL probes
│   ├── winverdict-engine/      # Deterministic rule engine, weighted scoring, diff & exporters
│   └── winverdict-app/         # Native egui/eframe desktop GUI + headless CLI flags
├── docs/
│   └── architecture.md         # Internal design & Win32 safety invariants
├── SECURITY.md                 # Complete Win32 API audit & offline policy
└── .github/workflows/          # CI & reproducible x64/ARM64 release pipelines
```

---

## License

Dual-licensed under either of:
- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.

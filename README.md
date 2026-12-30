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

## Diagnostic Domains

### Active in `v0.1` Core
1. **Boot, Startup & Persistence** — Diagnostics-Performance Event IDs `100` & `101`, Registry `Run` + `StartupApproved` state, Startup folders, third-party `AUTO_START` services, and Task Scheduler 2.0 logon/boot/high-frequency tasks.
2. **CPU, Topology & Throttling** — Physical/logical/hybrid P-core & E-core topology (`GetLogicalProcessorInformationEx`), processor MHz limits (`CallNtPowerInformation`), PDH frequency/queue contention, and neutral VBS/HVCI transparency.
3. **Memory & Leak Forensics** — Hard page faults/sec vs. harmless Standby caching, Commit Charge pressure, Kernel Non-Paged/Paged Pool leak detection, Handle/GDI/USER object leaks, and pure-Rust **SMBIOS Type 17** single-channel / underclocked RAM detection.
4. **Live Process & I/O Profiler** — Non-intrusive multi-second Win32 profiler measuring per-process CPU %, Private RAM, Disk Read/Write MB/s, Handle/GDI counts, and Windows 11 **EcoQoS / Efficiency Mode** status (automatically excluding WinVerdict's own PID).
5. **Storage Health, Latency & Hygiene** — Volume capacity & SSD <15% SLC degradation alerts, `IOCTL_STORAGE_QUERY_PROPERTY` Seek Penalty (HDD vs. SSD), TRIM & drive temperature probes, PDH disk read/write latency & queue depth, and parallel reclaimable cache/temp/dump/Recycle Bin breakdown.

### Planned for `v0.2` Deep Scan
6. **Kernel, Driver & Timer Latency** — PDH `% DPC Time` / `% Interrupt Time`, `NtQueryTimerResolution` sub-2ms timer check, WHEA/BugCheck/Minidump forensics.
7. **GPU, VRAM & Display Pipeline** — DXGI dedicated VRAM overflow to shared RAM, GPU engine saturation, monitor refresh-rate mismatch (e.g. 144 Hz panel stuck at 60 Hz), TDR Event `4101`.
8. **Power, Battery & Modern Standby** — Active power scheme, battery wear % & live mW discharge (`IOCTL_BATTERY_QUERY_INFORMATION`), Modern Standby (S0ix) wake-drain Events `506/507`.
9. **Network & OS Reliability** — NIC errors/drops, Event Log crash/hang/disk-error storms (`1000`, `1002`, `7/51/153`), Defender (`MsMpEng`) and WSL2 `.wslconfig` memory audit.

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

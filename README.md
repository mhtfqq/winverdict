# WinVerdict

**Find out why Windows 11 is slow, with proof.** WinVerdict is an open-source performance auditor in pure Rust. It measures your PC with native Windows APIs, explains each finding with evidence, and changes nothing unless you confirm it.

[User guide](docs/user-guide.md) · [Rules catalog](docs/rules-catalog.md) · [Architecture](docs/architecture.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

![WinVerdict Overview with a Health Score and nine diagnostic domains](docs/images/overview.png)

*Screenshots show example data.*

## Highlights

- **Evidence, not guesses:** 35 deterministic rules in nine domains. Each finding shows the measured value and its threshold, such as boot delays in ms, hard page faults, disk latency or battery wear.
- **Read-only audits:** A scan never changes Registry keys, services or files.
- **File Search:** Finds files and folders by name while you type. On the test laptop, a word is found among 3.1 million names in about 6 ms once the drives are listed. No Administrator mode or background service is needed.
- **Storage Analyzer:** Finds files with identical content, the largest files and the largest folders. Files you select go to the Recycle Bin, and one copy of every duplicate remains.
- **Safe Remediator:** A few low-risk fixes, each with a dry-run preview. Changes to startup apps, `.wslconfig` and moved files can be rolled back. Cache cleanup is permanent.
- **History and comparison:** Trends over all scans, and an objective before/after comparison of two reports.
- **Three languages:** English, Indonesian and Thai, in the app and in reports.
- **Offline and private:** No telemetry and no networking library. Reports can be anonymized before you share them.
- **Standard User by default:** Administrator mode is optional and unlocks a few more measurements.

## Infographic

[![Infographic: how WinVerdict works, what the Health Score consists of, File Search, Storage Analyzer and safety](docs/images/infographic.png)](docs/images/infographic.png)

## Get started

1. Download the executable from the [releases page](../../releases), or [build it from source](#build-from-source).
2. Start it and choose **Quick Scan**.
3. Open **Findings Explorer** to see what slows the PC down and why.

WinVerdict needs Windows 11 and the [Microsoft Visual C++ Redistributable](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist), which many PCs already have. The [user guide](docs/user-guide.md) explains every tab, the command line and troubleshooting.

### Command line

```powershell
# Quick audit with anonymized reports
winverdict.exe --scan --quick --anonymize --export-json before.json --export-html report.html

# Compare two saved reports
winverdict.exe --compare before.json after.json
```

## The nine diagnostic domains

1. **Boot, Startup & Persistence** — Diagnostics-Performance Event IDs `100` & `101`, Registry `Run` + `StartupApproved` state, Startup folders, third-party `AUTO_START` services, Task Scheduler 2.0 logon/boot/high-frequency tasks, and Explorer shell extensions.
2. **CPU, Topology & Throttling** — Physical/logical/hybrid P-core & E-core topology (`GetLogicalProcessorInformationEx`), processor MHz limits (`CallNtPowerInformation`), PDH frequency/queue contention, and neutral VBS/HVCI transparency.
3. **Memory & Leak Forensics** — Hard page faults/sec vs. harmless Standby caching, Commit Charge pressure, Kernel Non-Paged/Paged Pool leak detection, Handle/GDI/USER object leaks, and pure-Rust **SMBIOS Type 17** single-channel / underclocked RAM detection.
4. **Live Process & I/O Profiler** — Multi-second Win32 profiler measuring per-process CPU %, Private RAM, Disk Read/Write MB/s, Handle/GDI counts, and Windows 11 **EcoQoS / Efficiency Mode** status (automatically excluding WinVerdict's own PID).
5. **Storage Health, Latency & Hygiene** — Volume capacity & SSD <15% SLC degradation alerts, `IOCTL_STORAGE_QUERY_PROPERTY` Seek Penalty (HDD vs. SSD), TRIM & drive temperature probes, PDH disk read/write latency & queue depth, and parallel reclaimable cache/temp/dump/Recycle Bin breakdown.
6. **Kernel, Driver & Timer Latency** — PDH `% DPC Time` / `% Interrupt Time` / `DPCs Queued/sec`, read-only `NtQueryTimerResolution` sub-millisecond timer check, `EnumDeviceDrivers`, and 30-day WHEA-Logger / BugCheck `1001` / Kernel-Power `41` / Minidump forensics.
7. **GPU, VRAM & Display Pipeline** — DXGI `IDXGIAdapter3::QueryVideoMemoryInfo` (dedicated VRAM budget vs. shared system RAM spillover), `EnumDisplaySettingsW` refresh-rate mismatch detection (e.g., 144 Hz display stuck at 60 Hz), HAGS status, 30-day Display TDR Event `4101`, and `dwm.exe` memory tracking.
8. **Power, Battery & Modern Standby** — Active power scheme (`PowerGetActiveScheme`), battery capacity wear % & live wattage discharge (`IOCTL_BATTERY_QUERY_INFORMATION` / `IOCTL_BATTERY_QUERY_STATUS`), and 7-day Modern Standby (S0ix) Events `506`/`507` + wake sources.
9. **Network & OS Reliability** — Physical NIC link speeds & packet errors/discards (`GetIfTable2`), active TCP connections (`GetExtendedTcpTable`), 14-day Storage/NTFS error events (`7`, `51`, `55`, `153`), Application crash/hang storms (`1000`, `1002`), Defender (`MsMpEng.exe`) and WSL2 `.wslconfig` memory audit.

The [rules catalog](docs/rules-catalog.md) lists all 35 rules with their thresholds and score impact.

## Build from source

You need Windows 11, the [Rust stable toolchain](https://rustup.rs/) (1.95 or later) and the Visual Studio C++ Build Tools.

```powershell
cargo build --release --locked -p winverdict-app
.\target\release\winverdict.exe
```

Run the same checks as the CI before you open a pull request:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Workspace structure

| Path | Content |
| :--- | :--- |
| `crates/winverdict-core` | Data models, translations, report and comparison schemas |
| `crates/winverdict-collectors` | Read-only Windows probes, File Search index and storage scanner |
| `crates/winverdict-engine` | The 35 rules, scoring, comparison, history and exports |
| `crates/winverdict-remediate` | Opt-in fixes, dry runs and the Undo Journal |
| `crates/winverdict-app` | Desktop app (`egui`) and command line |
| `docs/` | User guide, architecture, rules catalog and images |

See [CONTRIBUTING.md](CONTRIBUTING.md) to take part and [SECURITY.md](SECURITY.md) for the full list of Windows APIs.

## License

Dual-licensed under either of:
- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.

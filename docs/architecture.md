# WinVerdict Architecture

## Layered Workspace Design

WinVerdict is structured as five focused crates to maintain a strict boundary between unsafe Windows FFI calls, deterministic diagnostic logic, opt-in safe remediation, and immediate-mode GUI rendering:

1. **`winverdict-core`**
   - Pure Rust data models (`TelemetrySnapshot`, `AuditReport`, `Finding`, `EvidenceItem`, `SnapshotDiff`).
   - Versioned backward-compatible snapshot schema (`SNAPSHOT_SCHEMA_VERSION = 2`) for reliable before/after diffing across app updates.
   - Zero Windows API dependencies so tests and tooling remain portable.

2. **`winverdict-collectors`**
   - All read-only `unsafe` Win32 calls live inside this crate.
   - Every native resource is owned by an RAII guard (`OwnedHandle`, `OwnedScHandle`, `OwnedRegKey`, `OwnedEvtHandle`, `PdhQuery`) implementing `Drop`.
   - PDH performance queries always use `PdhAddEnglishCounterW` to remain unaffected by localized Windows display languages.
   - Every collector honors an `Arc<AtomicBool>` cancellation handle and produces a `ProbeOutcome<T>` (`Ok`, `Partial`, `RequiresElevation`, `Unsupported`, `Failed`).

3. **`winverdict-engine`**
   - Evaluates 34 stateless `DiagnosticRule` implementations across all 9 domains against a captured `TelemetrySnapshot`.
   - Applies bounded per-rule score deductions per domain, then computes a weighted overall Health Score re-normalized across available domains.
   - Provides snapshot diffing (`compare_reports`) and anonymized JSON, Markdown, and self-contained HTML exporters.

4. **`winverdict-remediate`**
   - Strictly isolated opt-in crate for `Safe`-tier actions only.
   - Enforces a hard path allowlist (rejecting arbitrary paths and `..` traversal) for cache cleanup, uses Windows 11's native reversible `HKCU\...\StartupApproved\Run` binary flag for user startup toggling, preserves unrelated lines in `%USERPROFILE%\.wslconfig`, and records every action in `%LOCALAPPDATA%\WinVerdict\undo_journal.json` for 1-click lossless rollback.

5. **`winverdict-app`**
   - Built with `eframe`, `egui`, and `egui_plot` with a pure-Rust procedural app icon and embedded `asInvoker` PerMonitorV2 DPI manifest.
   - Background scans run on a worker thread streaming `ScanProgressEvent` updates over `crossbeam-channel`, keeping the UI strictly non-blocking.
   - The 1 Hz `LiveSampler` thread runs only while the **Live Monitor** tab is open and stops automatically when navigating away.

## Testing Strategy

- **Rule Engine & Diff Tests (`crates/winverdict-engine/tests/engine_tests.rs`):** Deterministic golden snapshot fixtures validating healthy systems, multi-bottleneck degradation, weighted score re-normalization, before/after recovery diffs, and export privacy redaction.
- **SMBIOS Type 17 Binary Parser Tests (`crates/winverdict-collectors/tests/smbios_tests.rs`):** Validates raw DMTF SMBIOS table decoding and guarantees malformed/truncated tables never panic.

# WinVerdict Architecture

## Layered Workspace Design

WinVerdict is structured as four focused crates to maintain a strict boundary between unsafe Windows FFI calls, deterministic diagnostic logic, and immediate-mode GUI rendering:

1. **`winverdict-core`**
   - Pure Rust data models (`TelemetrySnapshot`, `AuditReport`, `Finding`, `EvidenceItem`, `SnapshotDiff`).
   - Versioned snapshot schema (`SNAPSHOT_SCHEMA_VERSION = 1`) for reliable before/after diffing across app updates.
   - Zero Windows API dependencies so tests and tooling remain portable.

2. **`winverdict-collectors`**
   - All `unsafe` Win32 calls live exclusively inside this crate.
   - Every native resource is owned by an RAII guard (`OwnedHandle`, `OwnedScHandle`, `OwnedRegKey`, `OwnedEvtHandle`, `PdhQuery`) implementing `Drop`.
   - PDH performance queries always use `PdhAddEnglishCounterW` to remain unaffected by localized Windows display languages.
   - Every collector honors an `Arc<AtomicBool>` cancellation handle and produces a `ProbeOutcome<T>` (`Ok`, `Partial`, `RequiresElevation`, `Unsupported`, `Failed`).

3. **`winverdict-engine`**
   - Evaluates stateless `DiagnosticRule` implementations against a captured `TelemetrySnapshot`.
   - Applies bounded per-rule score deductions per domain, then computes a weighted overall Health Score re-normalized across available domains (so `Unsupported` or skipped domains never penalize the score).
   - Provides snapshot diffing (`compare_reports`) and anonymized JSON, Markdown, and self-contained HTML exporters.

4. **`winverdict-app`**
   - Built with `eframe`, `egui`, and `egui_plot`.
   - Background scans run on a worker thread streaming `ScanProgressEvent` updates over `crossbeam-channel`, keeping the UI strictly non-blocking.
   - The 1 Hz `LiveSampler` thread runs only while the **Live Monitor** tab is open and sleeps/pauses automatically when navigating away.

## Testing Strategy

- **Rule Engine & Diff Tests (`crates/winverdict-engine/tests/engine_tests.rs`):** Deterministic golden snapshot fixtures validating healthy systems, multi-bottleneck degradation, weighted score re-normalization, before/after recovery diffs, and export privacy redaction.
- **SMBIOS Type 17 Binary Parser Tests (`crates/winverdict-collectors/tests/smbios_tests.rs`):** Validates raw DMTF SMBIOS table decoding and guarantees malformed/truncated tables never panic.

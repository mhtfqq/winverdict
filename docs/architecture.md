# WinVerdict Architecture

## Layered Workspace Design

WinVerdict is structured as five focused crates to maintain a strict boundary between unsafe Windows FFI calls, deterministic diagnostic logic, opt-in safe remediation, and immediate-mode GUI rendering:

1. **`winverdict-core`**
   - Pure Rust data models (`TelemetrySnapshot`, `AuditReport`, `Finding`, `EvidenceItem`, `SnapshotDiff`).
   - Type-safe localization (`i18n`): the `Msg` and `FindingKey` catalogs are declared by macros that require an English, Indonesian and Thai text per entry, so a missing translation is a compile error.
   - Shared helpers for atomic file writes, size-limited reads and the exact-match allowlist of `ms-settings:` links.
   - Versioned backward-compatible snapshot schema (`SNAPSHOT_SCHEMA_VERSION = 2`) for reliable before/after diffing across app updates.
   - Zero Windows API dependencies so tests and tooling remain portable.

2. **`winverdict-collectors`**
   - All read-only `unsafe` Win32 calls live inside this crate.
   - Every native resource is owned by an RAII guard (`OwnedHandle`, `OwnedScHandle`, `OwnedRegKey`, `OwnedEvtHandle`, `PdhQuery`) implementing `Drop`.
   - PDH performance queries always use `PdhAddEnglishCounterW` to remain unaffected by localized Windows display languages.
   - The optional tray icon lives in `win32::tray` on its own thread with a hidden window that sleeps in `GetMessageW`.
   - Every collector honors an `Arc<AtomicBool>` cancellation handle and produces a `ProbeOutcome<T>` (`Ok`, `Partial`, `RequiresElevation`, `Unsupported`, `Failed`).
   - `search/` answers File Search. One thread per fixed drive lists all folders once and then applies `ReadDirectoryChangesW` notifications (`win32/watch.rs`); if notifications are lost, the drive is listed again. The index stores 20 bytes plus the name per entry and is searched in parallel. A stored index answers searches until the new listing is complete.
   - `space.rs` is the scanner of the Storage Analyzer. It lists folders with four threads, rules out most duplicate candidates with three 64 KB samples per file, and hashes the remaining files completely with SHA-256. It is not part of an audit.

3. **`winverdict-engine`**
   - Evaluates 35 stateless `DiagnosticRule` implementations across all 9 domains against a captured `TelemetrySnapshot`.
   - Applies bounded per-rule score deductions per domain, then computes a weighted overall Health Score re-normalized across available domains.
   - Provides snapshot diffing (`compare_reports`), which matches findings by rule variant and affected object rather than by text.
   - Stores compact scan summaries (`HistoryStore`) with a configurable retention.
   - Exports JSON, Markdown and self-contained HTML. Anonymization works on the typed report before rendering, so every format is redacted the same way.

4. **`winverdict-remediate`**
   - Strictly isolated opt-in crate for `Safe`-tier actions only.
   - Enforces a hard path allowlist (rejecting arbitrary paths and `..` traversal) for cache cleanup, uses Windows 11's native reversible `HKCU\...\StartupApproved\Run` binary flag for user startup toggling, preserves unrelated lines in `%USERPROFILE%\.wslconfig`, and records every action in `%LOCALAPPDATA%\WinVerdict\undo_journal.json` for 1-click lossless rollback.
   - The previous state is journaled before a change is made, so a crash can never leave an unrecorded change. Files moved to the Recycle Bin are the exception: Windows reports their new location only afterwards. If the app ends in between, Explorer can still restore them.
   - `recycle.rs` moves files the user selected to the Recycle Bin through `IFileOperation`. A progress sink aborts every operation that would delete permanently.

5. **`winverdict-app`**
   - Built with `eframe`, `egui`, and `egui_plot` with a pure-Rust procedural app icon and embedded `asInvoker` PerMonitorV2 DPI manifest.
   - Background scans run on a worker thread streaming `ScanProgressEvent` updates over `crossbeam-channel`, keeping the UI strictly non-blocking.
   - Contains no `unsafe` code (`#![forbid(unsafe_code)]`).
   - The live thread (counters every second, processes every two seconds) runs only while the **Live Monitor** tab is visible.
   - Dry runs, remediation and rollback run on a worker thread, one at a time.
   - Rendering: Direct3D 12 on the integrated GPU with small memory blocks, OpenGL as fallback. Vulkan is excluded because outdated Intel drivers crash inside it. A covered or hidden window is not redrawn.
   - Fonts: egui's built-in fonts, with `leelawui.ttf`, `tahoma.ttf` or `segoeui.ttf` from the Windows font folder as fallback for Thai.

## Data Flow

```mermaid
flowchart LR
    win["Windows APIs"] --> collectors
    collectors -- TelemetrySnapshot --> engine
    engine -- AuditReport --> app
    app -- confirmed preview --> remediate
    remediate -- previous state --> journal["Undo Journal"]
    collectors -- names and files --> app
    engine --> exports["JSON, Markdown, HTML"]
```

All five crates share the types of `winverdict-core`.

## Language-Invariant Data

Snapshots store the canonical English text of each finding together with a stable `variant` key and its parameters. Reports are localized only when they are displayed or rendered as Markdown/HTML. JSON exports, rule IDs and Before/After matching are therefore identical in every language, and a report saved in Thai can be compared with one saved in English. Findings from version 1.0 snapshots have no variant key; they keep their stored English text and are matched by rule ID.

## Files Written by WinVerdict

All of them are in `%LOCALAPPDATA%\WinVerdict\` and are written atomically.

| File | Content |
| :--- | :--- |
| `settings.json` | Language, theme, history retention, tray options |
| `history\scan-*.json` | One summary per scan: time, scores, boot duration, battery health, reclaimable bytes and rule IDs. No names or paths. |
| `undo_journal.json` | Previous state of every remediation action |
| `search_index\*.index` | File and folder names per fixed drive, created when File Search is first opened |

## Testing Strategy

- **Rule Engine & Diff Tests (`crates/winverdict-engine/tests/engine_tests.rs`):** Deterministic golden snapshot fixtures validating healthy systems, multi-bottleneck degradation, weighted score re-normalization, before/after recovery diffs, and export privacy redaction.
- **SMBIOS Type 17 Binary Parser Tests (`crates/winverdict-collectors/tests/smbios_tests.rs`):** Validates raw DMTF SMBIOS table decoding and guarantees malformed/truncated tables never panic.
- **Localization Tests (`winverdict-core/src/i18n`, `winverdict-app/src/fonts.rs`):** Every message and finding has a non-empty text with matching placeholders in all three languages, and every character has a glyph in the configured fonts.
- **Remediation Tests (`crates/winverdict-remediate/tests/remediate_tests.rs`):** Dry runs change nothing, rollbacks restore the exact previous bytes, and stale or tampered inputs are refused.
- **Recycle Bin Tests (`crates/winverdict-remediate/tests/recycle_tests.rs`, `ui_tests.rs`):** Move small files created by the tests to the real Recycle Bin and restore them, and check that protected, changed, locked and last-copy files stay where they are.
- **App Tests (`crates/winverdict-app/src`):** Settings persistence, the link from findings to safe fixes, alert hysteresis and layout helpers.
- **View Tests (`crates/winverdict-app/src/ui_tests.rs`):** Run every view without a window in all three languages, both themes and the smallest window size. A character without a glyph fails the test. Set `WINVERDICT_SCREENSHOTS` to a folder to also save each view as a PNG file.

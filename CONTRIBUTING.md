# Contributing to WinVerdict

Thank you for your interest in contributing to **WinVerdict**!

## Guiding Principles

Before opening a Pull Request, please keep our core engineering tenets in mind:

1. **Evidence Over Opinion:** Every diagnostic rule must be backed by verifiable telemetry (ms, MB, fault rates, Event IDs, or hardware descriptors). We do not accept placebo "FPS boost" tweaks or unverified Registry hacks.
2. **Read-Only Safety:** Collectors must strictly use read-only Win32 flags (`KEY_READ`, `PROCESS_QUERY_LIMITED_INFORMATION`, `SC_MANAGER_ENUMERATE_SERVICE`, etc.).
3. **Strict `unsafe` Isolation:** All `unsafe` Win32 calls belong inside `crates/winverdict-collectors`. Every raw Win32 handle must be owned by an RAII drop guard.
4. **Locale Invariance:** Always use `PdhAddEnglishCounterW` so performance queries work on every Windows 11 language.
5. **Deterministic Testing:** Every new diagnostic rule in `winverdict-engine` must include unit tests covering both healthy and degraded snapshot fixtures.

## Development Workflow

```powershell
# Format code
cargo fmt --all

# Run clippy with strict warnings
cargo clippy --workspace --all-targets -- -D warnings

# Run all unit & integration tests
cargo test --workspace

# Run the desktop GUI
cargo run -p winverdict-app
```

## Adding a New Diagnostic Rule

1. Add any required raw telemetry fields to `crates/winverdict-core/src/snapshot.rs`.
2. Populate them cleanly inside the corresponding domain collector in `crates/winverdict-collectors/src/`.
3. Implement `DiagnosticRule` inside `crates/winverdict-engine/src/rules/` with a stable rule ID (e.g., `KERN-001`), register it in `rules/mod.rs`, and document it in `docs/rules-catalog.md`.
4. Add unit tests in `crates/winverdict-engine/tests/engine_tests.rs`.

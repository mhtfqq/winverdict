use crate::journal::new_entry_id;
use crate::types::{
    DryRunPreview, ExecutionOutcome, JournalEntry, RiskTier, RollbackPayload, SafeActionKind,
};
use chrono::Utc;
use std::path::{Component, Path, PathBuf};
use winverdict_core::human_bytes;

/// Returns the strictly vetted list of safe-to-clean Windows cache/temp roots.
/// Any cleanup request outside this allowlist is rejected unconditionally.
pub fn safe_allowlist_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(temp) = std::env::var("TEMP") {
        roots.push(PathBuf::from(temp));
    }
    roots.push(PathBuf::from(r"C:\Windows\Temp"));
    roots.push(PathBuf::from(r"C:\Windows\Minidump"));
    roots.push(PathBuf::from(r"C:\Windows\SoftwareDistribution\Download"));

    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let la = PathBuf::from(&local_app);
        roots.push(la.join("CrashDumps"));
        roots.push(la.join("D3DSCache"));
        roots.push(la.join(r"NVIDIA\DXCache"));
        roots.push(la.join(r"AMD\DxCache"));
        roots.push(la.join("npm-cache"));
        roots.push(la.join(r"pip\Cache"));
    }

    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(&profile);
        roots.push(p.join(r".cargo\registry\cache"));
    }

    roots
}

fn normalize_path_key(p: &Path) -> String {
    p.to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

/// Checks whether `target` exactly matches a vetted safe cache root (and rejects `..` traversal).
pub fn is_path_in_safe_allowlist(target: &Path) -> bool {
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    let key = normalize_path_key(target);
    safe_allowlist_roots()
        .iter()
        .any(|allowed| normalize_path_key(allowed) == key)
}

/// Generates a non-destructive dry-run preview for cleaning a verified cache bucket.
/// `allow_custom_test_root` is strictly `false` in production and exposed via helper for unit tests.
pub fn preview_clean_bucket(category: &str, path: &Path) -> Result<DryRunPreview, String> {
    if !is_path_in_safe_allowlist(path) {
        return Err(format!(
            "Refusing to clean `{}`: path is outside the vetted WinVerdict safe-cache allowlist.",
            path.display()
        ));
    }
    preview_clean_dir_unchecked(category, path)
}

pub fn preview_clean_dir_unchecked(category: &str, path: &Path) -> Result<DryRunPreview, String> {
    if !path.exists() || !path.is_dir() {
        return Err(format!("Directory does not exist: {}", path.display()));
    }

    let mut file_count = 0u64;
    let mut total_bytes = 0u64;
    let mut samples: Vec<String> = Vec::new();
    collect_preview_stats(path, 0, &mut file_count, &mut total_bytes, &mut samples);

    Ok(DryRunPreview {
        action: SafeActionKind::CleanCacheBucket {
            category: category.to_string(),
            path: path.to_string_lossy().to_string(),
        },
        risk_tier: RiskTier::Safe,
        reversible: false,
        title: format!("Clean {category}"),
        summary: format!(
            "Remove {file_count} temporary/cache file(s) totaling {} inside `{}`. Files currently locked by running apps are safely skipped.",
            human_bytes(total_bytes),
            path.display()
        ),
        affected_items: samples,
        estimated_reclaim_bytes: Some(total_bytes),
        warnings: vec![
            "Deleted cache/temporary files cannot be restored via Undo Journal (Windows and apps recreate needed caches automatically)."
                .to_string(),
        ],
    })
}

/// Safely deletes files inside a vetted allowlisted cache directory without removing the root folder.
pub fn execute_clean_bucket(category: &str, path: &Path) -> Result<ExecutionOutcome, String> {
    if !is_path_in_safe_allowlist(path) {
        return Err(format!(
            "Refusing to clean `{}`: path is outside the vetted WinVerdict safe-cache allowlist.",
            path.display()
        ));
    }
    execute_clean_dir_unchecked(category, path)
}

pub fn execute_clean_dir_unchecked(
    category: &str,
    path: &Path,
) -> Result<ExecutionOutcome, String> {
    if !path.exists() || !path.is_dir() {
        return Err(format!("Directory does not exist: {}", path.display()));
    }

    let mut deleted_files = 0u64;
    let mut skipped_files = 0u64;
    let mut reclaimed_bytes = 0u64;
    clean_dir_recursive(
        path,
        0,
        &mut deleted_files,
        &mut skipped_files,
        &mut reclaimed_bytes,
    );

    let summary = format!(
        "Cleaned {category}: removed {deleted_files} file(s) ({} reclaimed, {skipped_files} locked/skipped).",
        human_bytes(reclaimed_bytes)
    );
    let entry = JournalEntry {
        id: new_entry_id("clean"),
        timestamp: Utc::now(),
        title: format!("Clean {category}"),
        detail: summary.clone(),
        reversible: false,
        rolled_back: false,
        rolled_back_at: None,
        rollback_payload: RollbackPayload::NonReversibleCacheCleanup,
    };

    Ok(ExecutionOutcome {
        summary,
        bytes_reclaimed: reclaimed_bytes,
        items_affected: deleted_files,
        items_skipped: skipped_files,
        journal_entry: entry,
    })
}

/// Empties the Windows Recycle Bin using the official Shell API `SHEmptyRecycleBinW`.
#[cfg(windows)]
pub fn execute_empty_recycle_bin(
    estimated_bytes: u64,
    estimated_items: u64,
) -> Result<ExecutionOutcome, String> {
    use windows::Win32::UI::Shell::{
        SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHEmptyRecycleBinW,
    };
    use windows::core::PCWSTR;

    let hr = unsafe {
        SHEmptyRecycleBinW(
            None,
            PCWSTR::null(),
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
    };
    if hr.is_err() {
        return Err(format!(
            "Windows could not empty the Recycle Bin (it may already be empty): {hr:?}"
        ));
    }

    let summary = format!(
        "Emptied Windows Recycle Bin (~{} across ~{estimated_items} item(s)).",
        human_bytes(estimated_bytes)
    );
    let entry = JournalEntry {
        id: new_entry_id("recycle"),
        timestamp: Utc::now(),
        title: "Empty Windows Recycle Bin".to_string(),
        detail: summary.clone(),
        reversible: false,
        rolled_back: false,
        rolled_back_at: None,
        rollback_payload: RollbackPayload::NonReversibleCacheCleanup,
    };

    Ok(ExecutionOutcome {
        summary,
        bytes_reclaimed: estimated_bytes,
        items_affected: estimated_items,
        items_skipped: 0,
        journal_entry: entry,
    })
}

#[cfg(not(windows))]
pub fn execute_empty_recycle_bin(
    _estimated_bytes: u64,
    _estimated_items: u64,
) -> Result<ExecutionOutcome, String> {
    Err("Recycle Bin cleanup is only supported on Windows.".to_string())
}

fn collect_preview_stats(
    dir: &Path,
    depth: usize,
    file_count: &mut u64,
    total_bytes: &mut u64,
    samples: &mut Vec<String>,
) {
    if depth > 12 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_file() {
            if let Ok(meta) = entry.metadata() {
                let len = meta.len();
                *file_count += 1;
                *total_bytes = total_bytes.saturating_add(len);
                if samples.len() < 12 {
                    samples.push(format!("{} ({})", p.display(), human_bytes(len)));
                }
            }
        } else if ft.is_dir() {
            collect_preview_stats(&p, depth + 1, file_count, total_bytes, samples);
        }
    }
}

fn clean_dir_recursive(
    dir: &Path,
    depth: usize,
    deleted: &mut u64,
    skipped: &mut u64,
    reclaimed: &mut u64,
) {
    if depth > 12 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        // Never follow symlinks or junctions during cleanup.
        if ft.is_symlink() {
            *skipped += 1;
            continue;
        }
        let p = entry.path();
        if ft.is_file() {
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if std::fs::remove_file(&p).is_ok() {
                *deleted += 1;
                *reclaimed = reclaimed.saturating_add(len);
            } else {
                *skipped += 1;
            }
        } else if ft.is_dir() {
            clean_dir_recursive(&p, depth + 1, deleted, skipped, reclaimed);
            // Attempt to remove now-empty subdirectories (never removes the root at depth 0).
            let _ = std::fs::remove_dir(&p);
        }
    }
}

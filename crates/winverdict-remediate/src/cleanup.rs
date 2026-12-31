use crate::types::{ActionStats, DryRunPreview, RemediationError, SafeActionKind};
use std::fs::{DirEntry, File, OpenOptions};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};
use winverdict_core::paths::user_temp_dir;
use winverdict_core::{Msg, human_bytes};

const MAX_DEPTH: usize = 12;
const MAX_SAMPLES: usize = 12;
/// Running installers and updates keep unlocked files in the shared temporary folders.
const RECENT_FILE_AGE: Duration = Duration::from_secs(24 * 3600);

#[cfg(windows)]
fn windows_dir() -> PathBuf {
    use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if len == 0 || len >= buf.len() {
        PathBuf::from(r"C:\Windows")
    } else {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
    }
}

#[cfg(not(windows))]
fn windows_dir() -> PathBuf {
    PathBuf::from(r"C:\Windows")
}

struct CacheRoot {
    path: PathBuf,
    min_age: Duration,
}

/// Returns the strictly vetted list of safe-to-clean Windows cache/temp roots.
/// Any cleanup request outside this allowlist is rejected unconditionally.
fn cache_roots() -> Vec<CacheRoot> {
    let windows = windows_dir();
    let mut roots = Vec::new();
    let mut add = |path: PathBuf, min_age| roots.push(CacheRoot { path, min_age });

    if let Some(temp) = user_temp_dir(&windows) {
        add(temp, RECENT_FILE_AGE);
    }
    add(windows.join("Temp"), RECENT_FILE_AGE);
    add(
        windows.join(r"SoftwareDistribution\Download"),
        RECENT_FILE_AGE,
    );
    add(windows.join("Minidump"), Duration::ZERO);

    let env_dir = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    if let Some(local) = env_dir("LOCALAPPDATA") {
        for sub in [
            "CrashDumps",
            "D3DSCache",
            r"NVIDIA\DXCache",
            r"AMD\DxCache",
            "npm-cache",
            r"pip\Cache",
        ] {
            add(local.join(sub), Duration::ZERO);
        }
    }
    if let Some(profile) = env_dir("USERPROFILE") {
        add(profile.join(r".cargo\registry\cache"), Duration::ZERO);
    }
    roots
}

fn normalize_path_key(p: &Path) -> String {
    p.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn vetted_root(target: &Path) -> Option<CacheRoot> {
    if target.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    let key = normalize_path_key(target);
    cache_roots()
        .into_iter()
        .find(|root| normalize_path_key(&root.path) == key)
}

/// Checks whether `target` exactly matches a vetted safe cache root (and rejects `..` traversal).
pub fn is_path_in_safe_allowlist(target: &Path) -> bool {
    vetted_root(target).is_some()
}

/// Lists what cleaning a vetted cache folder would remove without changing anything.
pub fn preview_clean_bucket(
    category: &str,
    path: &Path,
) -> Result<DryRunPreview, RemediationError> {
    let root = vetted_root(path)
        .ok_or_else(|| RemediationError::with(Msg::ErrOutsideAllowlist, path.display()))?;
    let mut samples = Vec::new();
    let stats = walk_root(&root, |entry, len| {
        if samples.len() < MAX_SAMPLES {
            samples.push(format!("{} ({})", entry.path().display(), human_bytes(len)));
        }
        true
    })?;
    let mut preview = DryRunPreview::new(
        SafeActionKind::CleanCacheBucket {
            category: category.to_string(),
            path: path.to_string_lossy().into_owned(),
        },
        path.display().to_string(),
        samples,
    );
    preview.stats = stats;
    Ok(preview)
}

/// Deletes files inside a vetted cache folder, keeping the folder itself.
pub(crate) fn clean_bucket(path: &Path) -> Result<ActionStats, RemediationError> {
    let root = vetted_root(path)
        .ok_or_else(|| RemediationError::with(Msg::ErrOutsideAllowlist, path.display()))?;
    clean_root(&root)
}

fn clean_root(root: &CacheRoot) -> Result<ActionStats, RemediationError> {
    walk_root(root, |entry, _| std::fs::remove_file(entry.path()).is_ok())
}

/// Opens a directory so that it can be neither deleted nor renamed while its content is processed.
///
/// `C:\Windows\Temp` is writable by every user. Without the lock, a folder could be swapped for a
/// junction between the link check and the deletion, redirecting an elevated cleanup elsewhere.
#[cfg(windows)]
fn lock_directory(dir: &Path) -> Option<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_READ_WRITE: u32 = 0x3;

    let handle = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)
        .ok()?;
    let file_type = handle.metadata().ok()?.file_type();
    (file_type.is_dir() && !file_type.is_symlink()).then_some(handle)
}

#[cfg(not(windows))]
fn lock_directory(dir: &Path) -> Option<File> {
    let is_dir = dir.symlink_metadata().is_ok_and(|m| m.is_dir());
    is_dir
        .then(|| OpenOptions::new().read(true).open(dir).ok())
        .flatten()
}

/// Calls `visit` for every eligible file. A `false` result counts the file as skipped.
fn walk_root(
    root: &CacheRoot,
    mut visit: impl FnMut(&DirEntry, u64) -> bool,
) -> Result<ActionStats, RemediationError> {
    let lock = lock_directory(&root.path)
        .ok_or_else(|| RemediationError::with(Msg::ErrDirectoryUnavailable, root.path.display()))?;
    let mut stats = ActionStats::default();
    walk(&root.path, root.min_age, 0, &mut stats, &mut visit);
    drop(lock);
    Ok(stats)
}

/// Archive tools restore old modification times, so the creation time counts as well.
fn is_older_than(meta: &std::fs::Metadata, min_age: Duration) -> bool {
    if min_age.is_zero() {
        return true;
    }
    let newest = [meta.modified(), meta.created()]
        .into_iter()
        .flatten()
        .max();
    newest
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age >= min_age)
}

fn walk(
    dir: &Path,
    min_age: Duration,
    depth: usize,
    stats: &mut ActionStats,
    visit: &mut dyn FnMut(&DirEntry, u64) -> bool,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        // Links and junctions are never followed.
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let path = entry.path();
            if depth < MAX_DEPTH
                && let Some(lock) = lock_directory(&path)
            {
                let before = stats.items;
                walk(&path, min_age, depth + 1, stats, visit);
                drop(lock);
                // Only prunes folders this run emptied; fails harmlessly during a preview.
                if stats.items > before {
                    prune_if_empty(&path);
                }
            }
        } else if let Ok(meta) = entry.metadata() {
            if is_older_than(&meta, min_age) && visit(&entry, meta.len()) {
                stats.items += 1;
                stats.bytes = stats.bytes.saturating_add(meta.len());
            } else {
                stats.skipped += 1;
            }
        }
    }
}

/// `remove_dir` refuses to delete a directory that still has content.
fn prune_if_empty(dir: &Path) {
    let _ = std::fs::remove_dir(dir);
}

/// Previews emptying the Recycle Bin of all drives.
#[cfg(windows)]
pub fn preview_empty_recycle_bin() -> Result<DryRunPreview, RemediationError> {
    use windows::Win32::UI::Shell::{SHQUERYRBINFO, SHQueryRecycleBinW};
    use windows::core::PCWSTR;

    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    unsafe { SHQueryRecycleBinW(PCWSTR::null(), &mut info) }
        .map_err(|e| RemediationError::with(Msg::ErrRecycleBin, e))?;
    let mut preview = DryRunPreview::new(
        SafeActionKind::EmptyRecycleBin,
        "Windows Recycle Bin".to_string(),
        Vec::new(),
    );
    preview.stats = ActionStats {
        items: info.i64NumItems.max(0) as u64,
        skipped: 0,
        bytes: info.i64Size.max(0) as u64,
    };
    Ok(preview)
}

/// Empties the Windows Recycle Bin using the official Shell API `SHEmptyRecycleBinW`.
#[cfg(windows)]
pub(crate) fn empty_recycle_bin() -> Result<(), RemediationError> {
    use windows::Win32::UI::Shell::{
        SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHEmptyRecycleBinW,
    };
    use windows::core::PCWSTR;

    unsafe {
        SHEmptyRecycleBinW(
            None,
            PCWSTR::null(),
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
    }
    .map_err(|e| RemediationError::with(Msg::ErrRecycleBin, e))
}

#[cfg(not(windows))]
pub fn preview_empty_recycle_bin() -> Result<DryRunPreview, RemediationError> {
    Err(RemediationError::new(Msg::ErrUnsupported))
}

#[cfg(not(windows))]
pub(crate) fn empty_recycle_bin() -> Result<(), RemediationError> {
    Err(RemediationError::new(Msg::ErrUnsupported))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn test_root(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("winverdict_clean_{name}_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        std::fs::write(dir.join("a.tmp"), vec![1u8; 1024]).unwrap();
        std::fs::write(dir.join(r"nested\b.log"), vec![2u8; 2048]).unwrap();
        dir
    }

    #[test]
    fn dry_run_changes_nothing_and_execution_reclaims_files() {
        let dir = test_root("basic");
        std::fs::create_dir(dir.join("already_empty")).unwrap();
        let root = CacheRoot {
            path: dir.clone(),
            min_age: Duration::ZERO,
        };

        let preview = walk_root(&root, |_, _| true).unwrap();
        assert_eq!((preview.items, preview.bytes), (2, 3072));
        assert!(dir.join("a.tmp").exists() && dir.join(r"nested\b.log").exists());

        let done = clean_root(&root).unwrap();
        assert_eq!(done, preview);
        assert!(dir.exists() && !dir.join("nested").exists());
        assert!(dir.join("already_empty").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn recent_and_locked_files_are_kept() {
        let dir = test_root("recent");
        let recent = CacheRoot {
            path: dir.clone(),
            min_age: RECENT_FILE_AGE,
        };
        let stats = clean_root(&recent).unwrap();
        assert_eq!((stats.items, stats.skipped), (0, 2));

        use std::os::windows::fs::OpenOptionsExt;
        let held = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.join("a.tmp"))
            .unwrap();
        let all = CacheRoot {
            path: dir.clone(),
            min_age: Duration::ZERO,
        };
        let stats = clean_root(&all).unwrap();
        assert_eq!((stats.items, stats.skipped), (1, 1));
        assert!(dir.join("a.tmp").exists());
        drop(held);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_locked_directory_cannot_be_swapped() {
        let dir = test_root("lock");
        let nested = dir.join("nested");
        let lock = lock_directory(&nested).unwrap();
        assert!(std::fs::rename(&nested, dir.join("moved")).is_err());
        drop(lock);
        std::fs::rename(&nested, dir.join("moved")).unwrap();
        assert!(lock_directory(&dir.join("a.tmp")).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn allowlist_is_exact() {
        let windows = windows_dir();
        assert!(is_path_in_safe_allowlist(&windows.join("Temp")));
        assert!(!is_path_in_safe_allowlist(&windows));
        assert!(!is_path_in_safe_allowlist(&windows.join("System32")));
        assert!(!is_path_in_safe_allowlist(&windows.join(r"Temp\sub")));
        assert!(!is_path_in_safe_allowlist(&windows.join(r"Temp\..\Temp")));
        for bad in [r"C:\", r"C:\Users", ""] {
            assert!(!is_path_in_safe_allowlist(Path::new(bad)));
            assert!(preview_clean_bucket("Bad", Path::new(bad)).is_err());
            assert!(clean_bucket(Path::new(bad)).is_err());
        }
    }
}

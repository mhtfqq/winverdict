//! Moves files the user selected to the Recycle Bin, and back.
//!
//! Nothing is ever deleted permanently: a file that Windows would not put into the Recycle Bin
//! stays where it is.

use crate::types::{DryRunPreview, RecycledFile, RemediationError, SafeActionKind};
use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};
use winverdict_core::Msg;
use winverdict_core::space::{FileStamp, is_protected_path, system_roots};

/// Keeps a preview reviewable and the journal small.
const MAX_FILES: usize = 1000;

/// Resolves links, so that a path cannot lead to a protected location in disguise.
fn real_path(path: &Path) -> Option<PathBuf> {
    let real = path.canonicalize().ok()?;
    let text = real.to_str()?;
    Some(PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(text)))
}

fn check_location(path: &Path, system_roots: &[PathBuf]) -> Result<(), RemediationError> {
    let protected = |p: &Path| is_protected_path(p, system_roots);
    let is_self = std::env::current_exe()
        .ok()
        .and_then(|exe| real_path(&exe))
        .is_some_and(|exe| real_path(path) == Some(exe));
    if protected(path) || is_self || real_path(path).is_some_and(|real| protected(&real)) {
        return Err(RemediationError::with(
            Msg::ErrRecycleProtected,
            path.display(),
        ));
    }
    Ok(())
}

/// Files of `files` that are unchanged and, if they are duplicates, leave an unchanged copy behind.
fn eligible(files: &[FileStamp], duplicates: &[Vec<FileStamp>]) -> Vec<FileStamp> {
    let selected: HashSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
    let mut without_copy = HashSet::new();
    for group in duplicates {
        let has_copy = group
            .iter()
            .any(|f| !selected.contains(f.path.as_str()) && f.is_current());
        if !has_copy {
            without_copy.extend(group.iter().map(|f| f.path.as_str()));
        }
    }
    files
        .iter()
        .filter(|f| !without_copy.contains(f.path.as_str()) && f.is_current())
        .cloned()
        .collect()
}

/// Dry run for moving `files` to the Recycle Bin.
///
/// `duplicates` lists the complete groups of identical files that `files` belong to. At least one
/// file of each group must not be selected.
pub fn preview_recycle_files(
    files: &[FileStamp],
    duplicates: &[Vec<FileStamp>],
) -> Result<DryRunPreview, RemediationError> {
    if files.len() > MAX_FILES {
        return Err(RemediationError::with(Msg::ErrRecycleTooMany, MAX_FILES));
    }
    let selected: HashSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
    for group in duplicates {
        if group.iter().all(|f| selected.contains(f.path.as_str())) {
            let name = group.first().map_or("", |f| f.path.as_str());
            return Err(RemediationError::with(Msg::ErrRecycleKeepOne, name));
        }
    }
    let roots = system_roots();
    for file in files {
        check_location(Path::new(&file.path), &roots)?;
    }
    let unchanged = eligible(files, duplicates);
    if unchanged.is_empty() {
        return Err(RemediationError::new(Msg::ErrRecycleChanged));
    }
    check_recycle_bin(&unchanged)?;

    let skipped = files.len() - unchanged.len();
    let affected = unchanged.iter().map(|f| f.path.clone()).collect();
    let mut preview = DryRunPreview::new(
        SafeActionKind::RecycleFiles {
            files: unchanged,
            duplicates: duplicates.to_vec(),
        },
        "Windows Recycle Bin".to_string(),
        affected,
    );
    if let SafeActionKind::RecycleFiles { files, .. } = &preview.action {
        preview.stats.items = files.len() as u64;
        preview.stats.bytes = files.iter().map(|f| f.bytes).sum();
        preview.stats.skipped = skipped as u64;
    }
    Ok(preview)
}

/// `C:\` for a path on drive C.
fn drive_root(path: &Path) -> Option<String> {
    match path.components().next()? {
        Component::Prefix(prefix) => match prefix.kind() {
            std::path::Prefix::Disk(letter) => {
                Some(format!("{}:\\", letter.to_ascii_uppercase() as char))
            }
            _ => None,
        },
        _ => None,
    }
}

/// Refuses drives whose Recycle Bin is missing, turned off or too full. Windows would delete the
/// files, or the oldest content of the Recycle Bin, permanently.
fn check_recycle_bin(files: &[FileStamp]) -> Result<(), RemediationError> {
    let mut drives: BTreeMap<String, u64> = BTreeMap::new();
    for file in files {
        let path = Path::new(&file.path);
        let root = real_path(path)
            .and_then(|real| drive_root(&real))
            .filter(|root| Some(root) == drive_root(path).as_ref())
            .ok_or_else(|| RemediationError::with(Msg::ErrRecycleUnavailable, &file.path))?;
        *drives.entry(root).or_default() += file.bytes;
    }
    for (root, bytes) in drives {
        let free = shell::recycle_bin_space(&root)
            .ok_or_else(|| RemediationError::with(Msg::ErrRecycleUnavailable, &root))?;
        if bytes > free {
            return Err(RemediationError::with(Msg::ErrRecycleFull, &root));
        }
    }
    Ok(())
}

/// Moves the files to the Recycle Bin one by one. Files that changed or are in use are skipped.
pub(crate) fn recycle(
    files: &[FileStamp],
    duplicates: &[Vec<FileStamp>],
) -> Result<Vec<RecycledFile>, RemediationError> {
    // Everything may have changed since the preview.
    let roots = system_roots();
    let files = eligible(files, duplicates);
    for file in &files {
        check_location(Path::new(&file.path), &roots)?;
    }
    check_recycle_bin(&files)?;

    let session =
        shell::Session::new().map_err(|e| RemediationError::with(Msg::ErrRecycleFailed, e))?;
    let mut done = Vec::new();
    let mut last_error = None;
    for file in files.into_iter().filter(FileStamp::is_current) {
        match session.recycle(&file.path) {
            Ok(recycled_path) => done.push(RecycledFile {
                file,
                recycled_path,
            }),
            Err(error) => last_error = Some(error),
        }
    }
    match last_error {
        Some(error) if done.is_empty() => Err(RemediationError::with(Msg::ErrRecycleFailed, error)),
        None if done.is_empty() => Err(RemediationError::new(Msg::ErrRecycleChanged)),
        _ => Ok(done),
    }
}

/// Moves files back to their original location and returns the ones that could not be restored.
pub(crate) fn restore(files: &[RecycledFile]) -> Vec<RecycledFile> {
    let roots = system_roots();
    files
        .iter()
        .filter(|file| restore_file(file, &roots).is_none())
        .cloned()
        .collect()
}

fn restore_file(file: &RecycledFile, system_roots: &[PathBuf]) -> Option<()> {
    let original = Path::new(&file.file.path);
    let recycled = Path::new(&file.recycled_path);
    // The journal is an ordinary user-writable file, so its paths are not trusted.
    let name = recycled_name(recycled)?;
    if drive_root(original)? != drive_root(recycled)? || is_protected_path(original, system_roots) {
        return None;
    }
    let meta = recycled.symlink_metadata().ok()?;
    if !meta.is_file() || meta.len() != file.file.bytes {
        return None;
    }
    let parent = original.parent()?;
    let existing = real_path(parent.ancestors().find(|p| p.exists())?)?;
    // A drive root counts as protected itself, but files may be restored to it.
    if is_protected_path(&existing.join("file"), system_roots) {
        return None;
    }
    std::fs::create_dir_all(parent).ok()?;
    shell::move_without_overwriting(recycled, original)?;
    // The companion file only describes the item that has just left the Recycle Bin.
    let _ = std::fs::remove_file(recycled.with_file_name(format!("$I{name}")));
    Some(())
}

/// `ABC123.txt` for `C:\$Recycle.Bin\S-1-5-21-…\$RABC123.txt`, `None` for any other path.
fn recycled_name(path: &Path) -> Option<&str> {
    let parts: Vec<Component> = path.components().collect();
    let [
        Component::Prefix(_),
        Component::RootDir,
        Component::Normal(bin),
        Component::Normal(owner),
        Component::Normal(name),
    ] = parts.as_slice()
    else {
        return None;
    };
    let is_bin = bin.eq_ignore_ascii_case("$Recycle.Bin") && owner.to_str()?.starts_with("S-1-");
    name.to_str()?.strip_prefix("$R").filter(|_| is_bin)
}

#[cfg(windows)]
mod shell {
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use windows::Win32::Foundation::{E_ABORT, E_FAIL};
    use windows::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetVolumeNameForVolumeMountPointW, MOVE_FILE_FLAGS,
        MoveFileExW,
    };
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
        CoInitializeEx, CoTaskMemFree, CoUninitialize,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW,
    };
    use windows::Win32::UI::Shell::{
        FOF_NO_UI, FOF_WANTNUKEWARNING, FOFX_RECYCLEONDELETE, FileOperation, IFileOperation,
        IFileOperationProgressSink, IFileOperationProgressSink_Impl, IShellItem,
        SHCreateItemFromParsingName, SHQUERYRBINFO, SHQueryRecycleBinW, SIGDN_FILESYSPATH,
        TSF_DELETE_RECYCLE_IF_POSSIBLE,
    };
    use windows_core::{HRESULT, PCWSTR, Ref, Result, implement};

    const DRIVE_FIXED: u32 = 3;
    const EXPLORER: &str = r"Software\Microsoft\Windows\CurrentVersion";

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn read_dword(root: HKEY, key: &str, name: &str) -> Option<u32> {
        let (key, name) = (to_wide(key), to_wide(name));
        let mut value = 0u32;
        let mut size = size_of::<u32>() as u32;
        unsafe {
            RegGetValueW(
                root,
                PCWSTR(key.as_ptr()),
                PCWSTR(name.as_ptr()),
                RRF_RT_REG_DWORD,
                None,
                Some((&raw mut value).cast()),
                Some(&mut size),
            )
        }
        .is_ok()
        .then_some(value)
    }

    /// Bytes that fit into the Recycle Bin of a drive without displacing older content.
    /// `None` if the drive has no usable Recycle Bin.
    pub fn recycle_bin_space(root: &str) -> Option<u64> {
        let policy = format!(r"{EXPLORER}\Policies\Explorer");
        if [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE]
            .iter()
            .any(|hive| read_dword(*hive, &policy, "NoRecycleFiles").is_some_and(|v| v != 0))
        {
            return None;
        }
        let wide_root = to_wide(root);
        let wide_root = PCWSTR(wide_root.as_ptr());
        if unsafe { GetDriveTypeW(wide_root) } != DRIVE_FIXED {
            return None;
        }

        // `\\?\Volume{guid}\`
        let mut volume = [0u16; 64];
        unsafe { GetVolumeNameForVolumeMountPointW(wide_root, &mut volume) }.ok()?;
        let volume = String::from_utf16_lossy(&volume);
        let guid = &volume[volume.find('{')?..=volume.find('}')?];
        let settings = format!(r"{EXPLORER}\Explorer\BitBucket\Volume\{guid}");
        let setting = |name| read_dword(HKEY_CURRENT_USER, &settings, name);
        if setting("NukeOnDelete").is_some_and(|v| v != 0) {
            return None;
        }
        let capacity = match setting("MaxCapacity") {
            Some(megabytes) => u64::from(megabytes) << 20,
            // Windows has not stored a limit yet. Its default is about 5% of the drive.
            None => {
                let mut total = 0u64;
                unsafe { GetDiskFreeSpaceExW(wide_root, None, Some(&mut total), None) }.ok()?;
                total / 25
            }
        };

        let mut info = SHQUERYRBINFO {
            cbSize: size_of::<SHQUERYRBINFO>() as u32,
            ..Default::default()
        };
        unsafe { SHQueryRecycleBinW(wide_root, &mut info) }.ok()?;
        Some(capacity.saturating_sub(info.i64Size.max(0) as u64))
    }

    pub fn move_without_overwriting(from: &Path, to: &Path) -> Option<()> {
        let (from, to) = (to_wide(from.to_str()?), to_wide(to.to_str()?));
        // Without flags the call fails if the target exists or is on another volume.
        unsafe {
            MoveFileExW(
                PCWSTR(from.as_ptr()),
                PCWSTR(to.as_ptr()),
                MOVE_FILE_FLAGS(0),
            )
        }
        .ok()
    }

    /// Stops an operation that is not a move to the Recycle Bin, and reports where the file went.
    #[implement(IFileOperationProgressSink)]
    struct RecycleOnly {
        recycled_path: Arc<Mutex<Option<String>>>,
    }

    #[allow(non_snake_case)]
    impl IFileOperationProgressSink_Impl for RecycleOnly_Impl {
        fn PreDeleteItem(&self, flags: u32, _item: Ref<IShellItem>) -> Result<()> {
            if flags & TSF_DELETE_RECYCLE_IF_POSSIBLE.0 as u32 == 0 {
                return Err(E_ABORT.into());
            }
            Ok(())
        }

        fn PostDeleteItem(
            &self,
            _flags: u32,
            _item: Ref<IShellItem>,
            result: HRESULT,
            recycled: Ref<IShellItem>,
        ) -> Result<()> {
            if result.is_ok()
                && let Some(item) = recycled.as_ref()
            {
                let path = unsafe {
                    let name = item.GetDisplayName(SIGDN_FILESYSPATH)?;
                    let path = name.to_string();
                    CoTaskMemFree(Some(name.0.cast()));
                    path?
                };
                *self.recycled_path.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
            }
            Ok(())
        }

        fn StartOperations(&self) -> Result<()> {
            Ok(())
        }
        fn FinishOperations(&self, _: HRESULT) -> Result<()> {
            Ok(())
        }
        fn PreRenameItem(&self, _: u32, _: Ref<IShellItem>, _: &PCWSTR) -> Result<()> {
            Err(E_ABORT.into())
        }
        fn PostRenameItem(
            &self,
            _: u32,
            _: Ref<IShellItem>,
            _: &PCWSTR,
            _: HRESULT,
            _: Ref<IShellItem>,
        ) -> Result<()> {
            Ok(())
        }
        fn PreMoveItem(
            &self,
            _: u32,
            _: Ref<IShellItem>,
            _: Ref<IShellItem>,
            _: &PCWSTR,
        ) -> Result<()> {
            Err(E_ABORT.into())
        }
        fn PostMoveItem(
            &self,
            _: u32,
            _: Ref<IShellItem>,
            _: Ref<IShellItem>,
            _: &PCWSTR,
            _: HRESULT,
            _: Ref<IShellItem>,
        ) -> Result<()> {
            Ok(())
        }
        fn PreCopyItem(
            &self,
            _: u32,
            _: Ref<IShellItem>,
            _: Ref<IShellItem>,
            _: &PCWSTR,
        ) -> Result<()> {
            Err(E_ABORT.into())
        }
        fn PostCopyItem(
            &self,
            _: u32,
            _: Ref<IShellItem>,
            _: Ref<IShellItem>,
            _: &PCWSTR,
            _: HRESULT,
            _: Ref<IShellItem>,
        ) -> Result<()> {
            Ok(())
        }
        fn PreNewItem(&self, _: u32, _: Ref<IShellItem>, _: &PCWSTR) -> Result<()> {
            Err(E_ABORT.into())
        }
        fn PostNewItem(
            &self,
            _: u32,
            _: Ref<IShellItem>,
            _: &PCWSTR,
            _: &PCWSTR,
            _: u32,
            _: HRESULT,
            _: Ref<IShellItem>,
        ) -> Result<()> {
            Ok(())
        }
        fn UpdateProgress(&self, _: u32, _: u32) -> Result<()> {
            Ok(())
        }
        fn ResetTimer(&self) -> Result<()> {
            Ok(())
        }
        fn PauseTimer(&self) -> Result<()> {
            Ok(())
        }
        fn ResumeTimer(&self) -> Result<()> {
            Ok(())
        }
    }

    /// COM apartment of the current thread, which must not have one of another kind.
    pub struct Session(());

    impl Session {
        pub fn new() -> Result<Self> {
            unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) }
                .ok()?;
            Ok(Self(()))
        }

        /// Moves one file to the Recycle Bin and returns its path there.
        pub fn recycle(&self, path: &str) -> Result<String> {
            let recycled_path = Arc::new(Mutex::new(None));
            let sink: IFileOperationProgressSink = RecycleOnly {
                recycled_path: recycled_path.clone(),
            }
            .into();
            let path = to_wide(path);
            unsafe {
                let operation: IFileOperation =
                    CoCreateInstance(&FileOperation, None, CLSCTX_INPROC_SERVER)?;
                operation
                    .SetOperationFlags(FOF_NO_UI | FOF_WANTNUKEWARNING | FOFX_RECYCLEONDELETE)?;
                let item: IShellItem = SHCreateItemFromParsingName(PCWSTR(path.as_ptr()), None)?;
                operation.DeleteItem(&item, &sink)?;
                operation.PerformOperations()?;
            }
            let recycled = recycled_path
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            // Without a path the item was skipped, for example because it is in use.
            recycled.ok_or_else(|| E_FAIL.into())
        }
    }

    impl Drop for Session {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }
}

#[cfg(not(windows))]
mod shell {
    use std::path::Path;

    pub fn recycle_bin_space(_root: &str) -> Option<u64> {
        None
    }

    pub fn move_without_overwriting(_from: &Path, _to: &Path) -> Option<()> {
        None
    }

    pub struct Session;

    impl Session {
        pub fn new() -> Result<Self, String> {
            Err("Windows only".to_string())
        }

        pub fn recycle(&self, _path: &str) -> Result<String, String> {
            Err("Windows only".to_string())
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn only_recycle_bin_items_can_be_restored() {
        let ok = r"C:\$RECYCLE.BIN\S-1-5-21-1\$RABC123.txt";
        assert_eq!(recycled_name(Path::new(ok)), Some("ABC123.txt"));
        for bad in [
            r"C:\$Recycle.Bin\S-1-5-21-1\$IABC123.txt",
            r"C:\$Recycle.Bin\S-1-5-21-1\..\$RABC123.txt",
            r"C:\$Recycle.Bin\$RABC123.txt",
            r"C:\Users\S-1-5\$RABC123.txt",
            r"C:\Windows\explorer.exe",
        ] {
            assert_eq!(recycled_name(Path::new(bad)), None, "{bad}");
        }
    }

    #[test]
    fn drives_without_a_recycle_bin_are_refused() {
        assert_eq!(drive_root(Path::new(r"\\server\share\a.txt")), None);
        assert!(shell::recycle_bin_space(r"\\server\share\").is_none());
    }
}

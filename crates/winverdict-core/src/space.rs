//! Result of a storage analysis and the policy for files that must not be deleted from it.

use crate::paths::is_same_or_inside;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};

/// Identifies one version of a file. A file that changed no longer matches its stamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStamp {
    pub path: String,
    pub bytes: u64,
    pub modified: Option<DateTime<Utc>>,
}

impl FileStamp {
    pub fn new(path: String, meta: &std::fs::Metadata) -> Self {
        Self {
            path,
            bytes: meta.len(),
            modified: meta.modified().ok().map(Into::into),
        }
    }

    /// Whether the file still exists with the same size and modification time.
    pub fn is_current(&self) -> bool {
        std::fs::symlink_metadata(&self.path)
            .is_ok_and(|meta| meta.is_file() && *self == Self::new(self.path.clone(), &meta))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub stamp: FileStamp,
    pub created: Option<DateTime<Utc>>,
    /// Belongs to Windows or an application and can only be viewed.
    pub protected: bool,
}

/// Files of the same type and size whose content is identical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub bytes: u64,
    /// Newest first.
    pub files: Vec<FileEntry>,
}

impl DuplicateGroup {
    /// Space used by all copies but one.
    pub fn wasted_bytes(&self) -> u64 {
        self.bytes * (self.files.len() as u64).saturating_sub(1)
    }
}

/// Folder with the totals of everything below it. Small subfolders are only part of the totals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderNode {
    pub name: String,
    pub bytes: u64,
    pub files: u64,
    /// Largest first.
    pub children: Vec<FolderNode>,
}

impl FolderNode {
    /// Removes a folder below this one and returns its size and file count.
    fn remove(&mut self, names: &[String]) -> Option<(u64, u64)> {
        let (name, rest) = names.split_first()?;
        let index = self.children.iter().position(|c| c.name == *name)?;
        let (bytes, files) = if rest.is_empty() {
            let folder = self.children.remove(index);
            (folder.bytes, folder.files)
        } else {
            self.children[index].remove(rest)?
        };
        self.bytes = self.bytes.saturating_sub(bytes);
        self.files = self.files.saturating_sub(files);
        self.children.sort_by_key(|c| std::cmp::Reverse(c.bytes));
        Some((bytes, files))
    }

    fn subtract(&mut self, folders: &mut dyn Iterator<Item = String>, bytes: u64) {
        self.bytes = self.bytes.saturating_sub(bytes);
        self.files = self.files.saturating_sub(1);
        if let Some(name) = folders.next()
            && let Some(child) = self.children.iter_mut().find(|c| c.name == name)
        {
            child.subtract(folders, bytes);
            self.children.sort_by_key(|c| std::cmp::Reverse(c.bytes));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceReport {
    pub root: String,
    /// Smaller files only count toward the folder sizes.
    pub min_bytes: u64,
    pub finished_at: DateTime<Utc>,
    /// Folders that could not be read.
    pub unreadable: u64,
    /// Files that exist only in the cloud and use no space on this PC.
    pub cloud_only: u64,
    pub largest: Vec<FileEntry>,
    pub duplicates: Vec<DuplicateGroup>,
    pub tree: FolderNode,
}

impl SpaceReport {
    /// Removes files from the lists but not from the folder sizes, because they still exist.
    pub fn unlist(&mut self, files: &[FileStamp]) {
        let paths: HashSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
        let kept = |entry: &FileEntry| !paths.contains(entry.stamp.path.as_str());
        self.largest.retain(kept);
        for group in &mut self.duplicates {
            group.files.retain(kept);
        }
        self.duplicates.retain(|group| group.files.len() > 1);
    }

    /// Removes files that were deleted after the scan.
    pub fn forget(&mut self, deleted: &[FileStamp]) {
        self.unlist(deleted);
        for file in deleted {
            let Ok(relative) = Path::new(&file.path).strip_prefix(&self.root) else {
                continue;
            };
            let mut folders = relative
                .parent()
                .into_iter()
                .flat_map(Path::components)
                .map(|c| c.as_os_str().to_string_lossy().into_owned());
            self.tree.subtract(&mut folders, file.bytes);
        }
    }

    /// Removes a folder that was deleted after the scan. `names` leads to it from the root.
    pub fn forget_folder(&mut self, names: &[String]) {
        self.tree.remove(names);
    }
}

/// Counters shared with the user interface while a scan runs.
#[derive(Debug, Default)]
pub struct SpaceProgress {
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    /// Files whose type and size occur more than once. Zero until all files are listed.
    pub files_to_sample: AtomicU64,
    pub files_sampled: AtomicU64,
    /// Zero until the comparison of complete files starts.
    pub bytes_to_compare: AtomicU64,
    pub bytes_compared: AtomicU64,
    pub cancel: AtomicBool,
}

/// Folders at the top of a drive that belong to Windows or to installed applications.
const SYSTEM_FOLDERS: [&str; 13] = [
    "windows",
    "windows.old",
    "program files",
    "program files (x86)",
    "programdata",
    "recovery",
    "boot",
    "efi",
    "perflogs",
    "msocache",
    "windowsapps",
    "documents and settings",
    "system volume information",
];

/// Folders that hold the internal data of applications, wherever they are.
const APPLICATION_FOLDERS: [&str; 3] = ["appdata", "windowsapps", ".git"];

/// The real locations of system folders, in case they were not installed under their usual name.
pub fn system_roots() -> Vec<PathBuf> {
    [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ]
    .into_iter()
    .filter_map(std::env::var_os)
    .map(PathBuf::from)
    // A bare drive would protect everything on it.
    .filter(|p| p.is_absolute() && p.file_name().is_some())
    .collect()
}

/// Whether `path` must not be deleted by the user interface, because Windows or an application
/// may stop working. Anything that is not a plain absolute path is protected as well.
pub fn is_protected_path(path: &Path, system_roots: &[PathBuf]) -> bool {
    let plain = path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir));
    if !plain || system_roots.iter().any(|r| is_same_or_inside(path, r)) {
        return true;
    }
    let names: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect();
    names.is_empty()
        || names
            .iter()
            .enumerate()
            .any(|(depth, name)| is_system_folder(name, depth == 0))
}

/// Whether everything in a folder of this name belongs to Windows or an application.
pub fn is_system_folder(name: &str, at_drive_root: bool) -> bool {
    let is_in = |list: &[&str]| list.iter().any(|entry| entry.eq_ignore_ascii_case(name));
    // Names with a dollar sign are reserved by Windows, such as `$Recycle.Bin`.
    is_in(&APPLICATION_FOLDERS)
        || at_drive_root && (name.starts_with('$') || is_in(&SYSTEM_FOLDERS))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn entry(path: &str, bytes: u64) -> FileEntry {
        FileEntry {
            stamp: FileStamp {
                path: path.to_string(),
                bytes,
                modified: None,
            },
            created: None,
            protected: false,
        }
    }

    #[test]
    fn system_and_application_locations_are_protected() {
        let roots = [PathBuf::from(r"E:\Win11")];
        for bad in [
            r"C:\",
            r"C:\Windows\explorer.exe",
            r"d:\PROGRAM FILES\App\a.dll",
            r"C:\Users\Alex\AppData\Local\App\data.db",
            r"C:\Users\Alex\code\.git\objects\pack\x.pack",
            r"C:\$Recycle.Bin\S-1-5-21\$R1.zip",
            r"E:\win11\notepad.exe",
            r"C:\Users\Alex\..\..\Windows\a.exe",
            r"relative\file.txt",
            "",
        ] {
            assert!(is_protected_path(Path::new(bad), &roots), "{bad}");
        }
        for ok in [
            r"C:\Users\Alex\Downloads\movie.mkv",
            r"D:\Backup\windows\photo.jpg",
            r"C:\hello.iso",
        ] {
            assert!(!is_protected_path(Path::new(ok), &roots), "{ok}");
        }
    }

    #[test]
    fn deleted_files_disappear_from_every_list() {
        let folder = |name: &str, bytes, files, children| FolderNode {
            name: name.to_string(),
            bytes,
            files,
            children,
        };
        let mut report = SpaceReport {
            root: r"D:\data".to_string(),
            min_bytes: 1,
            finished_at: Utc::now(),
            unreadable: 0,
            cloud_only: 0,
            largest: vec![entry(r"D:\data\a\1.bin", 60), entry(r"D:\data\b\1.bin", 60)],
            duplicates: vec![DuplicateGroup {
                bytes: 60,
                files: vec![entry(r"D:\data\a\1.bin", 60), entry(r"D:\data\b\1.bin", 60)],
            }],
            tree: folder(
                r"D:\data",
                130,
                3,
                vec![folder("a", 70, 2, vec![]), folder("b", 60, 1, vec![])],
            ),
        };
        assert_eq!(report.duplicates[0].wasted_bytes(), 60);
        report.forget(&[report.largest[0].stamp.clone()]);
        assert_eq!(report.largest.len(), 1);
        assert!(report.duplicates.is_empty());
        assert_eq!((report.tree.bytes, report.tree.files), (70, 2));
        assert_eq!(report.tree.children[0].name, "b");
        assert_eq!(report.tree.children[1].bytes, 10);
    }
}

//! Read-only storage analysis: largest files, largest folders and files with identical content.
//!
//! Links are never followed, and files that exist only in the cloud are never opened, because
//! reading them would make Windows download them.

use crate::win32::{Sha256, file_identity};
use chrono::Utc;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use winverdict_core::space::{
    DuplicateGroup, FileEntry, FileStamp, FolderNode, SpaceProgress, SpaceReport,
    is_protected_path, system_roots,
};

/// Enough to keep an SSD busy without occupying the whole CPU.
const THREADS: usize = 4;
const MAX_DEPTH: usize = 200;
const MAX_LARGEST: usize = 500;
/// Smaller folders are not worth listing and would make up most of the result.
const MIN_FOLDER_BYTES: u64 = 1024 * 1024;
const SAMPLE_BYTES: u64 = 64 * 1024;
const BUFFER_BYTES: usize = 1024 * 1024;

const ATTRIBUTE_SYSTEM: u32 = 0x4;
const ATTRIBUTE_OFFLINE: u32 = 0x1000;
const ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x4_0000;
const ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;

struct Walk<'a> {
    progress: &'a SpaceProgress,
    min_bytes: u64,
    system_roots: Vec<PathBuf>,
    files: Mutex<Vec<FileEntry>>,
    unreadable: AtomicU64,
    cloud_only: AtomicU64,
}

/// Analyzes everything below `root`. Returns `None` if the scan was cancelled.
pub fn scan(root: &Path, min_bytes: u64, progress: &SpaceProgress) -> Option<SpaceReport> {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(THREADS)
        .stack_size(8 * 1024 * 1024)
        .thread_name(|n| format!("winverdict-space-{n}"))
        .build()
        .ok()?;
    let walk = Walk {
        progress,
        min_bytes: min_bytes.max(1),
        system_roots: system_roots(),
        files: Mutex::default(),
        unreadable: AtomicU64::new(0),
        cloud_only: AtomicU64::new(0),
    };
    let (tree, mut files, duplicates) = pool.install(|| {
        let tree = walk.folder(root, root.display().to_string(), 0);
        let files = std::mem::take(&mut *walk.files.lock().unwrap_or_else(|e| e.into_inner()));
        let duplicates = find_duplicates(&files, progress);
        (tree, files, duplicates)
    });
    if progress.cancel.load(Relaxed) {
        return None;
    }
    files.sort_by(|a, b| (b.stamp.bytes, &a.stamp.path).cmp(&(a.stamp.bytes, &b.stamp.path)));
    files.truncate(MAX_LARGEST);
    Some(SpaceReport {
        root: root.display().to_string(),
        min_bytes,
        finished_at: Utc::now(),
        unreadable: walk.unreadable.into_inner(),
        cloud_only: walk.cloud_only.into_inner(),
        largest: files,
        duplicates,
        tree,
    })
}

impl Walk<'_> {
    fn folder(&self, dir: &Path, name: String, depth: usize) -> FolderNode {
        let mut node = FolderNode {
            name,
            ..Default::default()
        };
        if self.progress.cancel.load(Relaxed) {
            return node;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            self.unreadable.fetch_add(1, Relaxed);
            return node;
        };
        let mut folders = Vec::new();
        let mut files = Vec::new();
        for entry in entries.flatten() {
            // Neither call opens the file; Windows returns both with the directory listing.
            let (Ok(kind), Ok(meta)) = (entry.file_type(), entry.metadata()) else {
                continue;
            };
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                if meta.file_attributes() & ATTRIBUTE_RECALL_ON_OPEN == 0 && depth < MAX_DEPTH {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    folders.push((entry.path(), name));
                }
            } else if is_cloud_only(meta.file_attributes()) {
                self.cloud_only.fetch_add(1, Relaxed);
            } else {
                node.bytes += meta.len();
                node.files += 1;
                if meta.len() >= self.min_bytes
                    // Names that are not valid Unicode cannot be shown or journaled reliably.
                    && let Ok(path) = entry.path().into_os_string().into_string()
                {
                    files.push(self.entry(path, &meta));
                }
            }
        }
        self.progress.files.fetch_add(node.files, Relaxed);
        self.progress.bytes.fetch_add(node.bytes, Relaxed);
        if !files.is_empty() {
            let mut all = self.files.lock().unwrap_or_else(|e| e.into_inner());
            all.append(&mut files);
        }

        let mut children: Vec<FolderNode> = folders
            .into_par_iter()
            .map(|(path, name)| self.folder(&path, name, depth + 1))
            .collect();
        node.bytes += children.iter().map(|c| c.bytes).sum::<u64>();
        node.files += children.iter().map(|c| c.files).sum::<u64>();
        children.retain(|c| c.bytes >= MIN_FOLDER_BYTES);
        children.sort_by_key(|c| std::cmp::Reverse(c.bytes));
        node.children = children;
        node
    }

    fn entry(&self, path: String, meta: &Metadata) -> FileEntry {
        let protected = meta.file_attributes() & ATTRIBUTE_SYSTEM != 0
            || is_protected_path(Path::new(&path), &self.system_roots);
        FileEntry {
            stamp: FileStamp::new(path, meta),
            created: meta.created().ok().map(Into::into),
            protected,
        }
    }
}

fn is_cloud_only(attributes: u32) -> bool {
    attributes & (ATTRIBUTE_OFFLINE | ATTRIBUTE_RECALL_ON_OPEN | ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        != 0
}

type Digest = [u8; 32];

/// Files of the same type and size are only candidates. Their content decides.
fn find_duplicates(files: &[FileEntry], progress: &SpaceProgress) -> Vec<DuplicateGroup> {
    let mut candidates: HashMap<(String, u64), Vec<&FileEntry>> = HashMap::new();
    for file in files.iter().filter(|f| !f.protected) {
        let extension = Path::new(&file.stamp.path)
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        candidates
            .entry((extension, file.stamp.bytes))
            .or_default()
            .push(file);
    }
    let candidates: Vec<Vec<&FileEntry>> =
        candidates.into_values().filter(|g| g.len() > 1).collect();
    let total: usize = candidates.iter().map(Vec::len).sum();
    progress.files_to_sample.store(total as u64, Relaxed);

    // A few samples rule out most candidates without reading them completely.
    let sampled: Vec<Vec<&FileEntry>> = candidates
        .into_par_iter()
        .flat_map_iter(|group| {
            let samples: Vec<_> = group
                .into_par_iter()
                .filter_map(|file| {
                    let sample = sample(file, progress);
                    progress.files_sampled.fetch_add(1, Relaxed);
                    Some((sample?, file))
                })
                .collect();
            // Additional names (hard links) of the same file: deleting one would free nothing.
            let mut seen = HashSet::new();
            group_equal(
                samples
                    .into_iter()
                    .filter(|((identity, _), _)| seen.insert(*identity))
                    .map(|((_, digest), file)| (digest, file)),
            )
        })
        .collect();

    let total = sampled.iter().flatten().map(|f| f.stamp.bytes).sum();
    progress.bytes_to_compare.store(total, Relaxed);
    let mut groups: Vec<DuplicateGroup> = sampled
        .into_par_iter()
        .flat_map_iter(|group| {
            let digests: Vec<_> = group
                .into_par_iter()
                .filter_map(|file| Some((full_digest(file, progress)?, file)))
                .collect();
            group_equal(digests)
        })
        .map(|group| {
            let mut files: Vec<FileEntry> = group.into_iter().cloned().collect();
            files.sort_by(|a, b| {
                (b.stamp.modified, &a.stamp.path).cmp(&(a.stamp.modified, &b.stamp.path))
            });
            DuplicateGroup {
                bytes: files[0].stamp.bytes,
                files,
            }
        })
        .collect();
    groups.sort_by(|a, b| {
        let key = |g: &DuplicateGroup| std::cmp::Reverse(g.wasted_bytes());
        (key(a), &a.files[0].stamp.path).cmp(&(key(b), &b.files[0].stamp.path))
    });
    groups
}

/// Groups of at least two files with the same digest.
fn group_equal<'a>(
    files: impl IntoIterator<Item = (Digest, &'a FileEntry)>,
) -> Vec<Vec<&'a FileEntry>> {
    let mut by_digest: HashMap<Digest, Vec<&FileEntry>> = HashMap::new();
    for (digest, file) in files {
        by_digest.entry(digest).or_default().push(file);
    }
    by_digest.into_values().filter(|g| g.len() > 1).collect()
}

/// Identity of the file and the hash of its beginning, middle and end.
fn sample(file: &FileEntry, progress: &SpaceProgress) -> Option<((u32, u64), Digest)> {
    if progress.cancel.load(Relaxed) {
        return None;
    }
    let mut handle = File::open(&file.stamp.path).ok()?;
    let identity = file_identity(&handle)?;
    let mut hasher = Sha256::new()?;
    let size = SAMPLE_BYTES.min(file.stamp.bytes);
    let mut buffer = vec![0u8; size as usize];
    let last = file.stamp.bytes - size;
    for offset in [0, last / 2, last] {
        handle.seek(SeekFrom::Start(offset)).ok()?;
        handle.read_exact(&mut buffer).ok()?;
        hasher.update(&buffer)?;
    }
    Some((identity, hasher.finish()?))
}

/// SHA-256 of the whole file.
///
/// `None` if the file cannot be read, was changed since it was listed, or the scan was cancelled.
fn full_digest(file: &FileEntry, progress: &SpaceProgress) -> Option<Digest> {
    let mut handle = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(&file.stamp.path)
        .ok()?;
    let mut hasher = Sha256::new()?;
    let mut buffer = vec![0u8; BUFFER_BYTES];
    let mut total = 0u64;
    loop {
        if progress.cancel.load(Relaxed) {
            return None;
        }
        let read = handle.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        total += read as u64;
        progress.bytes_compared.fetch_add(read as u64, Relaxed);
        hasher.update(&buffer[..read])?;
    }
    let unchanged = FileStamp::new(file.stamp.path.clone(), &handle.metadata().ok()?) == file.stamp;
    (total == file.stamp.bytes && unchanged)
        .then(|| hasher.finish())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(group: &DuplicateGroup) -> Vec<&str> {
        let mut names: Vec<&str> = group
            .files
            .iter()
            .map(|f| f.stamp.path.rsplit('\\').next().unwrap())
            .collect();
        names.sort_unstable();
        names
    }

    #[test]
    fn only_identical_content_counts_as_duplicate() {
        // Below %TEMP% everything would be protected as application data.
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../target/space-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let dir = PathBuf::from(dir.to_string_lossy().trim_start_matches(r"\\?\"));
        let content = vec![7u8; 2 * 1024 * 1024];
        // Same type and size, but one byte differs where the samples do not look.
        let mut different = content.clone();
        different[300_000] = 8;
        for (name, data) in [
            ("a.mp4", &content),
            (r"sub\b.MP4", &content),
            ("c.mp4", &different),
            ("d.iso", &content),
            ("small1.txt", &vec![1u8; 100]),
            ("small2.txt", &vec![1u8; 100]),
        ] {
            std::fs::write(dir.join(name), data).unwrap();
        }
        std::fs::hard_link(dir.join("a.mp4"), dir.join("link.mp4")).unwrap();

        let progress = SpaceProgress::default();
        let report = scan(&dir, 1000, &progress).unwrap();
        assert_eq!(report.duplicates.len(), 1);
        let names = paths(&report.duplicates[0]);
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.contains(&"b.MP4"), "{names:?}");
        assert_eq!(report.largest.len(), 5);
        assert_eq!(report.tree.files, 7);
        assert_eq!(report.tree.children.len(), 1);
        assert_eq!(report.tree.children[0].bytes, content.len() as u64);
        assert!(
            report
                .largest
                .iter()
                .all(|f| !f.protected && f.stamp.is_current())
        );

        let small = scan(&dir, 1, &SpaceProgress::default()).unwrap();
        assert_eq!(small.duplicates.len(), 2);

        progress.cancel.store(true, Relaxed);
        assert!(scan(&dir, 1, &progress).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cloud_files_are_recognized() {
        assert!(is_cloud_only(0x40_0020));
        assert!(is_cloud_only(0x1000));
        assert!(!is_cloud_only(0x20));
    }
}

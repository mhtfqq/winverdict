//! State of the Storage Analyzer: the running scan, its result and the files the user selected.

use crate::fixes::FixRequest;
use crossbeam_channel::{Receiver, TryRecvError, bounded};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use winverdict_collectors::{local_drives, scan_space};
use winverdict_core::space::{FileStamp, FolderNode, SpaceProgress, SpaceReport};

/// Choices for the smallest file that is listed.
pub const MIN_SIZES: [u64; 4] = [100 << 10, 1 << 20, 10 << 20, 100 << 20];
/// Entries shown per list until the user asks for more.
pub const PAGE: usize = 50;
/// Pause between two automatic checks of the listed files.
const REFRESH_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageTab {
    Duplicates,
    LargestFiles,
    LargestFolders,
}

struct Job {
    progress: Arc<SpaceProgress>,
    result: Receiver<Option<SpaceReport>>,
}

/// Listed entries that no longer match the drive.
#[derive(Default)]
struct Outdated {
    /// The analyzed folder itself is gone, for example because the drive was unplugged.
    root_missing: bool,
    deleted: Vec<FileStamp>,
    changed: Vec<FileStamp>,
    folders: Vec<Vec<String>>,
}

struct Refresh {
    result: Receiver<Outdated>,
    started: Instant,
    /// Requested with the button, so the outcome is reported.
    manual: bool,
}

/// Outcome of a refresh.
pub struct Refreshed {
    pub manual: bool,
    /// Number of removed entries, `None` if the analyzed folder is not available.
    pub removed: Option<usize>,
}

pub struct StorageAnalyzer {
    pub tab: StorageTab,
    pub drives: Vec<PathBuf>,
    /// Folder or drive the next scan analyzes.
    pub root: Option<PathBuf>,
    pub min_bytes: u64,
    pub shown: usize,
    /// Names of the folders opened below the root of the report.
    pub open_folders: Vec<String>,
    job: Option<Job>,
    refresh: Option<Refresh>,
    next_refresh: Instant,
    report: Option<Arc<SpaceReport>>,
    /// Index of the duplicate group of each path.
    group_of: HashMap<String, usize>,
    selected: BTreeMap<String, FileStamp>,
}

impl Default for StorageAnalyzer {
    fn default() -> Self {
        Self {
            tab: StorageTab::Duplicates,
            drives: local_drives(),
            root: None,
            min_bytes: MIN_SIZES[1],
            shown: PAGE,
            open_folders: Vec::new(),
            job: None,
            refresh: None,
            next_refresh: Instant::now(),
            report: None,
            group_of: HashMap::new(),
            selected: BTreeMap::new(),
        }
    }
}

impl Drop for StorageAnalyzer {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl StorageAnalyzer {
    pub fn report(&self) -> Option<Arc<SpaceReport>> {
        self.report.clone()
    }

    pub fn progress(&self) -> Option<&SpaceProgress> {
        self.job.as_ref().map(|job| &*job.progress)
    }

    pub fn selected(&self) -> &BTreeMap<String, FileStamp> {
        &self.selected
    }

    pub fn set_report(&mut self, report: SpaceReport) {
        self.group_of = report
            .duplicates
            .iter()
            .enumerate()
            .flat_map(|(index, group)| {
                let paths = group.files.iter().map(|f| f.stamp.path.clone());
                paths.map(move |path| (path, index))
            })
            .collect();
        self.report = Some(Arc::new(report));
        self.selected.clear();
        self.shown = PAGE;
    }

    pub fn start(&mut self, ctx: &egui::Context) -> Result<(), std::io::Error> {
        let Some(root) = self.root.clone().filter(|_| self.job.is_none()) else {
            return Ok(());
        };
        let progress = Arc::new(SpaceProgress::default());
        let (tx, result) = bounded(1);
        let (ctx, min_bytes, shared) = (ctx.clone(), self.min_bytes, progress.clone());
        std::thread::Builder::new()
            .name("winverdict-space".to_string())
            .spawn(move || {
                let _ = tx.send(scan_space(&root, min_bytes, &shared));
                ctx.request_repaint();
            })?;
        self.job = Some(Job { progress, result });
        Ok(())
    }

    pub fn cancel(&mut self) {
        if let Some(job) = &self.job {
            job.progress.cancel.store(true, Relaxed);
        }
    }

    /// Accepts the result of a finished scan. A cancelled scan keeps the previous result.
    pub fn poll(&mut self) {
        let Some(job) = &self.job else { return };
        match job.result.try_recv() {
            Ok(report) => {
                self.job = None;
                if let Some(report) = report {
                    self.open_folders.clear();
                    self.set_report(report);
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => self.job = None,
        }
    }

    pub fn is_refreshing(&self) -> bool {
        self.refresh.as_ref().is_some_and(|r| r.manual)
    }

    /// Checks in the background which listed files and folders still exist.
    pub fn start_refresh(&mut self, manual: bool, ctx: &egui::Context) {
        if let Some(running) = &mut self.refresh {
            running.manual |= manual;
            return;
        }
        let Some(report) = self.report.clone().filter(|_| self.job.is_none()) else {
            return;
        };
        let (tx, result) = bounded(1);
        let (ctx, open_folders) = (ctx.clone(), self.open_folders.clone());
        let spawned = std::thread::Builder::new()
            .name("winverdict-refresh".to_string())
            .spawn(move || {
                let _ = tx.send(find_outdated(&report, &open_folders));
                ctx.request_repaint();
            });
        if spawned.is_ok() {
            self.refresh = Some(Refresh {
                result,
                started: Instant::now(),
                manual,
            });
        }
    }

    /// Refreshes regularly while the lists are visible.
    pub fn auto_refresh(&mut self, ctx: &egui::Context) {
        if self.report.is_none() || self.job.is_some() || self.refresh.is_some() {
            return;
        }
        let wait = self.next_refresh.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            self.start_refresh(false, ctx);
        } else {
            ctx.request_repaint_after(wait);
        }
    }

    pub fn poll_refresh(&mut self) -> Option<Refreshed> {
        let refresh = self.refresh.as_ref()?;
        let outdated = match refresh.result.try_recv() {
            Ok(outdated) => outdated,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => {
                self.refresh = None;
                return None;
            }
        };
        // Long lists on slow drives are checked less often.
        let pause = REFRESH_INTERVAL.max(refresh.started.elapsed() * 10);
        let manual = refresh.manual;
        self.next_refresh = Instant::now() + pause;
        self.refresh = None;
        let removed = (!outdated.root_missing).then(|| self.remove_outdated(outdated));
        Some(Refreshed { manual, removed })
    }

    fn remove_outdated(&mut self, mut outdated: Outdated) -> usize {
        let Some(current) = &self.report else {
            return 0;
        };
        // The result may have been replaced since the check started.
        let listed: BTreeMap<&str, &FileStamp> = listed_files(current);
        let is_listed = |f: &FileStamp| listed.get(f.path.as_str()) == Some(&f);
        outdated.deleted.retain(is_listed);
        outdated.changed.retain(is_listed);
        outdated
            .folders
            .retain(|names| open_folder(current, names).0.name == names[names.len() - 1]);
        let removed = outdated.deleted.len() + outdated.changed.len() + outdated.folders.len();
        if removed == 0 {
            return 0;
        }
        let mut report = SpaceReport::clone(current);
        report.forget(&outdated.deleted);
        report.unlist(&outdated.changed);
        for names in &outdated.folders {
            report.forget_folder(names);
        }

        let old_groups = std::mem::take(&mut self.group_of);
        let selected = std::mem::take(&mut self.selected);
        let shown = self.shown;
        self.set_report(report);
        self.shown = shown;
        let still_listed: BTreeSet<String> = self
            .report
            .iter()
            .flat_map(|r| {
                listed_files(r)
                    .into_keys()
                    .map(String::from)
                    .collect::<Vec<_>>()
            })
            .collect();
        for (path, file) in selected {
            // A file selected as a duplicate may now be the only copy. The user has to decide anew.
            let lost_copies = old_groups.contains_key(&path) && !self.group_of.contains_key(&path);
            if still_listed.contains(&path) && !lost_copies {
                self.toggle(&file);
            }
        }
        removed
    }

    /// Whether the file may be selected. The last copy of a duplicate may not.
    pub fn can_select(&self, path: &str) -> bool {
        let (Some(report), Some(group)) = (&self.report, self.group_of.get(path)) else {
            return true;
        };
        report.duplicates[*group]
            .files
            .iter()
            .any(|f| f.stamp.path != path && !self.selected.contains_key(&f.stamp.path))
    }

    pub fn toggle(&mut self, file: &FileStamp) {
        if self.selected.remove(&file.path).is_none() && self.can_select(&file.path) {
            self.selected.insert(file.path.clone(), file.clone());
        }
    }

    pub fn clear_selection(&mut self) {
        self.selected.clear();
    }

    /// The deletion of the selected files, with every group of duplicates they belong to.
    pub fn delete_request(&self) -> FixRequest {
        let groups: BTreeSet<usize> = self
            .selected
            .keys()
            .filter_map(|path| self.group_of.get(path).copied())
            .collect();
        let report = self.report.as_ref();
        FixRequest::RecycleFiles {
            files: self.selected.values().cloned().collect(),
            duplicates: groups
                .into_iter()
                .filter_map(|index| report?.duplicates.get(index))
                .map(|group| group.files.iter().map(|f| f.stamp.clone()).collect())
                .collect(),
        }
    }

    /// Updates the result after files were deleted.
    pub fn forget(&mut self, deleted: &[FileStamp]) {
        let Some(report) = &self.report else { return };
        let mut report = SpaceReport::clone(report);
        report.forget(deleted);
        let shown = self.shown;
        self.set_report(report);
        self.shown = shown;
    }
}

fn listed_files(report: &SpaceReport) -> BTreeMap<&str, &FileStamp> {
    let duplicates = report.duplicates.iter().flat_map(|g| &g.files);
    let files = report.largest.iter().chain(duplicates);
    files.map(|f| (f.stamp.path.as_str(), &f.stamp)).collect()
}

fn is_missing(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

fn find_outdated(report: &SpaceReport, open_folders: &[String]) -> Outdated {
    let mut out = Outdated::default();
    let root = Path::new(&report.root);
    // Folders first: files of a folder that is already missing are then missing as well, so their
    // size is never subtracted twice.
    for depth in 0..=open_folders.len() {
        let names = &open_folders[..depth];
        let (node, path) = open_folder(report, names);
        for child in &node.children {
            if is_missing(&path.join(&child.name)) {
                let mut names = names.to_vec();
                names.push(child.name.clone());
                out.folders.push(names);
            }
        }
    }
    // Only the highest missing folder counts; it includes everything below.
    let all = out.folders.clone();
    out.folders
        .retain(|f| !all.iter().any(|o| o.len() < f.len() && f.starts_with(o)));
    for file in listed_files(report).into_values() {
        if is_missing(Path::new(&file.path)) {
            out.deleted.push(file.clone());
        } else if !file.is_current() {
            out.changed.push(file.clone());
        }
    }
    // Checked last, so a drive unplugged during the check does not empty the lists.
    out.root_missing = !root.is_dir();
    out
}

/// The folder opened by the user and its path, stopping at the first one that no longer exists.
pub fn open_folder<'a>(report: &'a SpaceReport, names: &[String]) -> (&'a FolderNode, PathBuf) {
    let mut node = &report.tree;
    let mut path = Path::new(&report.root).to_path_buf();
    for name in names {
        let Some(child) = node.children.iter().find(|c| c.name == *name) else {
            break;
        };
        node = child;
        path.push(name);
    }
    (node, path)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use winverdict_core::space::{DuplicateGroup, FileEntry};

    pub fn report() -> SpaceReport {
        let time = "2025-03-04T05:06:07Z".parse().unwrap();
        let entry = |path: &str, bytes: u64| FileEntry {
            stamp: FileStamp {
                path: path.to_string(),
                bytes,
                modified: Some(time),
            },
            created: Some(time),
            protected: path.contains("Windows"),
        };
        let folder = |name: &str, bytes: u64, children| FolderNode {
            name: name.to_string(),
            bytes,
            files: bytes >> 20,
            children,
        };
        let copies = [
            r"D:\data\film\liburan keluarga.mp4",
            r"D:\data\arsip\2024\foto dan video\liburan keluarga (1).mp4",
        ];
        SpaceReport {
            root: r"D:\data".to_string(),
            min_bytes: 1 << 20,
            finished_at: time,
            unreadable: 2,
            cloud_only: 3,
            largest: vec![
                entry(r"D:\data\Windows\install.wim", 5 << 30),
                entry(copies[0], 2 << 30),
                entry(copies[1], 2 << 30),
                entry(r"D:\data\backup.zip", 700 << 20),
            ],
            duplicates: vec![DuplicateGroup {
                bytes: 2 << 30,
                files: copies.map(|path| entry(path, 2 << 30)).to_vec(),
            }],
            tree: folder(
                r"D:\data",
                10 << 30,
                vec![
                    folder("Windows", 5 << 30, vec![]),
                    folder("arsip", 2 << 30, vec![folder("2024", 2 << 30, vec![])]),
                    folder("film", 2 << 30, vec![]),
                ],
            ),
        }
    }

    #[test]
    fn one_copy_always_stays_unselected() {
        let mut analyzer = StorageAnalyzer::default();
        analyzer.set_report(report());
        let files: Vec<FileStamp> = report().largest.into_iter().map(|f| f.stamp).collect();

        analyzer.toggle(&files[1]);
        assert!(!analyzer.can_select(&files[2].path));
        analyzer.toggle(&files[2]);
        analyzer.toggle(&files[3]);
        assert_eq!(analyzer.selected().len(), 2);
        let FixRequest::RecycleFiles {
            files: f,
            duplicates,
        } = analyzer.delete_request()
        else {
            panic!();
        };
        assert_eq!((f.len(), duplicates.len(), duplicates[0].len()), (2, 1, 2));

        analyzer.forget(&files[1..2]);
        assert!(analyzer.selected().is_empty());
        assert!(analyzer.report().unwrap().duplicates.is_empty());
        assert!(analyzer.can_select(&files[2].path));
    }

    #[test]
    fn files_deleted_elsewhere_disappear_from_the_lists() {
        let dir = std::env::temp_dir().join(format!("winverdict_refresh_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("old")).unwrap();
        let stamp = |name: &str| {
            let path = dir.join(name);
            std::fs::write(&path, "same").unwrap();
            let meta = std::fs::metadata(&path).unwrap();
            FileStamp::new(path.to_str().unwrap().to_string(), &meta)
        };
        let files = ["a.txt", r"old\b.txt", "c.txt", "d.txt"].map(stamp);
        let entry = |stamp: &FileStamp| FileEntry {
            stamp: stamp.clone(),
            created: None,
            protected: false,
        };
        let mut result = report();
        result.root = dir.to_str().unwrap().to_string();
        result.largest = files.iter().map(entry).collect();
        result.duplicates = vec![DuplicateGroup {
            bytes: 4,
            files: files[..2].iter().map(entry).collect(),
        }];
        result.tree = FolderNode {
            name: result.root.clone(),
            bytes: 116,
            files: 14,
            children: vec![FolderNode {
                name: "old".to_string(),
                bytes: 104,
                files: 11,
                children: vec![],
            }],
        };
        let mut analyzer = StorageAnalyzer::default();
        analyzer.set_report(result);
        analyzer.toggle(&files[0]);
        analyzer.toggle(&files[2]);
        let check = |analyzer: &StorageAnalyzer| find_outdated(&analyzer.report().unwrap(), &[]);

        let outdated = check(&analyzer);
        assert_eq!(analyzer.remove_outdated(outdated), 0);
        assert_eq!(analyzer.selected().len(), 2);

        std::fs::remove_dir_all(dir.join("old")).unwrap();
        std::fs::write(&files[3].path, "changed").unwrap();
        let (first, second) = (check(&analyzer), check(&analyzer));
        assert_eq!(analyzer.remove_outdated(first), 3);
        // The same finding must not be subtracted again.
        assert_eq!(analyzer.remove_outdated(second), 0);
        let now = analyzer.report().unwrap();
        assert!(now.duplicates.is_empty() && now.tree.children.is_empty());
        assert_eq!((now.tree.bytes, now.tree.files), (12, 3));
        assert_eq!(now.largest.len(), 2);
        // The remaining copy is no longer a duplicate and must be selected again on purpose.
        let selected: Vec<_> = analyzer.selected().values().collect();
        assert_eq!(selected, [&files[2]]);

        std::fs::remove_dir_all(&dir).unwrap();
        assert!(check(&analyzer).root_missing);
    }

    #[test]
    fn folders_open_by_name() {
        let report = report();
        let names = ["arsip", "2024", "gone"].map(String::from);
        let (node, path) = open_folder(&report, &names);
        assert_eq!(node.name, "2024");
        assert_eq!(path, Path::new(r"D:\data").join("arsip").join("2024"));
    }
}

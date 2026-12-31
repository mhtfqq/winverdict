//! State of the Storage Analyzer: the running scan, its result and the files the user selected.

use crate::fixes::FixRequest;
use crossbeam_channel::{Receiver, TryRecvError, bounded};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use winverdict_collectors::{local_drives, scan_space};
use winverdict_core::space::{FileStamp, FolderNode, SpaceProgress, SpaceReport};

/// Choices for the smallest file that is listed.
pub const MIN_SIZES: [u64; 4] = [100 << 10, 1 << 20, 10 << 20, 100 << 20];
/// Entries shown per list until the user asks for more.
pub const PAGE: usize = 50;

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
    fn folders_open_by_name() {
        let report = report();
        let names = ["arsip", "2024", "gone"].map(String::from);
        let (node, path) = open_folder(&report, &names);
        assert_eq!(node.name, "2024");
        assert_eq!(path, Path::new(r"D:\data").join("arsip").join("2024"));
    }
}

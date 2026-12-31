//! Compact local scan history for the trend charts.

use crate::diff::reclaimable_bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use winverdict_core::fsutil::{app_data_dir, atomic_write, read_to_string_limited};
use winverdict_core::{AuditReport, Domain, Severity};

pub const DEFAULT_RETENTION: usize = 30;
const MAX_ENTRY_BYTES: u64 = 256 * 1024;
const FILE_PREFIX: &str = "scan-";
const FILE_SUFFIX: &str = ".json";

/// Key figures of one scan. Contains no user name, computer name or file path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub captured_at: DateTime<Utc>,
    pub app_version: String,
    pub quick_mode: bool,
    pub elevated: bool,
    pub overall_score: u8,
    pub domain_scores: Vec<(Domain, Option<u8>)>,
    pub boot_duration_ms: Option<u64>,
    pub battery_health_pct: Option<f64>,
    /// Limited to the folders both scan modes measure, so quick and full scans are comparable.
    pub reclaimable_bytes: Option<u64>,
    /// Language-invariant verdict keys.
    pub findings: Vec<(String, Severity)>,
}

impl HistoryEntry {
    pub fn from_report(report: &AuditReport) -> Self {
        let snapshot = &report.snapshot;
        Self {
            captured_at: report.captured_at,
            app_version: report.app_version.clone(),
            quick_mode: snapshot.quick_mode.unwrap_or(false),
            elevated: report.elevated,
            overall_score: report.overall_score,
            domain_scores: report
                .domain_scores
                .iter()
                .map(|d| (d.domain, d.score))
                .collect(),
            boot_duration_ms: snapshot
                .boot
                .data
                .as_ref()
                .and_then(|b| b.last_boot_total_ms),
            battery_health_pct: snapshot.power.data.as_ref().and_then(|p| p.health_pct),
            reclaimable_bytes: snapshot
                .storage
                .data
                .as_ref()
                .map(|s| reclaimable_bytes(s, false)),
            findings: report
                .findings
                .iter()
                .map(|f| (f.variant.clone(), f.severity))
                .collect(),
        }
    }

    fn file_name(&self) -> String {
        let stamp = self.captured_at.format("%Y%m%dT%H%M%S%3fZ");
        format!("{FILE_PREFIX}{stamp}{FILE_SUFFIX}")
    }
}

/// Directory with one JSON file per scan.
#[derive(Debug, Clone)]
pub struct HistoryStore {
    dir: PathBuf,
}

impl HistoryStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// `%LOCALAPPDATA%\WinVerdict\history`
    pub fn in_app_data() -> Option<Self> {
        app_data_dir().map(|dir| Self::new(dir.join("history")))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Stores a scan and deletes the oldest ones beyond `retention`. Zero turns recording off and
    /// leaves existing entries alone.
    pub fn record(&self, entry: &HistoryEntry, retention: usize) -> io::Result<()> {
        if retention == 0 {
            return Ok(());
        }
        let json = serde_json::to_vec(entry)?;
        atomic_write(&self.dir.join(entry.file_name()), &json)?;
        self.prune(retention)
    }

    pub fn prune(&self, retention: usize) -> io::Result<()> {
        let files = self.files()?;
        let excess = files.len().saturating_sub(retention);
        for path in &files[..excess] {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    /// All readable scans, oldest first. Damaged files are skipped.
    pub fn load(&self) -> Vec<HistoryEntry> {
        let mut entries: Vec<HistoryEntry> = self
            .files()
            .unwrap_or_default()
            .iter()
            .filter_map(|path| read_to_string_limited(path, MAX_ENTRY_BYTES).ok())
            .filter_map(|text| serde_json::from_str(&text).ok())
            .collect();
        entries.sort_by_key(|e| e.captured_at);
        entries
    }

    pub fn clear(&self) -> io::Result<()> {
        self.files()?.iter().try_for_each(fs::remove_file)
    }

    /// Own files only, oldest first: the time stamp in the name sorts chronologically.
    fn files(&self) -> io::Result<Vec<PathBuf>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with(FILE_PREFIX) && name.ends_with(FILE_SUFFIX)
            })
            .map(|e| e.path())
            .collect();
        files.sort();
        Ok(files)
    }
}

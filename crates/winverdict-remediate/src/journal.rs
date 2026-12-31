use crate::types::{JournalEntry, RemediationError};
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use winverdict_core::Msg;
use winverdict_core::fsutil::{app_data_dir, atomic_write, read_to_string_limited};

const JOURNAL_SCHEMA_VERSION: u32 = 1;
const MAX_JOURNAL_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Serialize)]
struct JournalToDisk<'a> {
    schema_version: u32,
    entries: &'a [JournalEntry],
}

#[derive(Deserialize)]
struct JournalFromDisk {
    entries: Vec<JournalEntry>,
}

/// Persistent JSON Undo Journal tracking every opt-in remediation performed.
#[derive(Debug, Clone)]
pub struct UndoJournal {
    path: PathBuf,
    pub entries: Vec<JournalEntry>,
    /// Set if an existing journal could be neither read nor set aside. Saving would destroy it.
    blocked: Option<String>,
}

pub fn default_journal_path() -> PathBuf {
    app_data_dir()
        .unwrap_or_else(|| std::env::temp_dir().join("WinVerdict"))
        .join("undo_journal.json")
}

impl UndoJournal {
    /// Loads the journal. A damaged file is renamed instead of being overwritten, because it may
    /// hold the only copy of a previous state.
    pub fn load_or_new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut journal = Self {
            path,
            entries: Vec::new(),
            blocked: None,
        };
        let problem = match read_to_string_limited(&journal.path, MAX_JOURNAL_BYTES) {
            Ok(text) => match serde_json::from_str::<JournalFromDisk>(&text) {
                Ok(disk) => {
                    journal.entries = disk.entries;
                    return journal;
                }
                Err(e) => e.to_string(),
            },
            Err(e) if e.kind() == ErrorKind::NotFound => return journal,
            Err(e) => e.to_string(),
        };

        let mut backup = journal.path.as_os_str().to_os_string();
        backup.push(format!(".corrupt-{}", chrono::Utc::now().timestamp()));
        if std::fs::rename(&journal.path, &backup).is_err() {
            journal.blocked = Some(problem);
        }
        journal
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Persists `entry`. On failure the in-memory list is left unchanged too.
    pub fn record(&mut self, entry: JournalEntry) -> Result<(), RemediationError> {
        self.entries.insert(0, entry);
        self.save().inspect_err(|_| {
            self.entries.remove(0);
        })
    }

    pub(crate) fn save(&self) -> Result<(), RemediationError> {
        if let Some(reason) = &self.blocked {
            return Err(RemediationError::with(Msg::ErrJournal, reason));
        }
        let disk = JournalToDisk {
            schema_version: JOURNAL_SCHEMA_VERSION,
            entries: &self.entries,
        };
        let raw = serde_json::to_vec_pretty(&disk)
            .map_err(|e| RemediationError::with(Msg::ErrJournal, e))?;
        atomic_write(&self.path, &raw).map_err(|e| RemediationError::with(Msg::ErrJournal, e))
    }
}

pub(crate) fn new_entry_id() -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    format!(
        "{}-{}-{}",
        chrono::Utc::now().timestamp_millis(),
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

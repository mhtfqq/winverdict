use crate::types::JournalEntry;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const JOURNAL_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalDiskFormat {
    schema_version: u32,
    entries: Vec<JournalEntry>,
}

/// Persistent JSON Undo Journal tracking every opt-in remediation performed.
#[derive(Debug, Clone)]
pub struct UndoJournal {
    path: PathBuf,
    pub entries: Vec<JournalEntry>,
}

pub fn default_journal_path() -> PathBuf {
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local_app)
            .join("WinVerdict")
            .join("undo_journal.json")
    } else {
        std::env::temp_dir()
            .join("WinVerdict")
            .join("undo_journal.json")
    }
}

impl UndoJournal {
    pub fn load_or_new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let entries = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<JournalDiskFormat>(&s).ok())
            .map(|d| d.entries)
            .unwrap_or_default();
        Self { path, entries }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&mut self, entry: JournalEntry) -> Result<(), String> {
        self.entries.insert(0, entry);
        self.save()
    }

    pub fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create journal directory: {e}"))?;
        }
        let disk = JournalDiskFormat {
            schema_version: JOURNAL_SCHEMA_VERSION,
            entries: self.entries.clone(),
        };
        let raw = serde_json::to_string_pretty(&disk)
            .map_err(|e| format!("Failed to serialize undo journal: {e}"))?;
        std::fs::write(&self.path, raw).map_err(|e| format!("Failed to persist undo journal: {e}"))
    }
}

pub fn new_entry_id(prefix: &str) -> String {
    let now = chrono::Utc::now();
    format!(
        "{prefix}-{}-{}",
        now.timestamp(),
        now.timestamp_subsec_millis()
    )
}

//! Opt-in, Safe-tier remediation.
//!
//! [`Remediator`] is the only way to change the system: it executes nothing but a
//! [`DryRunPreview`] it created itself, and it persists the previous state of a reversible change
//! in the [`UndoJournal`] before touching anything. Files moved to the Recycle Bin are journaled
//! right after the move, because Windows only then reports where they are.

mod cleanup;
mod journal;
mod recycle;
mod restore_point;
mod startup;
mod types;
mod wsl;

pub use cleanup::{is_path_in_safe_allowlist, preview_clean_bucket, preview_empty_recycle_bin};
pub use journal::{UndoJournal, default_journal_path};
pub use recycle::preview_recycle_files;
pub use restore_point::create_system_restore_point;
pub use startup::StartupKeys;
pub use types::{
    ActionStats, DryRunPreview, JournalEntry, RecycledFile, RemediationError, RiskTier,
    RollbackPayload, SafeActionKind,
};
pub use wsl::{default_wslconfig_path, recommended_wsl_memory_gb, render_updated_wslconfig};

use std::path::{Path, PathBuf};
use winverdict_core::Msg;
use winverdict_core::space::FileStamp;

/// Executes previews and rollbacks against a set of system locations.
#[derive(Debug, Clone)]
pub struct Remediator {
    pub startup_keys: StartupKeys,
    /// The only file a WSL change or rollback may touch.
    pub wslconfig_path: Option<PathBuf>,
}

impl Default for Remediator {
    fn default() -> Self {
        Self {
            startup_keys: StartupKeys::default(),
            wslconfig_path: default_wslconfig_path(),
        }
    }
}

impl Remediator {
    fn wslconfig(&self) -> Result<&Path, RemediationError> {
        self.wslconfig_path
            .as_deref()
            .ok_or_else(|| RemediationError::with(Msg::ErrWslUnreadable, "%USERPROFILE%"))
    }

    pub fn preview_startup(
        &self,
        name: &str,
        enable: bool,
    ) -> Result<DryRunPreview, RemediationError> {
        startup::preview(&self.startup_keys, name, enable)
    }

    pub fn preview_wslconfig(
        &self,
        memory_gb: u32,
        auto_reclaim: &str,
    ) -> Result<DryRunPreview, RemediationError> {
        wsl::preview(self.wslconfig()?, memory_gb, auto_reclaim)
    }

    /// Applies a confirmed preview and returns the journal entry describing the result.
    pub fn execute(
        &self,
        journal: &mut UndoJournal,
        preview: &DryRunPreview,
    ) -> Result<JournalEntry, RemediationError> {
        let action = preview.action.clone();
        match &preview.action {
            SafeActionKind::CleanCacheBucket { path, .. } => {
                let stats = cleanup::clean_bucket(Path::new(path))?;
                record_irreversible(journal, action, stats)
            }
            SafeActionKind::EmptyRecycleBin => {
                cleanup::empty_recycle_bin()?;
                record_irreversible(journal, action, preview.stats)
            }
            SafeActionKind::ToggleUserStartup { name, enable } => {
                // Fails if the Run entry disappeared after the preview.
                self.preview_startup(name, *enable)?;
                let payload = RollbackPayload::UserStartupApproved {
                    name: name.clone(),
                    previous_bytes: startup::read_approved(&self.startup_keys, name)?,
                };
                apply_reversible(journal, action, payload, || {
                    startup::write_state(&self.startup_keys, name, *enable)
                })
            }
            SafeActionKind::ConfigureWslConfig {
                memory_gb,
                auto_reclaim,
            } => {
                let path = self.wslconfig()?;
                if wsl::preview(path, *memory_gb, auto_reclaim)?.affected_items
                    != preview.affected_items
                {
                    return Err(RemediationError::new(Msg::ErrPreviewStale));
                }
                let previous = wsl::read_existing(path)?;
                let updated =
                    render_updated_wslconfig(previous.as_deref(), *memory_gb, auto_reclaim);
                let payload = RollbackPayload::WslConfigFile {
                    path: path.to_string_lossy().into_owned(),
                    previous_content: previous,
                };
                apply_reversible(journal, action, payload, || {
                    wsl::write(path, Some(&updated))
                })
            }
            SafeActionKind::RecycleFiles { files, duplicates } => {
                recycle_files(journal, files, duplicates)
            }
        }
    }

    /// Restores the state stored in a reversible journal entry and marks it as rolled back.
    pub fn rollback(
        &self,
        journal: &mut UndoJournal,
        entry_id: &str,
    ) -> Result<(), RemediationError> {
        let index = journal
            .entries
            .iter()
            .position(|e| e.id == entry_id)
            .ok_or_else(|| RemediationError::new(Msg::ErrEntryUnknown))?;
        let entry = &journal.entries[index];
        if entry.rolled_back {
            return Err(RemediationError::new(Msg::ErrAlreadyRolledBack));
        }

        match &entry.rollback_payload {
            RollbackPayload::UserStartupApproved {
                name,
                previous_bytes,
            } => startup::write_approved(&self.startup_keys, name, previous_bytes.as_deref())?,
            RollbackPayload::WslConfigFile {
                path,
                previous_content,
            } => {
                // The journal is an ordinary user-writable file, so its path is not trusted.
                let expected = self.wslconfig()?;
                if !path.eq_ignore_ascii_case(&expected.to_string_lossy()) {
                    return Err(RemediationError::with(Msg::ErrRollbackPath, path));
                }
                wsl::back_up(expected)?;
                wsl::write(expected, previous_content.as_deref())?;
            }
            RollbackPayload::RecycledFiles { files } => {
                let failed = recycle::restore(files);
                if let Some(first) = failed.first() {
                    let error = RemediationError::with(Msg::ErrRecycleRestore, &first.file.path);
                    // The remaining files can be tried again later.
                    journal.entries[index].rollback_payload =
                        RollbackPayload::RecycledFiles { files: failed };
                    journal.save()?;
                    return Err(error);
                }
            }
            RollbackPayload::NonReversibleCacheCleanup => {
                return Err(RemediationError::new(Msg::ErrNotReversible));
            }
        }

        journal.entries[index].rolled_back = true;
        journal.entries[index].rolled_back_at = Some(chrono::Utc::now());
        journal.save()
    }
}

fn recycle_files(
    journal: &mut UndoJournal,
    files: &[FileStamp],
    duplicates: &[Vec<FileStamp>],
) -> Result<JournalEntry, RemediationError> {
    let entry = |recycled: Vec<RecycledFile>| {
        let stats = ActionStats {
            items: recycled.len() as u64,
            skipped: (files.len() - recycled.len()) as u64,
            bytes: recycled.iter().map(|f| f.file.bytes).sum(),
        };
        let action = SafeActionKind::RecycleFiles {
            files: recycled.iter().map(|f| f.file.clone()).collect(),
            duplicates: Vec::new(),
        };
        JournalEntry::new(
            action,
            stats,
            RollbackPayload::RecycledFiles { files: recycled },
        )
    };
    // The locations in the Recycle Bin are only known afterwards, but a journal that cannot be
    // written must stop the action before it starts.
    journal.save()?;
    let entry = entry(recycle::recycle(files, duplicates)?);
    journal.record(entry.clone())?;
    Ok(entry)
}

fn record_irreversible(
    journal: &mut UndoJournal,
    action: SafeActionKind,
    stats: ActionStats,
) -> Result<JournalEntry, RemediationError> {
    let entry = JournalEntry::new(action, stats, RollbackPayload::NonReversibleCacheCleanup);
    journal.record(entry.clone())?;
    Ok(entry)
}

/// Journals the previous state first, so a crash or full disk can never leave an unrecorded change.
fn apply_reversible(
    journal: &mut UndoJournal,
    action: SafeActionKind,
    payload: RollbackPayload,
    change: impl FnOnce() -> Result<(), RemediationError>,
) -> Result<JournalEntry, RemediationError> {
    let stats = ActionStats {
        items: 1,
        ..ActionStats::default()
    };
    let entry = JournalEntry::new(action, stats, payload);
    journal.record(entry.clone())?;
    if let Err(error) = change() {
        journal.entries.retain(|e| e.id != entry.id);
        journal.save()?;
        return Err(error);
    }
    Ok(entry)
}

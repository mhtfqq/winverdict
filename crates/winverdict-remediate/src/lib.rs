pub mod cleanup;
pub mod journal;
pub mod restore_point;
pub mod startup;
pub mod types;
pub mod wsl;

pub use cleanup::{
    execute_clean_bucket, execute_empty_recycle_bin, is_path_in_safe_allowlist,
    preview_clean_bucket,
};
pub use journal::{UndoJournal, default_journal_path};
pub use restore_point::create_system_restore_point;
pub use startup::{
    execute_toggle_user_startup, preview_toggle_user_startup, rollback_user_startup,
};
pub use types::{
    DryRunPreview, ExecutionOutcome, JournalEntry, RiskTier, RollbackPayload, SafeActionKind,
};
pub use wsl::{
    default_wslconfig_path, execute_write_wslconfig, preview_write_wslconfig,
    recommended_wsl_memory_gb, rollback_wslconfig,
};

/// Executes rollback for a reversible journal entry and updates the journal on disk.
pub fn rollback_journal_entry(journal: &mut UndoJournal, entry_id: &str) -> Result<String, String> {
    let idx = journal
        .entries
        .iter()
        .position(|e| e.id == entry_id)
        .ok_or_else(|| format!("Journal entry `{entry_id}` not found."))?;

    if journal.entries[idx].rolled_back {
        return Err("This action has already been rolled back.".to_string());
    }
    if !journal.entries[idx].reversible {
        return Err(
            "This action is non-reversible (deleted temporary cache files cannot be restored)."
                .to_string(),
        );
    }

    let payload = journal.entries[idx].rollback_payload.clone();
    let msg = match payload {
        RollbackPayload::UserStartupApproved {
            name,
            previous_bytes,
        } => {
            rollback_user_startup(&name, previous_bytes.as_deref())?;
            format!("Restored original startup approval state for `{name}`.")
        }
        RollbackPayload::WslConfigFile {
            path,
            previous_content,
        } => {
            rollback_wslconfig(std::path::Path::new(&path), previous_content.as_deref())?;
            format!("Restored previous .wslconfig state at `{path}`.")
        }
        RollbackPayload::NonReversibleCacheCleanup => {
            return Err("Temporary cache cleanup cannot be rolled back.".to_string());
        }
    };

    journal.entries[idx].rolled_back = true;
    journal.entries[idx].rolled_back_at = Some(chrono::Utc::now());
    journal.save()?;
    Ok(msg)
}

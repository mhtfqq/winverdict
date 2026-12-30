use std::path::Path;
use winverdict_remediate::cleanup::{execute_clean_dir_unchecked, preview_clean_dir_unchecked};
use winverdict_remediate::{
    UndoJournal, execute_clean_bucket, execute_write_wslconfig, is_path_in_safe_allowlist,
    preview_clean_bucket, preview_write_wslconfig, recommended_wsl_memory_gb,
    rollback_journal_entry,
};

fn unique_test_dir(name: &str) -> std::path::PathBuf {
    let ts = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("winverdict_test_{name}_{ts}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn allowlist_rejects_arbitrary_and_traversal_paths() {
    assert!(!is_path_in_safe_allowlist(Path::new(
        r"C:\Windows\System32"
    )));
    assert!(!is_path_in_safe_allowlist(Path::new(r"C:\Users")));
    assert!(!is_path_in_safe_allowlist(Path::new(
        r"C:\Windows\Temp\..\System32"
    )));
    assert!(preview_clean_bucket("Bad", Path::new(r"C:\Windows\System32")).is_err());
    assert!(execute_clean_bucket("Bad", Path::new(r"C:\Windows\System32")).is_err());
}

#[test]
fn cleanup_dry_run_is_non_destructive_and_execute_reclaims_files() {
    let root = unique_test_dir("cleanup");
    let sub = root.join("nested");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(root.join("a.tmp"), vec![1u8; 1024]).unwrap();
    std::fs::write(sub.join("b.log"), vec![2u8; 2048]).unwrap();

    // Dry-run must NOT mutate anything
    let preview = preview_clean_dir_unchecked("Test Cache", &root).unwrap();
    assert_eq!(preview.estimated_reclaim_bytes, Some(3072));
    assert!(!preview.reversible);
    assert!(root.join("a.tmp").exists());
    assert!(sub.join("b.log").exists());

    // Execution removes files and empty nested dirs, preserving root
    let outcome = execute_clean_dir_unchecked("Test Cache", &root).unwrap();
    assert_eq!(outcome.items_affected, 2);
    assert_eq!(outcome.bytes_reclaimed, 3072);
    assert!(root.exists());
    assert!(!root.join("a.tmp").exists());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn wslconfig_create_and_rollback_removes_newly_created_file() {
    let dir = unique_test_dir("wsl_new");
    let cfg = dir.join(".wslconfig");
    let journal_path = dir.join("undo_journal.json");

    let preview = preview_write_wslconfig(&cfg, 8, "gradual");
    assert!(preview.reversible);
    assert!(!cfg.exists());

    let outcome = execute_write_wslconfig(&cfg, 8, "gradual").unwrap();
    assert!(cfg.exists());
    let written = std::fs::read_to_string(&cfg).unwrap();
    assert!(written.contains("memory=8GB"));
    assert!(written.contains("autoMemoryReclaim=gradual"));

    let mut journal = UndoJournal::load_or_new(&journal_path);
    let entry_id = outcome.journal_entry.id.clone();
    journal.record(outcome.journal_entry).unwrap();

    // Reload from disk and verify rollback deletes the newly created file
    let mut reloaded = UndoJournal::load_or_new(&journal_path);
    rollback_journal_entry(&mut reloaded, &entry_id).unwrap();
    assert!(!cfg.exists());
    assert!(reloaded.entries[0].rolled_back);

    // Second rollback attempt must cleanly fail
    assert!(rollback_journal_entry(&mut reloaded, &entry_id).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wslconfig_update_preserves_user_keys_and_rolls_back_losslessly() {
    let dir = unique_test_dir("wsl_existing");
    let cfg = dir.join(".wslconfig");
    let journal_path = dir.join("undo_journal.json");

    let original = "[wsl2]\nprocessors=6\nswap=2GB\n";
    std::fs::write(&cfg, original).unwrap();

    let outcome = execute_write_wslconfig(&cfg, 10, "gradual").unwrap();
    let updated = std::fs::read_to_string(&cfg).unwrap();
    assert!(updated.contains("processors=6"));
    assert!(updated.contains("swap=2GB"));
    assert!(updated.contains("memory=10GB"));
    assert!(updated.contains("autoMemoryReclaim=gradual"));

    let mut journal = UndoJournal::load_or_new(&journal_path);
    let entry_id = outcome.journal_entry.id.clone();
    journal.record(outcome.journal_entry).unwrap();

    rollback_journal_entry(&mut journal, &entry_id).unwrap();
    let restored = std::fs::read_to_string(&cfg).unwrap();
    assert_eq!(restored, original);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recommended_wsl_memory_scales_sanely() {
    assert_eq!(recommended_wsl_memory_gb(8 * 1024 * 1024 * 1024), 4);
    assert_eq!(recommended_wsl_memory_gb(16 * 1024 * 1024 * 1024), 5);
    assert_eq!(recommended_wsl_memory_gb(32 * 1024 * 1024 * 1024), 10);
    assert_eq!(recommended_wsl_memory_gb(128 * 1024 * 1024 * 1024), 16);
}

use std::path::{Path, PathBuf};
use winverdict_core::{Locale, Msg};
use winverdict_remediate::{
    Remediator, StartupKeys, UndoJournal, recommended_wsl_memory_gb, render_updated_wslconfig,
};

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("winverdict_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn config(&self) -> PathBuf {
        self.0.join(".wslconfig")
    }

    fn remediator(&self) -> Remediator {
        Remediator {
            startup_keys: StartupKeys {
                run: r"Software\WinVerdictTests\unused".to_string(),
                approved: r"Software\WinVerdictTests\unused".to_string(),
            },
            wslconfig_path: Some(self.config()),
        }
    }

    fn journal(&self) -> UndoJournal {
        UndoJournal::load_or_new(self.0.join("undo_journal.json"))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn wslconfig_create_and_rollback_removes_newly_created_file() {
    let dir = TestDir::new("wsl_new");
    let remediator = dir.remediator();

    let preview = remediator.preview_wslconfig(8, "gradual").unwrap();
    assert!(preview.reversible);
    assert!(!dir.config().exists());

    let entry = remediator.execute(&mut dir.journal(), &preview).unwrap();
    let written = read(&dir.config());
    assert!(written.contains("memory=8GB") && written.contains("autoMemoryReclaim=gradual"));

    // Reload from disk to prove that rollback works after a restart.
    let mut journal = dir.journal();
    remediator.rollback(&mut journal, &entry.id).unwrap();
    assert!(!dir.config().exists());

    let mut journal = dir.journal();
    assert!(journal.entries[0].rolled_back && journal.entries[0].rolled_back_at.is_some());
    let again = remediator.rollback(&mut journal, &entry.id).unwrap_err();
    assert_eq!(again.message(), Msg::ErrAlreadyRolledBack);
}

#[test]
fn wslconfig_update_preserves_user_keys_and_rolls_back_losslessly() {
    let dir = TestDir::new("wsl_existing");
    let remediator = dir.remediator();
    let original = "\u{feff}# mine\r\n[wsl2]\r\nprocessors=6\r\nswap=2GB";
    std::fs::write(dir.config(), original).unwrap();

    let preview = remediator.preview_wslconfig(10, "gradual").unwrap();
    let mut journal = dir.journal();
    let entry = remediator.execute(&mut journal, &preview).unwrap();
    assert_eq!(
        read(&dir.config()),
        "\u{feff}# mine\r\n[wsl2]\r\nprocessors=6\r\nswap=2GB\r\nmemory=10GB\r\n\r\n\
         [experimental]\r\nautoMemoryReclaim=gradual\r\n"
    );

    remediator.rollback(&mut journal, &entry.id).unwrap();
    assert_eq!(read(&dir.config()), original);
}

#[test]
fn wslconfig_edits_made_after_the_change_are_backed_up_on_rollback() {
    let dir = TestDir::new("wsl_backup");
    let remediator = dir.remediator();
    let mut journal = dir.journal();
    let preview = remediator.preview_wslconfig(8, "gradual").unwrap();
    let entry = remediator.execute(&mut journal, &preview).unwrap();
    std::fs::write(dir.config(), "[wsl2]\nmemory=12GB\n").unwrap();
    remediator.rollback(&mut journal, &entry.id).unwrap();
    assert_eq!(
        read(&dir.0.join(".wslconfig.winverdict.bak")),
        "[wsl2]\nmemory=12GB\n"
    );
}

#[test]
fn a_stale_preview_or_unreadable_config_is_refused() {
    let dir = TestDir::new("wsl_stale");
    let remediator = dir.remediator();
    let mut journal = dir.journal();

    let preview = remediator.preview_wslconfig(8, "gradual").unwrap();
    std::fs::write(dir.config(), "[wsl2]\nprocessors=2\n").unwrap();
    let error = remediator.execute(&mut journal, &preview).unwrap_err();
    assert_eq!(error.message(), Msg::ErrPreviewStale);
    assert_eq!(read(&dir.config()), "[wsl2]\nprocessors=2\n");

    std::fs::write(dir.config(), [0xFF, 0xFE, 0x5B, 0x00]).unwrap();
    let error = remediator.preview_wslconfig(8, "gradual").unwrap_err();
    assert_eq!(error.message(), Msg::ErrWslUnreadable);
    assert!(journal.entries.is_empty());
}

#[test]
fn rollback_ignores_paths_planted_in_the_journal() {
    let dir = TestDir::new("wsl_path");
    let remediator = dir.remediator();
    let mut journal = dir.journal();
    let preview = remediator.preview_wslconfig(8, "gradual").unwrap();
    let entry = remediator.execute(&mut journal, &preview).unwrap();

    let other = Remediator {
        wslconfig_path: Some(dir.0.join("elsewhere").join(".wslconfig")),
        ..remediator
    };
    let error = other.rollback(&mut journal, &entry.id).unwrap_err();
    assert_eq!(error.message(), Msg::ErrRollbackPath);
    assert!(dir.config().exists());
}

#[test]
fn damaged_journal_is_set_aside_instead_of_overwritten() {
    let dir = TestDir::new("journal_corrupt");
    std::fs::write(dir.0.join("undo_journal.json"), "{ truncated").unwrap();
    assert!(dir.journal().entries.is_empty());
    let backup = std::fs::read_dir(&dir.0)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
        .unwrap();
    assert_eq!(read(&backup.path()), "{ truncated");
}

#[test]
fn journals_written_by_version_1_0_still_load() {
    let dir = TestDir::new("journal_v1");
    let old = r#"{"schema_version":1,"entries":[{"id":"startup-1-2","timestamp":"2026-01-02T03:04:05Z",
        "title":"Disabled Startup App: X","detail":"d","reversible":true,"rolled_back":false,
        "rolled_back_at":null,"rollback_payload":{"kind":"user_startup_approved","name":"X",
        "previous_bytes":[2,0,0,0,0,0,0,0,0,0,0,0]}}]}"#;
    std::fs::write(dir.0.join("undo_journal.json"), old).unwrap();
    let journal = dir.journal();
    assert_eq!(journal.entries.len(), 1);
    assert_eq!(
        journal.entries[0].localized_title(Locale::Th),
        "Disabled Startup App: X"
    );
}

#[test]
fn previews_are_available_in_every_language() {
    let dir = TestDir::new("preview_lang");
    let preview = dir.remediator().preview_wslconfig(8, "gradual").unwrap();
    let texts: Vec<_> = Locale::ALL
        .iter()
        .map(|&l| (preview.title(l), preview.summary(l), preview.warnings(l)))
        .collect();
    assert_ne!(texts[0], texts[1]);
    assert_ne!(texts[0], texts[2]);
    assert!(texts.iter().all(|t| t.0.contains('8') && !t.2.is_empty()));
}

#[test]
fn wslconfig_rendering_replaces_managed_keys_in_place() {
    let old = "[experimental]\nautoMemoryReclaim=disabled\n[wsl2]\nMemory = 20GB\n";
    assert_eq!(
        render_updated_wslconfig(Some(old), 6, "gradual"),
        "[experimental]\nautoMemoryReclaim=gradual\n[wsl2]\nmemory=6GB\n"
    );
}

#[test]
fn recommended_wsl_memory_scales_sanely() {
    const GB: u64 = 1024 * 1024 * 1024;
    assert_eq!(recommended_wsl_memory_gb(8 * GB), 4);
    assert_eq!(recommended_wsl_memory_gb(16 * GB), 5);
    assert_eq!(recommended_wsl_memory_gb(32 * GB), 10);
    assert_eq!(recommended_wsl_memory_gb(128 * GB), 16);
}

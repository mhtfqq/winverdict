//! Uses the real Recycle Bin, but only for tiny files these tests create. All of them are restored.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::slice::from_ref;
use winverdict_core::Msg;
use winverdict_core::space::FileStamp;
use winverdict_remediate::{Remediator, RollbackPayload, UndoJournal, preview_recycle_files};

/// Below `target`, because everything in `%TEMP%` is protected as application data.
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap()
            .join("target")
            .join(format!("recycle-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, content: &str) -> FileStamp {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        FileStamp::new(path.to_str().unwrap().to_string(), &meta)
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

#[test]
fn recycled_files_are_journaled_and_restored() {
    let dir = TestDir::new("roundtrip");
    let copies = [
        dir.file("a.txt", "same"),
        dir.file("b.txt", "same"),
        dir.file("c.txt", "same"),
    ];
    let preview = preview_recycle_files(&copies[..2], &[copies.to_vec()]).unwrap();
    assert!(preview.reversible);
    assert_eq!((preview.stats.items, preview.stats.bytes), (2, 8));
    assert_eq!(preview.affected_items, [&*copies[0].path, &*copies[1].path]);
    assert!(copies.iter().all(FileStamp::is_current), "dry run");

    let remediator = Remediator::default();
    let entry = remediator.execute(&mut dir.journal(), &preview).unwrap();
    assert!(!Path::new(&copies[0].path).exists() && !Path::new(&copies[1].path).exists());
    assert!(copies[2].is_current());
    let RollbackPayload::RecycledFiles { files } = &entry.rollback_payload else {
        panic!("{:?}", entry.rollback_payload);
    };
    let recycled: Vec<PathBuf> = files.iter().map(|f| (&f.recycled_path).into()).collect();
    assert_eq!(recycled.len(), 2);
    assert!(recycled.iter().all(|p| p.exists()), "{recycled:?}");

    // A new file at the old location must survive. The other file is restored anyway.
    std::fs::write(&copies[0].path, "newer").unwrap();
    let mut journal = dir.journal();
    let error = remediator.rollback(&mut journal, &entry.id).unwrap_err();
    assert_eq!(error.message(), Msg::ErrRecycleRestore);
    assert_eq!(std::fs::read_to_string(&copies[0].path).unwrap(), "newer");
    assert!(copies[1].is_current());

    std::fs::remove_file(&copies[0].path).unwrap();
    let mut journal = dir.journal();
    remediator.rollback(&mut journal, &entry.id).unwrap();
    assert!(copies.iter().all(FileStamp::is_current));
    assert!(dir.journal().entries[0].rolled_back);
    for path in recycled {
        let info = path.to_str().unwrap().replace(r"\$R", r"\$I");
        let info = info.replace(r"\$Iecycle", r"\$Recycle");
        assert!(!path.exists() && !Path::new(&info).exists(), "{info}");
    }
}

#[test]
fn unsafe_requests_are_refused() {
    let dir = TestDir::new("refuse");
    let a = dir.file("a.txt", "same");
    let b = dir.file("b.txt", "same");
    let error = |files: &[FileStamp], groups: &[Vec<FileStamp>]| {
        preview_recycle_files(files, groups).unwrap_err().message()
    };
    let group = vec![a.clone(), b.clone()];
    assert_eq!(error(&group, from_ref(&group)), Msg::ErrRecycleKeepOne);

    let system = r"C:\Windows\System32\notepad.exe";
    let system = FileStamp::new(system.to_string(), &std::fs::metadata(system).unwrap());
    assert_eq!(error(&[a.clone(), system], &[]), Msg::ErrRecycleProtected);
    let own = std::env::current_exe().unwrap();
    let own = FileStamp::new(
        own.to_str().unwrap().to_string(),
        &std::fs::metadata(&own).unwrap(),
    );
    assert_eq!(error(&[own], &[]), Msg::ErrRecycleProtected);
    assert_eq!(error(&vec![a.clone(); 1001], &[]), Msg::ErrRecycleTooMany);

    // The preview was fine, but then the copy to keep changed.
    let preview = preview_recycle_files(from_ref(&a), from_ref(&group)).unwrap();
    std::fs::write(&b.path, "different").unwrap();
    let result = Remediator::default().execute(&mut dir.journal(), &preview);
    assert_eq!(result.unwrap_err().message(), Msg::ErrRecycleChanged);
    assert!(a.is_current());
    assert_eq!(error(&[b], &[]), Msg::ErrRecycleChanged);
}

#[test]
fn files_in_use_stay_where_they_are() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = TestDir::new("locked");
    let a = dir.file("a.txt", "locked");
    let preview = preview_recycle_files(from_ref(&a), &[]).unwrap();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&a.path)
        .unwrap();
    let result = Remediator::default().execute(&mut dir.journal(), &preview);
    assert_eq!(result.unwrap_err().message(), Msg::ErrRecycleFailed);
    drop(lock);
    assert!(a.is_current());
    assert!(dir.journal().entries.is_empty());
}

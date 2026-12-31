//! Runs every view without a window, in all languages, both themes and the smallest window size.
//!
//! Set `WINVERDICT_SCREENSHOTS` to a folder to also render each view to a PNG file, and
//! `WINVERDICT_REPORT` to a JSON report to use real data instead of the fixture.

use crate::fixes;
use crate::settings::Settings;
use crate::state::{AppTab, ForensicsSubTab, ProcessRow, WinVerdictApp};
use crate::storage::{self, StorageTab};
use egui::accesskit::Role;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use winverdict_collectors::LiveTick;
use winverdict_collectors::search::FileSearch;
use winverdict_core::i18n::Msg;
use winverdict_core::{AuditReport, Domain, Finding, FindingKey, Locale, Severity};
use winverdict_engine::HistoryEntry;
use winverdict_remediate::UndoJournal;

type Ui<'a> = Harness<'a, WinVerdictApp>;

const MIN_WINDOW: [f32; 2] = [900.0, 520.0];

fn report() -> AuditReport {
    std::env::var_os("WINVERDICT_REPORT").map_or_else(fixes::tests::report, |path| {
        crate::views::compare::load_report(path.as_ref()).unwrap()
    })
}

fn harness<'a>(language: Locale, dark_mode: bool, size: [f32; 2]) -> Ui<'a> {
    let settings = Settings {
        language,
        dark_mode,
        ..Default::default()
    };
    let ctx = egui::Context::default();
    let journal = std::env::temp_dir().join(format!("winverdict-ui-{}.json", std::process::id()));
    let mut app = WinVerdictApp::create(
        &ctx,
        settings,
        None,
        None,
        UndoJournal::load_or_new(journal),
    );

    let report = report();
    app.history = (0..12)
        .map(|step| {
            let mut entry = HistoryEntry::from_report(&report);
            entry.captured_at += chrono::Duration::days(i64::from(step) * 5);
            entry.overall_score = 70 + step * 2;
            entry.boot_duration_ms = Some(41_000 - u64::from(step) * 900);
            entry
        })
        .collect();
    app.report = Some(Arc::new(report));
    app.storage.drives = vec![r"C:\".into(), r"D:\".into()];
    app.storage.set_report(storage::tests::report());
    app.live_ticks = (0..40)
        .map(|second| {
            let wave = f64::from(second % 9);
            LiveTick {
                timestamp_secs: f64::from(second),
                cpu_util_pct: 10.0 + wave * 5.0,
                cpu_freq_pct: 60.0 + wave * 3.0,
                memory_load_pct: 40.0,
                hard_page_faults_per_sec: wave * 8.0,
                disk_read_latency_ms: wave / 4.0,
                disk_write_latency_ms: wave / 3.0,
                disk_queue_length: 1.0,
                dpc_time_pct: 0.4,
                interrupt_time_pct: 0.2,
            }
        })
        .collect();
    app.live_processes = (1..=15)
        .map(|pid| ProcessRow {
            pid: pid * 4,
            name: format!("process-{pid}.exe"),
            cpu_pct: f64::from(pid) / 3.0,
            private_bytes: u64::from(pid) << 26,
            io_bytes_per_sec: f64::from(pid) * 4096.0,
            handle_count: pid * 100,
        })
        .collect();

    let mut builder = Harness::builder()
        .with_size(size)
        .with_pixels_per_point(1.25);
    if std::env::var_os("WINVERDICT_SCREENSHOTS").is_some() {
        builder = builder.wgpu();
    }
    // The harness owns the context, so fonts and theme are set in its first pass. Text without a
    // glyph makes the harness panic, which proves that no view shows empty boxes.
    let mut prepared = false;
    let mut harness = builder.build_ui_state(
        move |ui, app: &mut WinVerdictApp| {
            if prepared {
                app.show(ui);
            } else {
                let fonts = winverdict_collectors::windows_dir().join("Fonts");
                ui.ctx().set_fonts(crate::fonts::definitions(&fonts));
                crate::theme::apply_theme(ui.ctx(), dark_mode);
                prepared = true;
            }
        },
        app,
    );
    harness.run_steps(3);
    harness
}

fn screenshot(harness: &mut Ui<'_>, name: &str) {
    if let Some(folder) = std::env::var_os("WINVERDICT_SCREENSHOTS") {
        let image = harness.render().unwrap();
        image
            .save(PathBuf::from(folder).join(format!("{name}.png")))
            .unwrap();
    }
}

fn click(harness: &mut Ui<'_>, msg: Msg) {
    let label = harness.state().locale().t(msg);
    harness.get_by_role_and_label(Role::Button, label).click();
    harness.run_steps(3);
}

fn wait_for_fix(harness: &mut Ui<'_>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while harness.state().is_fixing() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        harness.state_mut().poll_fix();
    }
    harness.run_steps(3);
}

#[test]
fn every_view_renders_in_every_language_and_theme() {
    use ForensicsSubTab as Sub;
    let views = [
        ("overview", AppTab::Overview, Sub::BootPersistence),
        ("findings", AppTab::Findings, Sub::BootPersistence),
        ("live", AppTab::LiveMonitor, Sub::BootPersistence),
        ("forensics-boot", AppTab::Forensics, Sub::BootPersistence),
        ("forensics-shell", AppTab::Forensics, Sub::ShellExtensions),
        ("forensics-storage", AppTab::Forensics, Sub::StorageHygiene),
        ("forensics-memory", AppTab::Forensics, Sub::MemoryHardware),
        ("forensics-kernel", AppTab::Forensics, Sub::KernelGpuDisplay),
        ("forensics-power", AppTab::Forensics, Sub::PowerNetworkRel),
        ("trends", AppTab::Trends, Sub::BootPersistence),
        ("search", AppTab::Search, Sub::BootPersistence),
        ("storage", AppTab::Storage, Sub::BootPersistence),
        ("remediate", AppTab::SafeRemediate, Sub::BootPersistence),
        ("compare", AppTab::CompareExport, Sub::BootPersistence),
    ];
    for (language, dark_mode, size) in [
        (Locale::En, true, [1240.0, 1400.0]),
        (Locale::Id, false, MIN_WINDOW),
        (Locale::Th, true, MIN_WINDOW),
    ] {
        let mut harness = harness(language, dark_mode, size);
        for (name, tab, sub_tab) in views {
            harness.state_mut().active_tab = tab;
            harness.state_mut().forensics_tab = sub_tab;
            harness.run_steps(3);
            // The navigation is always reachable, whatever the view contains.
            harness.get_by_role_and_label(Role::Button, language.t(Msg::NavTrends));
            screenshot(&mut harness, &format!("{}-{name}", language.code()));
        }
    }
}

#[test]
fn views_without_a_report_render() {
    for language in Locale::ALL {
        let mut harness = harness(language, true, MIN_WINDOW);
        harness.state_mut().report = None;
        harness.state_mut().storage = Default::default();
        harness.state_mut().history.clear();
        harness.state_mut().live_ticks.clear();
        for tab in [
            AppTab::Overview,
            AppTab::Findings,
            AppTab::LiveMonitor,
            AppTab::Forensics,
            AppTab::Trends,
            AppTab::Search,
            AppTab::Storage,
            AppTab::SafeRemediate,
            AppTab::CompareExport,
        ] {
            harness.state_mut().active_tab = tab;
            harness.run_steps(3);
        }
    }
}

#[test]
fn language_selector_switches_the_interface() {
    let mut harness = harness(Locale::En, true, MIN_WINDOW);
    for (button, language) in [("TH", Locale::Th), ("ID", Locale::Id), ("EN", Locale::En)] {
        harness.get_by_label(button).click();
        harness.run_steps(3);
        assert_eq!(harness.state().locale(), language);
        harness.get_by_role_and_label(Role::Button, language.t(Msg::NavTrends));
    }
}

#[test]
fn navigation_opens_views() {
    let mut harness = harness(Locale::Id, false, MIN_WINDOW);
    click(&mut harness, Msg::NavTrends);
    assert!(harness.state().active_tab == AppTab::Trends);
    click(&mut harness, Msg::BarSettings);
    screenshot(&mut harness, "id-settings");
}

#[test]
fn safe_fix_button_opens_the_dry_run_and_cancel_discards_it() {
    let mut harness = harness(Locale::Id, true, [1240.0, 900.0]);
    let mut report = fixes::tests::report();
    report.findings = vec![Finding::new(
        FindingKey::WslUncapped,
        Domain::NetworkReliability,
        Severity::Advisory,
        4,
        vec![],
        vec![],
    )];
    harness.state_mut().report = Some(Arc::new(report));
    click(&mut harness, Msg::NavFindings);
    click(&mut harness, Msg::FiPreviewFix);
    assert!(harness.state().active_tab == AppTab::SafeRemediate);

    wait_for_fix(&mut harness);
    assert!(harness.state().pending_preview.is_some());
    assert!(harness.state().undo_journal.entries.is_empty());
    screenshot(&mut harness, "id-preview");

    click(&mut harness, Msg::Cancel);
    assert!(harness.state().pending_preview.is_none());
}

/// Folder below `target`, because everything in `%TEMP%` is protected as application data.
#[test]
fn a_duplicate_is_found_selected_and_moved_to_the_recycle_bin() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let dir = dir.ancestors().nth(2).unwrap().join("target");
    let dir = dir.join(format!("storage-ui-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["one.bin", "two.bin"] {
        std::fs::write(dir.join(name), vec![5u8; 200 << 10]).unwrap();
    }

    let mut harness = harness(Locale::Id, true, [1240.0, 900.0]);
    let journal = UndoJournal::load_or_new(dir.join("journal.json"));
    harness.state_mut().undo_journal = journal;
    harness.state_mut().storage = Default::default();
    harness.state_mut().storage.root = Some(dir.clone());
    harness.state_mut().storage.min_bytes = 100 << 10;
    click(&mut harness, Msg::NavStorage);
    click(&mut harness, Msg::StStart);
    let deadline = Instant::now() + Duration::from_secs(20);
    while harness.state().storage.progress().is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        harness.state_mut().storage.poll();
    }
    harness.run_steps(3);
    assert_eq!(
        harness.state().storage.report().unwrap().duplicates.len(),
        1
    );

    // Nothing is selected in advance, and the second copy cannot be selected as well.
    assert!(harness.state().storage.selected().is_empty());
    for index in [0, 1] {
        let boxes: Vec<_> = harness.get_all_by_role(Role::CheckBox).collect();
        boxes[index].click();
        harness.run_steps(3);
    }
    assert_eq!(harness.state().storage.selected().len(), 1);

    click(&mut harness, Msg::StPreviewDelete);
    wait_for_fix(&mut harness);
    assert!(harness.state().pending_preview.is_some());
    assert!(dir.join("one.bin").exists() && dir.join("two.bin").exists());
    screenshot(&mut harness, "id-storage-preview");
    click(&mut harness, Msg::ReConfirm);
    wait_for_fix(&mut harness);
    assert!(dir.join("one.bin").exists() != dir.join("two.bin").exists());
    assert!(harness.state().storage.selected().is_empty());
    let report = harness.state().storage.report().unwrap();
    assert!(report.duplicates.is_empty() && report.largest.len() == 1);

    // A file deleted outside the app disappears after a refresh.
    let left = PathBuf::from(&report.largest[0].stamp.path);
    let content = std::fs::read(&left).unwrap();
    std::fs::remove_file(&left).unwrap();
    click(&mut harness, Msg::StRefresh);
    let deadline = Instant::now() + Duration::from_secs(10);
    while harness.state().storage.is_refreshing() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        harness.state_mut().poll_storage_refresh();
    }
    harness.run_steps(3);
    assert!(harness.state().storage.report().unwrap().largest.is_empty());
    screenshot(&mut harness, "id-storage-refreshed");
    std::fs::write(&left, content).unwrap();

    // Leaves nothing in the Recycle Bin.
    click(&mut harness, Msg::NavRemediate);
    click(&mut harness, Msg::ReRollback);
    wait_for_fix(&mut harness);
    assert!(dir.join("one.bin").exists() && dir.join("two.bin").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn typing_finds_files_by_name() {
    let dir = std::env::temp_dir().join(format!("winverdict-find-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("layout lama")).unwrap();
    for name in ["Layout.docx", "denah-layout.pdf", "foto.jpg"] {
        std::fs::write(dir.join(name), vec![0u8; 3000]).unwrap();
    }
    for language in Locale::ALL {
        let mut harness = harness(language, language != Locale::En, [1240.0, 700.0]);
        harness.state_mut().search.service =
            Some(FileSearch::start(vec![dir.clone()], None, || {}).unwrap());
        click(&mut harness, Msg::NavSearch);
        // The field has the focus as soon as the tab opens.
        harness.get_by_role(Role::TextInput).type_text("layout");
        let deadline = Instant::now() + Duration::from_secs(10);
        let complete = |app: &WinVerdictApp| {
            let results = app.search.results.as_ref();
            results.is_some_and(|r| r.hits.len() == 3 && r.hits[0].details.is_some())
        };
        while !complete(harness.state()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
            harness.state_mut().search.poll();
            harness.run_steps(1);
        }
        assert!(complete(harness.state()));
        harness.get_by_label("denah-layout.pdf");
        assert!(harness.query_by_label("foto.jpg").is_none());
        screenshot(&mut harness, &format!("{}-search-results", language.code()));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn storage_lists_render_with_a_selection() {
    for (language, dark_mode) in [(Locale::En, false), (Locale::Id, true), (Locale::Th, true)] {
        let mut harness = harness(language, dark_mode, [1240.0, 800.0]);
        harness.state_mut().active_tab = AppTab::Storage;
        let file = storage::tests::report().duplicates[0].files[0]
            .stamp
            .clone();
        harness.state_mut().storage.toggle(&file);
        for (name, tab) in [
            ("duplicates", StorageTab::Duplicates),
            ("files", StorageTab::LargestFiles),
            ("folders", StorageTab::LargestFolders),
        ] {
            harness.state_mut().storage.tab = tab;
            harness.run_steps(3);
            harness.get_by_role_and_label(Role::Button, language.t(Msg::StPreviewDelete));
            screenshot(&mut harness, &format!("{}-storage-{name}", language.code()));
        }
    }
}

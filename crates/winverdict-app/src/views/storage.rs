use super::{local_time, remediate::preview_card};
use crate::fixes::FixRequest;
use crate::state::WinVerdictApp;
use crate::storage::{MIN_SIZES, PAGE, StorageTab, open_folder};
use crate::theme;
use egui::{RichText, Ui};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use winverdict_collectors::{is_on_local_drive, show_in_explorer};
use winverdict_core::space::{FileEntry, SpaceReport};
use winverdict_core::{Locale, Msg, human_bytes};
use winverdict_remediate::SafeActionKind;

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    ui.heading(locale.t(Msg::NavStorage));
    theme::muted(ui, locale.t(Msg::StIntro));
    ui.add_space(8.0);

    if let Some(preview) = app.pending_preview.clone()
        && matches!(preview.action, SafeActionKind::RecycleFiles { .. })
    {
        preview_card(app, ui, &preview);
        ui.add_space(10.0);
    }
    source(app, ui);

    let Some(report) = app.storage.report() else {
        return;
    };
    summary(&report, locale, ui);
    ui.horizontal_wrapped(|ui| {
        for (tab, label) in [
            (
                StorageTab::Duplicates,
                locale.f(Msg::StTabDuplicates, &[&report.duplicates.len()]),
            ),
            (
                StorageTab::LargestFiles,
                locale.f(Msg::StTabFiles, &[&report.largest.len()]),
            ),
            (
                StorageTab::LargestFolders,
                locale.t(Msg::StTabFolders).to_string(),
            ),
        ] {
            if ui.selectable_label(app.storage.tab == tab, label).clicked() {
                app.storage.tab = tab;
                app.storage.shown = PAGE;
            }
        }
        ui.separator();
        let idle = app.storage.progress().is_none() && !app.storage.is_refreshing();
        let refresh = egui::Button::new(locale.t(Msg::StRefresh));
        if ui
            .add_enabled(idle, refresh)
            .on_hover_text(locale.t(Msg::StRefreshHint))
            .clicked()
        {
            app.storage.start_refresh(true, ui.ctx());
        }
    });
    ui.add_space(6.0);
    match app.storage.tab {
        StorageTab::Duplicates => duplicates(app, &report, ui),
        StorageTab::LargestFiles => largest_files(app, &report, ui),
        StorageTab::LargestFolders => largest_folders(app, &report, ui),
    }
}

/// Always visible while files are selected, however long the lists are.
pub fn selection_bar(app: &mut WinVerdictApp, ui: &mut Ui) {
    let selected = app.storage.selected();
    if selected.is_empty() {
        return;
    }
    let locale = app.locale();
    let bytes = selected.values().map(|f| f.bytes).sum();
    let text = locale.f(Msg::StSelected, &[&selected.len(), &human_bytes(bytes)]);
    egui::Panel::bottom("storage_selection").show(ui, |ui| {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(text).strong());
            let preview = egui::Button::new(locale.t(Msg::StPreviewDelete));
            if ui.add_enabled(!app.is_fixing(), preview).clicked() {
                let request = app.storage.delete_request();
                app.preview_fix(request, ui.ctx());
            }
            if ui.button(locale.t(Msg::StClearSelection)).clicked() {
                app.storage.clear_selection();
                app.pending_preview = None;
            }
            if app.is_fixing() {
                ui.spinner();
                theme::muted(ui, locale.t(Msg::ReWorking));
            }
        });
        ui.add_space(4.0);
    });
}

/// Choice of the folder, and the progress of a running analysis.
fn source(app: &mut WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    let mut picked = None;
    theme::section(ui, locale.t(Msg::StSource), |ui| {
        let running = app.storage.progress().is_some();
        ui.add_enabled_ui(!running, |ui| {
            ui.horizontal_wrapped(|ui| {
                for drive in &app.storage.drives {
                    let selected = app.storage.root.as_ref() == Some(drive);
                    let label = drive.display().to_string();
                    if ui.selectable_label(selected, label).clicked() {
                        picked = Some(drive.clone());
                    }
                }
                if ui.button(locale.t(Msg::StChooseFolder)).clicked() {
                    picked = rfd::FileDialog::new().pick_folder();
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(locale.t(Msg::StMinSize));
                for size in MIN_SIZES {
                    let label = human_bytes(size);
                    ui.selectable_value(&mut app.storage.min_bytes, size, label);
                }
            });
        });
        ui.add_space(6.0);
        if let Some(progress) = app.storage.progress() {
            let (files, bytes) = (progress.files.load(Relaxed), progress.bytes.load(Relaxed));
            let to_compare = progress.bytes_to_compare.load(Relaxed);
            let to_sample = progress.files_to_sample.load(Relaxed);
            let sampled = progress.files_sampled.load(Relaxed);
            let compared = progress.bytes_compared.load(Relaxed);
            let cancelling = progress.cancel.load(Relaxed);
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                ui.label(if cancelling {
                    locale.t(Msg::ScanCancelling).to_string()
                } else if to_compare > 0 {
                    locale.f(
                        Msg::StComparing,
                        &[&human_bytes(compared), &human_bytes(to_compare)],
                    )
                } else if to_sample > 0 {
                    locale.f(Msg::StSampling, &[&sampled, &to_sample])
                } else {
                    locale.f(Msg::StListing, &[&files, &human_bytes(bytes)])
                });
                let cancel = egui::Button::new(locale.t(Msg::Cancel));
                if ui.add_enabled(!cancelling, cancel).clicked() {
                    app.storage.cancel();
                }
            });
            if to_sample > 0 {
                let ratio = if to_compare > 0 {
                    compared as f32 / to_compare as f32
                } else {
                    sampled as f32 / to_sample as f32
                };
                ui.add(egui::ProgressBar::new(ratio).desired_height(8.0));
            }
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        } else {
            ui.horizontal_wrapped(|ui| {
                let start = egui::Button::new(RichText::new(locale.t(Msg::StStart)).strong());
                if ui.add_enabled(app.storage.root.is_some(), start).clicked()
                    && let Err(err) = app.storage.start(ui.ctx())
                {
                    app.set_toast(err.to_string(), true);
                }
                match &app.storage.root {
                    Some(root) => theme::path_label(ui, &root.display().to_string()),
                    None => {
                        theme::muted(ui, locale.t(Msg::StNoFolder));
                    }
                }
            });
        }
    });
    if let Some(folder) = picked {
        choose(app, folder);
    }
}

fn choose(app: &mut WinVerdictApp, folder: PathBuf) {
    if is_on_local_drive(&folder) {
        app.storage.root = Some(folder);
    } else {
        app.set_toast(app.locale().t(Msg::StNotLocal), true);
    }
}

fn summary(report: &SpaceReport, locale: Locale, ui: &mut Ui) {
    let wasted = report.duplicates.iter().map(|g| g.wasted_bytes()).sum();
    ui.label(locale.f(
        Msg::StSummary,
        &[
            &report.root,
            &report.tree.files,
            &human_bytes(report.tree.bytes),
            &human_bytes(wasted),
        ],
    ));
    let time = local_time(report.finished_at, "%Y-%m-%d %H:%M");
    theme::muted(
        ui,
        locale.f(Msg::StFinished, &[&time, &human_bytes(report.min_bytes)]),
    );
    if report.unreadable > 0 {
        theme::muted(ui, locale.f(Msg::StUnreadable, &[&report.unreadable]));
    }
    if report.cloud_only > 0 {
        theme::muted(ui, locale.f(Msg::StCloudOnly, &[&report.cloud_only]));
    }
    ui.add_space(8.0);
}

fn duplicates(app: &mut WinVerdictApp, report: &SpaceReport, ui: &mut Ui) {
    let locale = app.locale();
    theme::muted(ui, locale.t(Msg::StDuplicatesIntro));
    ui.add_space(6.0);
    if report.duplicates.is_empty() {
        ui.label(locale.t(Msg::StDuplicatesNone));
        return;
    }
    for (index, group) in report.duplicates.iter().take(app.storage.shown).enumerate() {
        let wasted = human_bytes(group.wasted_bytes());
        let size = human_bytes(group.bytes);
        let title = locale.f(Msg::StGroup, &[&group.files.len(), &size, &wasted]);
        theme::section(ui, &title, |ui| {
            let headers = [Msg::StDelete, Msg::StName, Msg::StModified, Msg::StFolder]
                .map(|msg| locale.t(msg));
            theme::table(ui, &format!("duplicates-{index}"), &headers, |ui| {
                for file in &group.files {
                    select_box(app, file, ui);
                    file_name(file, ui);
                    ui.label(time(file.stamp.modified));
                    location(file, locale, ui);
                    ui.end_row();
                }
            });
        });
    }
    show_more(app, report.duplicates.len(), ui);
}

fn largest_files(app: &mut WinVerdictApp, report: &SpaceReport, ui: &mut Ui) {
    let locale = app.locale();
    theme::section(ui, "", |ui| {
        if report.largest.is_empty() {
            ui.label(locale.t(Msg::StFilesNone));
            return;
        }
        let headers = [
            Msg::StDelete,
            Msg::StName,
            Msg::StSize,
            Msg::StModified,
            Msg::StCreated,
            Msg::StFolder,
        ]
        .map(|msg| locale.t(msg));
        theme::table(ui, "largest_files", &headers, |ui| {
            for file in report.largest.iter().take(app.storage.shown) {
                select_box(app, file, ui);
                file_name(file, ui);
                theme::mono(ui, human_bytes(file.stamp.bytes));
                ui.label(time(file.stamp.modified));
                ui.label(time(file.created));
                location(file, locale, ui);
                ui.end_row();
            }
        });
    });
    show_more(app, report.largest.len(), ui);
}

fn largest_folders(app: &mut WinVerdictApp, report: &SpaceReport, ui: &mut Ui) {
    let locale = app.locale();
    theme::muted(ui, locale.t(Msg::StFoldersIntro));
    ui.add_space(6.0);
    theme::section(ui, "", |ui| {
        let (folder, path) = open_folder(report, &app.storage.open_folders);
        let mut depth = None;
        ui.horizontal_wrapped(|ui| {
            if ui.link(&report.root).clicked() {
                depth = Some(0);
            }
            for (index, name) in app.storage.open_folders.iter().enumerate() {
                ui.label("›");
                if ui.link(name).clicked() {
                    depth = Some(index + 1);
                }
            }
            if ui.small_button(locale.t(Msg::StShow)).clicked() {
                show_in_explorer(&path);
            }
        });
        ui.add_space(6.0);

        let headers =
            [Msg::StShare, Msg::StSize, Msg::StFiles, Msg::StFolder].map(|msg| locale.t(msg));
        let mut opened = None;
        theme::table(ui, "largest_folders", &headers, |ui| {
            let numbers = |ui: &mut Ui, bytes: u64, files: u64| {
                let share = bytes as f32 / folder.bytes.max(1) as f32;
                ui.horizontal(|ui| {
                    let bar = egui::ProgressBar::new(share)
                        .fill(theme::CYAN)
                        .desired_height(8.0)
                        .desired_width(110.0);
                    ui.add(bar);
                    theme::mono(ui, format!("{:>3.0}%", share * 100.0));
                });
                theme::mono(ui, human_bytes(bytes));
                theme::mono(ui, files.to_string());
            };
            for child in folder.children.iter().take(app.storage.shown) {
                numbers(ui, child.bytes, child.files);
                ui.horizontal(|ui| {
                    if ui.small_button(locale.t(Msg::StShow)).clicked() {
                        show_in_explorer(&path.join(&child.name));
                    }
                    if child.children.is_empty() {
                        ui.label(&child.name);
                    } else if ui.link(&child.name).clicked() {
                        opened = Some(child.name.clone());
                    }
                });
                ui.end_row();
            }
            // Files directly in this folder, and subfolders too small to be listed.
            let listed: u64 = folder.children.iter().map(|c| c.bytes).sum();
            let files: u64 = folder.children.iter().map(|c| c.files).sum();
            if folder.files > files {
                numbers(
                    ui,
                    folder.bytes.saturating_sub(listed),
                    folder.files - files,
                );
                theme::muted(ui, locale.t(Msg::StOther));
                ui.end_row();
            }
        });
        let children = folder.children.len();
        if let Some(depth) = depth {
            app.storage.open_folders.truncate(depth);
            app.storage.shown = PAGE;
        } else if let Some(name) = opened {
            app.storage.open_folders.push(name);
            app.storage.shown = PAGE;
        } else {
            show_more(app, children, ui);
        }
    });
}

fn show_more(app: &mut WinVerdictApp, total: usize, ui: &mut Ui) {
    let hidden = total.saturating_sub(app.storage.shown);
    if hidden > 0 {
        let label = app.locale().f(Msg::StShowMore, &[&hidden]);
        if ui.button(label).clicked() {
            app.storage.shown += PAGE * 2;
        }
    }
}

fn select_box(app: &mut WinVerdictApp, file: &FileEntry, ui: &mut Ui) {
    let locale = app.locale();
    if file.protected {
        theme::muted(ui, locale.t(Msg::StProtected)).on_hover_text(locale.t(Msg::StProtectedHint));
        return;
    }
    let mut checked = app.storage.selected().contains_key(&file.stamp.path);
    let enabled = !app.is_fixing() && (checked || app.storage.can_select(&file.stamp.path));
    let response = ui
        .scope(|ui| {
            // The default box has no outline and disappears on the dark cards.
            let outline = egui::Stroke::new(1.0, theme::MUTED_DARK);
            let widgets = &mut ui.visuals_mut().widgets;
            for state in [
                &mut widgets.noninteractive,
                &mut widgets.inactive,
                &mut widgets.hovered,
                &mut widgets.active,
            ] {
                state.bg_stroke = outline;
            }
            ui.add_enabled(enabled, egui::Checkbox::without_text(&mut checked))
                .on_disabled_hover_text(locale.t(Msg::StLastCopy))
        })
        .inner;
    if response.changed() {
        app.storage.toggle(&file.stamp);
        // The open preview no longer matches the selection.
        app.pending_preview = None;
    }
}

fn file_name(file: &FileEntry, ui: &mut Ui) {
    const MAX: usize = 44;
    let path = Path::new(&file.stamp.path);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    ui.label(theme::shorten_middle(&name, MAX))
        .on_hover_text(&file.stamp.path);
}

fn location(file: &FileEntry, locale: Locale, ui: &mut Ui) {
    let path = Path::new(&file.stamp.path);
    ui.horizontal(|ui| {
        if ui.small_button(locale.t(Msg::StShow)).clicked() {
            show_in_explorer(path);
        }
        let folder = path.parent().unwrap_or(path);
        theme::path_label(ui, &folder.display().to_string());
    });
}

fn time(time: Option<chrono::DateTime<chrono::Utc>>) -> String {
    time.map_or_else(|| "–".to_string(), |t| local_time(t, "%Y-%m-%d %H:%M"))
}

/// Deleting files is previewed here, every other action in the Safe Remediator.
pub fn is_storage_request(request: &FixRequest) -> bool {
    matches!(request, FixRequest::RecycleFiles { .. })
}

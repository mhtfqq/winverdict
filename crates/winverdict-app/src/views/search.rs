use super::local_time;
use crate::state::WinVerdictApp;
use crate::theme;
use egui::{RichText, Ui};
use std::time::Duration;
use winverdict_collectors::search::{FileSearch, Filter, Hit, Request, Results};
use winverdict_collectors::show_in_explorer;
use winverdict_core::{Locale, Msg, human_bytes};

/// State of the File Search tab.
#[derive(Default)]
pub struct SearchState {
    /// Started when the tab is opened for the first time.
    pub service: Option<FileSearch>,
    pub text: String,
    pub filter: Filter,
    pub results: Option<Results>,
    has_focus_been_set: bool,
}

impl SearchState {
    pub fn poll(&mut self) {
        if let Some(results) = self.service.as_ref().and_then(FileSearch::take_results) {
            // Results for a text that was cleared meanwhile are outdated.
            self.results = (!self.text.trim().is_empty()).then_some(results);
        }
    }

    fn request(&mut self) {
        if self.text.trim().is_empty() {
            self.results = None;
        }
        // An empty request also stops updates for the previous text.
        if let Some(service) = &self.service {
            service.search(Request {
                text: self.text.clone(),
                filter: self.filter,
            });
        }
    }
}

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    ui.heading(locale.t(Msg::NavSearch));
    theme::muted(ui, locale.t(Msg::FsIntro));
    ui.add_space(8.0);

    let state = &mut app.search;
    theme::section(ui, "", |ui| {
        let field = egui::TextEdit::singleline(&mut state.text)
            .hint_text(locale.t(Msg::FsHint))
            .font(egui::FontId::proportional(17.0))
            .margin(egui::Margin::symmetric(10, 8))
            .desired_width(f32::INFINITY);
        let field = ui.add(field);
        if !std::mem::replace(&mut state.has_focus_been_set, true) {
            field.request_focus();
        }
        let mut changed = field.changed();
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let filter = &mut state.filter;
            for (value, label) in [
                (&mut filter.hide_system, Msg::FsHideSystem),
                (&mut filter.folders_only, Msg::FsFoldersOnly),
            ] {
                changed |= theme::outlined(ui, |ui| ui.checkbox(value, locale.t(label))).changed();
            }
        });
        if changed {
            state.request();
        }
        ui.add_space(4.0);
        status(state, locale, ui);
    });

    if let Some(found) = &state.results {
        results(found, locale, ui);
    }
}

fn status(state: &SearchState, locale: Locale, ui: &mut Ui) {
    let Some(service) = &state.service else {
        return;
    };
    ui.horizontal_wrapped(|ui| {
        for drive in service.status() {
            let root = drive.root.display();
            if drive.indexing {
                ui.spinner();
                theme::muted(ui, locale.f(Msg::FsIndexing, &[&root, &drive.entries]));
                ui.ctx().request_repaint_after(Duration::from_millis(250));
            } else {
                theme::muted(ui, locale.f(Msg::FsReady, &[&root, &drive.entries]));
            }
            ui.add_space(10.0);
        }
    });
}

fn results(found: &Results, locale: Locale, ui: &mut Ui) {
    let milliseconds = format!("{:.0}", found.elapsed.as_secs_f64() * 1000.0);
    let count = locale.f(Msg::FsFound, &[&found.total, &milliseconds]);
    ui.label(RichText::new(count).strong());
    if found.total > found.hits.len() {
        theme::muted(ui, locale.f(Msg::FsLimited, &[&found.hits.len()]));
    }
    ui.add_space(6.0);
    if found.hits.is_empty() {
        return;
    }
    theme::section(ui, "", |ui| {
        let headers =
            [Msg::StName, Msg::StSize, Msg::StModified, Msg::StFolder].map(|msg| locale.t(msg));
        theme::table(ui, "search_results", &headers, |ui| {
            for hit in &found.hits {
                row(hit, locale, ui);
                ui.end_row();
            }
        });
    });
}

fn row(hit: &Hit, locale: Locale, ui: &mut Ui) {
    const MAX_NAME: usize = 44;
    let name = hit.path.file_name().unwrap_or_default().to_string_lossy();
    ui.label(theme::shorten_middle(&name, MAX_NAME))
        .on_hover_text(hit.path.display().to_string());
    match hit.details {
        _ if hit.is_dir => {
            theme::muted(ui, locale.t(Msg::StFolder));
        }
        Some(details) => theme::mono(ui, human_bytes(details.bytes)),
        None => {
            ui.label("–");
        }
    }
    let modified = hit.details.and_then(|d| d.modified);
    ui.label(modified.map_or_else(
        || "–".to_string(),
        |time| local_time(time.into(), "%Y-%m-%d %H:%M"),
    ));
    ui.horizontal(|ui| {
        if ui.small_button(locale.t(Msg::StShow)).clicked() {
            show_in_explorer(&hit.path);
        }
        if ui.small_button(locale.t(Msg::FsCopyPath)).clicked() {
            ui.ctx().copy_text(hit.path.display().to_string());
        }
        let folder = hit.path.parent().unwrap_or(&hit.path);
        theme::path_label(ui, &folder.display().to_string());
    });
}

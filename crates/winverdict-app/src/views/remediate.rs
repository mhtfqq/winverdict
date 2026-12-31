use crate::fixes::{self, FixRequest, FixTask};
use crate::state::WinVerdictApp;
use crate::theme;
use egui::{Color32, CornerRadius, Frame, Margin, RichText, Stroke, Ui};
use winverdict_core::{AuditReport, Msg, StartupSource, human_bytes};
use winverdict_remediate::{DryRunPreview, SafeActionKind};

const PREVIEW_SEEN: &str = "preview_seen";

/// Lets the next preview scroll into view, even if it looks like the previous one.
pub fn forget_seen_preview(ctx: &egui::Context) {
    ctx.data_mut(|d| d.remove::<String>(egui::Id::unique(PREVIEW_SEEN)));
}

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    ui.horizontal(|ui| {
        ui.heading(locale.t(Msg::NavRemediate));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let button = egui::Button::new(locale.t(Msg::ReRestorePoint));
            if ui
                .add_enabled(app.elevated && !app.is_fixing(), button)
                .on_disabled_hover_text(locale.t(Msg::ErrRestoreNeedsAdmin))
                .clicked()
            {
                app.start_fix(FixTask::RestorePoint, ui.ctx());
            }
            if app.is_fixing() {
                theme::muted(ui, locale.t(Msg::ReWorking));
                ui.spinner();
            }
        });
    });
    theme::muted(ui, locale.t(Msg::ReIntro));
    ui.add_space(8.0);

    if let Some(preview) = app.pending_preview.clone() {
        preview_card(app, ui, &preview);
        ui.add_space(10.0);
    }

    // One task at a time; the journal must not be changed from two places.
    let request = ui
        .add_enabled_ui(!app.is_fixing(), |ui| {
            let report = app.report.clone();
            let mut request = None;
            if let Some(report) = &report {
                caches(app, report, &mut request, ui);
                startup(app, report, &mut request, ui);
            }
            wsl(app, &mut request, ui);
            request
        })
        .inner;
    if let Some(request) = request {
        app.preview_fix(request, ui.ctx());
    }
    journal(app, ui);
}

pub(super) fn preview_card(app: &mut WinVerdictApp, ui: &mut Ui, preview: &DryRunPreview) {
    let locale = app.locale();
    let accent = if preview.reversible {
        theme::CYAN
    } else {
        theme::AMBER
    };
    let fill = if ui.visuals().dark_mode {
        Color32::from_rgb(17, 29, 41)
    } else {
        Color32::from_rgb(239, 246, 255)
    };
    let frame = Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.5, accent))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14));
    let response = frame.show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            theme::pill_badge(ui, locale.t(Msg::RePreviewBadge), accent);
            theme::pill_badge(ui, locale.t(Msg::ReSafe), theme::EMERALD);
            let kind = if preview.reversible {
                Msg::ReReversible
            } else {
                Msg::ReIrreversible
            };
            theme::pill_badge(ui, locale.t(kind), accent);
        });
        ui.add_space(6.0);
        ui.label(RichText::new(preview.title(locale)).size(15.0).strong());
        ui.label(preview.summary(locale));

        if !preview.affected_items.is_empty() {
            ui.add_space(6.0);
            if matches!(preview.action, SafeActionKind::CleanCacheBucket { .. }) {
                let shown = preview.affected_items.len();
                theme::muted(
                    ui,
                    locale.f(Msg::ReFilesShown, &[&shown, &preview.stats.items]),
                );
            }
            egui::ScrollArea::both()
                .id_salt("preview_items")
                .max_height(150.0)
                .show(ui, |ui| {
                    for item in &preview.affected_items {
                        let text = RichText::new(item).monospace().size(11.5);
                        ui.add(egui::Label::new(text).extend());
                    }
                });
        }
        for warning in preview.warnings(locale) {
            ui.add_space(4.0);
            ui.label(
                RichText::new(warning)
                    .size(12.0)
                    .color(theme::ink(ui, theme::AMBER)),
            );
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            let confirm = egui::Button::new(RichText::new(locale.t(Msg::ReConfirm)).strong());
            if ui.add_enabled(!app.is_fixing(), confirm).clicked() {
                app.start_fix(FixTask::Execute(preview.clone()), ui.ctx());
            }
            if ui
                .add_enabled(!app.is_fixing(), egui::Button::new(locale.t(Msg::Cancel)))
                .clicked()
            {
                app.pending_preview = None;
            }
        });
    });
    // Bring the preview into view when it was requested further down the page.
    let seen = egui::Id::unique(PREVIEW_SEEN);
    let key = preview.title(locale) + &preview.target;
    if ui.data(|d| d.get_temp::<String>(seen)).as_ref() != Some(&key) {
        response.response.scroll_to_me(Some(egui::Align::TOP));
        ui.data_mut(|d| d.insert_temp(seen, key));
    }
}

fn caches(
    app: &WinVerdictApp,
    report: &AuditReport,
    request: &mut Option<FixRequest>,
    ui: &mut Ui,
) {
    let locale = app.locale();
    theme::section(ui, locale.t(Msg::ReCaches), |ui| {
        theme::muted(ui, locale.t(Msg::ReCachesIntro));
        ui.add_space(6.0);
        let mut buckets = fixes::cleanable_buckets(report).peekable();
        if buckets.peek().is_none() {
            ui.label(locale.t(Msg::ReCachesNone));
            return;
        }
        let headers = [
            locale.t(Msg::ColName),
            locale.t(Msg::ColSize),
            locale.t(Msg::ColAction),
            locale.t(Msg::ColPath),
        ];
        theme::table(ui, "clean_table", &headers, |ui| {
            for bucket in buckets {
                ui.label(RichText::new(locale.bucket_name(&bucket.category)).strong());
                theme::mono(ui, human_bytes(bucket.total_bytes));
                if ui.button(locale.t(Msg::RePreviewClean)).clicked() {
                    *request = Some(fixes::bucket_request(bucket));
                }
                theme::path_label(ui, &bucket.path);
                ui.end_row();
            }
        });
    });
}

fn startup(
    app: &WinVerdictApp,
    report: &AuditReport,
    request: &mut Option<FixRequest>,
    ui: &mut Ui,
) {
    let locale = app.locale();
    theme::section(ui, locale.t(Msg::ReStartup), |ui| {
        theme::muted(ui, locale.t(Msg::ReStartupIntro));
        ui.add_space(6.0);
        let mut items = report
            .snapshot
            .boot
            .data
            .iter()
            .flat_map(|boot| &boot.startup_items)
            .filter(|item| item.source == StartupSource::HkcuRun)
            .peekable();
        if items.peek().is_none() {
            ui.label(locale.t(Msg::FoNone));
            return;
        }
        let headers = [
            locale.t(Msg::ColStatus),
            locale.t(Msg::ColName),
            locale.t(Msg::ColAction),
            locale.t(Msg::FoColCommand),
        ];
        theme::table(ui, "startup_fix_table", &headers, |ui| {
            for item in items {
                let enabled = app
                    .startup_changes
                    .get(&item.name)
                    .copied()
                    .unwrap_or(item.enabled);
                let (state, color, action) = if enabled {
                    (Msg::Enabled, theme::CYAN, Msg::RePreviewDisable)
                } else {
                    (Msg::Disabled, theme::MUTED_DARK, Msg::RePreviewEnable)
                };
                theme::pill_badge(ui, locale.t(state), color);
                ui.label(RichText::new(&item.name).strong());
                if ui.button(locale.t(action)).clicked() {
                    *request = Some(FixRequest::Startup {
                        name: item.name.clone(),
                        enable: !enabled,
                    });
                }
                theme::path_label(ui, &item.command);
                ui.end_row();
            }
        });
    });
}

fn wsl(app: &mut WinVerdictApp, request: &mut Option<FixRequest>, ui: &mut Ui) {
    let locale = app.locale();
    theme::section(ui, locale.t(Msg::ReWsl), |ui| {
        theme::muted(ui, locale.t(Msg::ReWslIntro));
        ui.add_space(6.0);
        // A limit above the installed RAM would have no effect.
        let max_gb = app
            .report
            .as_ref()
            .and_then(|r| r.snapshot.memory.data.as_ref())
            .map_or(32, |m| (m.total_physical_bytes >> 30).clamp(4, 512) as u32);
        ui.horizontal_wrapped(|ui| {
            ui.label(locale.t(Msg::ReWslLimit));
            ui.add(egui::Slider::new(&mut app.wsl_memory_gb, 2..=max_gb).suffix(" GB"));
            ui.separator();
            ui.label(RichText::new("autoMemoryReclaim:").monospace());
            for mode in ["gradual", "dropcache", "disabled"] {
                if ui
                    .selectable_label(app.wsl_auto_reclaim == mode, mode)
                    .clicked()
                {
                    app.wsl_auto_reclaim = mode.to_string();
                }
            }
            if ui.button(locale.t(Msg::ReWslPreview)).clicked() {
                *request = Some(FixRequest::WslConfig {
                    memory_gb: app.wsl_memory_gb,
                    reclaim: app.wsl_auto_reclaim.clone(),
                });
            }
        });
    });
}

fn journal(app: &mut WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    let title = locale.f(Msg::ReJournal, &[&app.undo_journal.entries.len()]);
    let mut rollback = None;
    theme::section(ui, &title, |ui| {
        theme::path_label(ui, &app.undo_journal.path().display().to_string());
        ui.add_space(6.0);
        if app.undo_journal.entries.is_empty() {
            ui.label(locale.t(Msg::ReJournalNone));
            return;
        }
        for entry in &app.undo_journal.entries {
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                theme::muted(ui, super::local_time(entry.timestamp, "%Y-%m-%d %H:%M"));
                ui.label(RichText::new(entry.localized_title(locale)).strong());
                if entry.rolled_back {
                    theme::pill_badge(ui, locale.t(Msg::ReRolledBack), theme::EMERALD);
                } else if entry.reversible {
                    let button = egui::Button::new(locale.t(Msg::ReRollback)).small();
                    if ui.add_enabled(!app.is_fixing(), button).clicked() {
                        rollback = Some(entry.id.clone());
                    }
                } else {
                    theme::pill_badge(ui, locale.t(Msg::ReIrreversible), theme::MUTED_DARK);
                }
            });
            theme::muted(ui, entry.localized_detail(locale));
        }
    });
    if let Some(entry_id) = rollback {
        app.start_fix(FixTask::Rollback { entry_id }, ui.ctx());
    }
}

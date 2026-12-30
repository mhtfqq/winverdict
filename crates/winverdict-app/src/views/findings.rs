use crate::state::WinVerdictApp;
use crate::theme;
use egui::{Color32, CornerRadius, Frame, Margin, RichText, Ui};
use winverdict_collectors::open_settings_uri;
use winverdict_core::{Domain, Severity};

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    let Some(report) = app.report.clone() else {
        ui.label("Run a scan first to explore diagnostic verdicts.");
        return;
    };

    // Filter Toolbar
    theme::card_frame(ui).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Search:").strong());
            ui.add(
                egui::TextEdit::singleline(&mut app.search_query)
                    .hint_text("Filter by rule ID, process, path, or keyword...")
                    .desired_width(240.0),
            );

            ui.separator();
            ui.label(RichText::new("Severity:").strong());
            let sev_options = [
                (None, "All"),
                (Some(Severity::Critical), "Critical"),
                (Some(Severity::Warning), "Warning"),
                (Some(Severity::Advisory), "Advisory"),
                (Some(Severity::Info), "Info"),
            ];
            for (opt, label) in sev_options {
                if ui
                    .selectable_label(app.filter_severity == opt, label)
                    .clicked()
                {
                    app.filter_severity = opt;
                }
            }
        });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Domain:").strong());
            if ui
                .selectable_label(app.filter_domain.is_none(), "All")
                .clicked()
            {
                app.filter_domain = None;
            }
            for dom in Domain::V01_CORE {
                if ui
                    .selectable_label(app.filter_domain == Some(dom), dom.short_name())
                    .clicked()
                {
                    app.filter_domain = Some(dom);
                }
            }
        });
    });

    ui.add_space(10.0);

    let q = app.search_query.trim().to_ascii_lowercase();
    let filtered: Vec<_> = report
        .findings
        .iter()
        .filter(|f| app.filter_domain.is_none_or(|d| f.domain == d))
        .filter(|f| app.filter_severity.is_none_or(|s| f.severity == s))
        .filter(|f| {
            if q.is_empty() {
                return true;
            }
            f.rule_id.to_ascii_lowercase().contains(&q)
                || f.title.to_ascii_lowercase().contains(&q)
                || f.summary.to_ascii_lowercase().contains(&q)
                || f.evidence
                    .iter()
                    .any(|e| e.summary_line().to_ascii_lowercase().contains(&q))
        })
        .collect();

    ui.label(
        RichText::new(format!(
            "Showing {} of {} finding(s)",
            filtered.len(),
            report.findings.len()
        ))
        .size(12.0)
        .color(theme::muted_color(ui)),
    );
    ui.add_space(6.0);

    if filtered.is_empty() {
        theme::card_frame(ui).show(ui, |ui| {
            ui.label(
                RichText::new("No diagnostic findings match the current filter.")
                    .color(theme::muted_color(ui)),
            );
        });
        return;
    }

    let mut toast_msg: Option<(String, bool)> = None;

    for f in filtered {
        theme::card_frame(ui).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                theme::severity_badge(ui, f.severity);
                ui.label(
                    RichText::new(&f.rule_id)
                        .monospace()
                        .strong()
                        .color(theme::CYAN),
                );
                ui.label(RichText::new(&f.title).size(14.5).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if f.score_impact > 0 {
                        ui.label(
                            RichText::new(format!("-{} domain pts", f.score_impact))
                                .monospace()
                                .color(theme::severity_color(f.severity)),
                        );
                    } else {
                        ui.label(
                            RichText::new("0 pts (informational)")
                                .size(11.5)
                                .color(theme::muted_color(ui)),
                        );
                    }
                    ui.label(
                        RichText::new(f.domain.short_name())
                            .size(11.5)
                            .color(theme::muted_color(ui)),
                    );
                });
            });

            ui.add_space(6.0);
            ui.label(&f.summary);

            if !f.evidence.is_empty() {
                ui.add_space(8.0);
                let inset_bg = if ui.visuals().dark_mode {
                    Color32::from_rgb(13, 19, 26)
                } else {
                    Color32::from_rgb(245, 248, 252)
                };
                Frame::new()
                    .fill(inset_bg)
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("VERIFIED EVIDENCE")
                                .size(10.5)
                                .strong()
                                .color(theme::muted_color(ui)),
                        );
                        ui.add_space(4.0);
                        for ev in &f.evidence {
                            ui.label(
                                RichText::new(format!("• {}", ev.summary_line()))
                                    .monospace()
                                    .size(12.0),
                            );
                        }
                    });
            }

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Recommendation: ")
                        .strong()
                        .color(theme::EMERALD),
                );
                ui.label(&f.recommendation);
            });

            if let Some(uri) = &f.settings_deeplink {
                ui.add_space(6.0);
                if ui.button(format!("Open Windows Setting ({uri})")).clicked()
                    && let Err(err) = open_settings_uri(uri)
                {
                    toast_msg = Some((err, true));
                }
            }
        });
        ui.add_space(8.0);
    }

    if let Some((msg, err)) = toast_msg {
        app.set_toast(msg, err);
    }
}

use crate::state::WinVerdictApp;
use crate::theme;
use egui::{RichText, Ui};
use winverdict_core::AuditReport;
use winverdict_engine::{ExportOptions, export_html, export_json, export_markdown};

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    // Section 1: Export Current Report
    theme::card_frame(ui).show(ui, |ui| {
        ui.heading("Export Audit Report");
        ui.label(
            RichText::new("Save a snapshot for Before/After comparison, or export a clean Markdown/HTML report for troubleshooting.")
                .color(theme::muted_color(ui)),
        );
        ui.add_space(6.0);

        ui.checkbox(
            &mut app.anonymize_export,
            "Anonymize Windows username and computer name in exported files",
        );
        ui.add_space(8.0);

        let has_report = app.report.is_some();
        let opts = ExportOptions {
            anonymize: app.anonymize_export,
        };

        ui.add_enabled_ui(has_report, |ui| {
            ui.horizontal(|ui| {
                if ui.button("Export JSON Snapshot (.json)").clicked()
                    && let Some(rep) = &app.report
                        && let Some(path) = rfd::FileDialog::new()
                            .set_file_name("winverdict-snapshot.json")
                            .add_filter("JSON Snapshot", &["json"])
                            .save_file()
                        {
                            match export_json(rep, opts).and_then(|s| {
                                std::fs::write(&path, s).map_err(|e| {
                                    serde_json::Error::io(e)
                                })
                            }) {
                                Ok(()) => app.set_toast(
                                    format!("Saved JSON snapshot to {}", path.display()),
                                    false,
                                ),
                                Err(e) => app.set_toast(format!("Export failed: {e}"), true),
                            }
                        }

                if ui.button("Export Markdown (.md)").clicked()
                    && let Some(rep) = &app.report
                        && let Some(path) = rfd::FileDialog::new()
                            .set_file_name("winverdict-report.md")
                            .add_filter("Markdown", &["md"])
                            .save_file()
                        {
                            let content = export_markdown(rep, opts);
                            match std::fs::write(&path, content) {
                                Ok(()) => app.set_toast(
                                    format!("Saved Markdown report to {}", path.display()),
                                    false,
                                ),
                                Err(e) => app.set_toast(format!("Export failed: {e}"), true),
                            }
                        }

                if ui.button("Export Standalone HTML (.html)").clicked()
                    && let Some(rep) = &app.report
                        && let Some(path) = rfd::FileDialog::new()
                            .set_file_name("winverdict-report.html")
                            .add_filter("HTML Report", &["html"])
                            .save_file()
                        {
                            let content = export_html(rep, opts);
                            match std::fs::write(&path, content) {
                                Ok(()) => app.set_toast(
                                    format!("Saved HTML report to {}", path.display()),
                                    false,
                                ),
                                Err(e) => app.set_toast(format!("Export failed: {e}"), true),
                            }
                        }
            });
        });
    });

    ui.add_space(12.0);

    // Section 2: Before / After Snapshot Comparator
    theme::card_frame(ui).show(ui, |ui| {
        ui.heading("Before / After Snapshot Comparison");
        ui.label(
            RichText::new(
                "Verify real improvements objectively by comparing two WinVerdict JSON snapshots.",
            )
            .color(theme::muted_color(ui)),
        );
        ui.add_space(8.0);

        ui.horizontal_wrapped(|ui| {
            if ui.button("Load Baseline (Before .json)").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("WinVerdict JSON", &["json"])
                    .pick_file()
            {
                match load_report(&path) {
                    Ok(rep) => {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "baseline.json".to_string());
                        app.baseline_report = Some((name, rep));
                        app.recompute_diff();
                    }
                    Err(e) => app.set_toast(e, true),
                }
            }

            if ui.button("Load Target (After .json)").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("WinVerdict JSON", &["json"])
                    .pick_file()
            {
                match load_report(&path) {
                    Ok(rep) => {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "target.json".to_string());
                        app.target_report = Some((name, rep));
                        app.recompute_diff();
                    }
                    Err(e) => app.set_toast(e, true),
                }
            }

            if app.report.is_some()
                && ui.button("Use Current Scan as Target").clicked()
                && let Some(rep) = app.report.clone()
            {
                app.target_report = Some(("Current Live Scan".to_string(), rep));
                app.recompute_diff();
            }
        });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let b_lbl = app
                .baseline_report
                .as_ref()
                .map(|(n, r)| format!("Baseline: {n} ({}/100)", r.overall_score))
                .unwrap_or_else(|| "Baseline: Not loaded".to_string());
            let t_lbl = app
                .target_report
                .as_ref()
                .map(|(n, r)| format!("Target: {n} ({}/100)", r.overall_score))
                .unwrap_or_else(|| "Target: Not loaded".to_string());
            theme::pill_badge(ui, &b_lbl, theme::INDIGO);
            theme::pill_badge(ui, &t_lbl, theme::CYAN);
        });
    });

    if let Some(diff) = &app.snapshot_diff {
        ui.add_space(10.0);

        let delta = diff.overall_score_after as i16 - diff.overall_score_before as i16;
        let delta_col = if delta > 0 {
            theme::EMERALD
        } else if delta < 0 {
            theme::CORAL
        } else {
            theme::MUTED_DARK
        };

        theme::card_frame(ui).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Overall Health Score Change:")
                        .size(15.0)
                        .strong(),
                );
                ui.label(
                    RichText::new(format!(
                        "{} -> {} ({delta:+} pts)",
                        diff.overall_score_before, diff.overall_score_after
                    ))
                    .size(17.0)
                    .strong()
                    .monospace()
                    .color(delta_col),
                );
            });

            if !diff.metric_deltas.is_empty() {
                ui.add_space(8.0);
                egui::Grid::new("metric_delta_grid")
                    .num_columns(4)
                    .striped(true)
                    .spacing([16.0, 5.0])
                    .show(ui, |ui| {
                        for h in ["Metric", "Before", "After", "Delta"] {
                            ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                        }
                        ui.end_row();
                        for m in &diff.metric_deltas {
                            ui.label(RichText::new(&m.label).strong());
                            ui.label(
                                RichText::new(format!("{:.2} {}", m.before, m.unit)).monospace(),
                            );
                            ui.label(
                                RichText::new(format!("{:.2} {}", m.after, m.unit)).monospace(),
                            );
                            let col = if m.improved() {
                                theme::EMERALD
                            } else if m.regressed() {
                                theme::CORAL
                            } else {
                                theme::MUTED_DARK
                            };
                            ui.label(
                                RichText::new(format!("{:+.2} {}", m.delta(), m.unit))
                                    .monospace()
                                    .strong()
                                    .color(col),
                            );
                            ui.end_row();
                        }
                    });
            }

            ui.add_space(10.0);
            ui.columns(2, |cols| {
                cols[0].label(
                    RichText::new(format!(
                        "Resolved Findings ({})",
                        diff.resolved_findings.len()
                    ))
                    .strong()
                    .color(theme::EMERALD),
                );
                for f in &diff.resolved_findings {
                    cols[0].label(format!("✓ [{}] {}", f.rule_id, f.title));
                }

                cols[1].label(
                    RichText::new(format!("New Findings ({})", diff.new_findings.len()))
                        .strong()
                        .color(theme::CORAL),
                );
                for f in &diff.new_findings {
                    cols[1].label(format!("• [{}] {}", f.rule_id, f.title));
                }
            });
        });
    }
}

fn load_report(path: &std::path::Path) -> Result<AuditReport, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("Could not read file: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("Invalid WinVerdict JSON snapshot: {e}"))
}

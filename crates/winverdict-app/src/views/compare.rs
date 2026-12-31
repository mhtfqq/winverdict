use crate::state::{ComparedReport, WinVerdictApp};
use crate::theme;
use egui::{RichText, Ui};
use std::path::Path;
use std::sync::Arc;
use winverdict_core::fsutil::read_to_string_limited;
use winverdict_core::{AuditReport, Finding, Locale, Msg, SnapshotDiff};
use winverdict_engine::{ExportOptions, export_html, export_json, export_markdown};

/// Real reports are far below 1 MB; the limit only stops accidental huge files.
const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;

pub fn load_report(path: &Path) -> Result<AuditReport, String> {
    let text = read_to_string_limited(path, MAX_REPORT_BYTES).map_err(|e| e.to_string())?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())
}

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    export_section(app, ui);
    compare_section(app, ui);
    if let Some(diff) = &app.snapshot_diff {
        diff_section(diff, app.locale(), ui);
    }
}

type Exporter = fn(&AuditReport, ExportOptions) -> Result<String, serde_json::Error>;

fn export_section(app: &mut WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    theme::section(ui, locale.t(Msg::CxExport), |ui| {
        theme::muted(ui, locale.t(Msg::CxExportIntro));
        ui.add_space(6.0);
        ui.checkbox(&mut app.anonymize_export, locale.t(Msg::CxAnonymize));
        ui.add_space(8.0);
        let formats: [(&str, &str, Exporter); 3] = [
            ("JSON (.json)", "json", export_json),
            ("Markdown (.md)", "md", export_markdown),
            ("HTML (.html)", "html", export_html),
        ];
        ui.add_enabled_ui(app.report.is_some(), |ui| {
            ui.horizontal(|ui| {
                for (label, extension, export) in formats {
                    if ui.button(label).clicked() {
                        save_report(app, label, extension, export);
                    }
                }
            });
        });
    });
}

fn save_report(app: &mut WinVerdictApp, label: &str, extension: &str, export: Exporter) {
    let Some(report) = app.report.clone() else {
        return;
    };
    let Some(path) = rfd::FileDialog::new()
        .set_file_name(format!("winverdict-report.{extension}"))
        .add_filter(label, &[extension])
        .save_file()
    else {
        return;
    };
    let locale = app.locale();
    let options = ExportOptions {
        anonymize: app.anonymize_export,
        locale,
    };
    let result = export(&report, options)
        .map_err(|e| e.to_string())
        .and_then(|text| std::fs::write(&path, text).map_err(|e| e.to_string()));
    match result {
        Ok(()) => app.set_toast(locale.f(Msg::CxSaved, &[&path.display()]), false),
        Err(err) => app.set_toast(locale.f(Msg::CxSaveFailed, &[&err]), true),
    }
}

fn pick_report(app: &mut WinVerdictApp) -> Option<ComparedReport> {
    let path = rfd::FileDialog::new()
        .add_filter("WinVerdict JSON", &["json"])
        .pick_file()?;
    match load_report(&path) {
        Ok(report) => Some(ComparedReport {
            name: path.file_name().map(|n| n.to_string_lossy().into_owned()),
            report: Arc::new(report),
        }),
        Err(err) => {
            app.set_toast(app.locale().f(Msg::CxInvalid, &[&err]), true);
            None
        }
    }
}

fn compare_section(app: &mut WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    theme::section(ui, locale.t(Msg::CxCompare), |ui| {
        theme::muted(ui, locale.t(Msg::CxCompareIntro));
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button(locale.t(Msg::CxLoadBefore)).clicked()
                && let Some(loaded) = pick_report(app)
            {
                app.before = Some(loaded);
                app.recompute_diff();
            }
            if ui.button(locale.t(Msg::CxLoadAfter)).clicked()
                && let Some(loaded) = pick_report(app)
            {
                app.after = Some(loaded);
                app.recompute_diff();
            }
            if let Some(report) = app.report.clone()
                && ui.button(locale.t(Msg::CxUseCurrent)).clicked()
            {
                app.after = Some(ComparedReport { name: None, report });
                app.recompute_diff();
            }
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for (label, side) in [(Msg::CxBefore, &app.before), (Msg::CxAfter, &app.after)] {
                let text = match side {
                    Some(side) => format!(
                        "{}: {} ({}/100)",
                        locale.t(label),
                        side.name.as_deref().unwrap_or(locale.t(Msg::CxCurrent)),
                        side.report.overall_score
                    ),
                    None => format!("{}: {}", locale.t(label), locale.t(Msg::CxNotLoaded)),
                };
                theme::pill_badge(ui, &text, theme::INDIGO);
            }
        });
    });
}

fn diff_section(diff: &SnapshotDiff, locale: Locale, ui: &mut Ui) {
    theme::section(ui, "", |ui| {
        let change = i16::from(diff.overall_score_after) - i16::from(diff.overall_score_before);
        let color = match change {
            1.. => theme::EMERALD,
            0 => theme::MUTED_DARK,
            _ => theme::CORAL,
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(locale.t(Msg::CxScoreChange))
                    .size(15.0)
                    .strong(),
            );
            let text = format!(
                "{} -> {} ({change:+})",
                diff.overall_score_before, diff.overall_score_after
            );
            ui.label(
                RichText::new(text)
                    .size(17.0)
                    .strong()
                    .monospace()
                    .color(theme::ink(ui, color)),
            );
        });

        if !diff.metric_deltas.is_empty() {
            ui.add_space(8.0);
            let headers = [
                locale.t(Msg::CxMetric),
                locale.t(Msg::CxBefore),
                locale.t(Msg::CxAfter),
                locale.t(Msg::CxDelta),
            ];
            theme::table(ui, "metric_table", &headers, |ui| {
                for metric in &diff.metric_deltas {
                    ui.label(RichText::new(locale.metric(metric.kind)).strong());
                    theme::mono(ui, format!("{:.2} {}", metric.before, metric.unit));
                    theme::mono(ui, format!("{:.2} {}", metric.after, metric.unit));
                    let color = if metric.improved() {
                        theme::EMERALD
                    } else if metric.regressed() {
                        theme::CORAL
                    } else {
                        theme::MUTED_DARK
                    };
                    ui.label(
                        RichText::new(format!("{:+.2} {}", metric.delta(), metric.unit))
                            .monospace()
                            .strong()
                            .color(theme::ink(ui, color)),
                    );
                    ui.end_row();
                }
            });
        }

        ui.add_space(10.0);
        let groups: [(Msg, &[Finding]); 3] = [
            (Msg::CxResolved, &diff.resolved_findings),
            (Msg::CxNew, &diff.new_findings),
            (Msg::CxPersisting, &diff.persisting_findings),
        ];
        theme::responsive_grid(ui, groups.len(), 250.0, 3, |ui, index| {
            let (title, findings) = groups[index];
            ui.label(RichText::new(locale.f(title, &[&findings.len()])).strong());
            for finding in findings {
                ui.horizontal_wrapped(|ui| {
                    theme::severity_badge(ui, finding.severity, locale);
                    ui.label(format!(
                        "{}  {}",
                        finding.rule_id,
                        locale.finding_title(finding)
                    ));
                });
            }
        });
    });
}

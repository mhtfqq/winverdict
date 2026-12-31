use crate::state::{AppTab, WinVerdictApp};
use crate::theme;
use egui::{Color32, RichText, Ui};
use winverdict_core::{
    AuditReport, Domain, DomainScore, Locale, Msg, Severity, human_bytes, human_duration_ms,
};
use winverdict_engine::summary_markdown;

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    let Some(report) = app.report.clone() else {
        super::no_report(app, ui);
        return;
    };
    let locale = app.locale();

    theme::section(ui, "", |ui| {
        ui.horizontal(|ui| {
            theme::draw_verdict_gauge(ui, report.overall_score, report.verdict_band, locale);
            ui.add_space(12.0);
            ui.vertical(|ui| summary(app, &report, ui));
        });
    });

    ui.label(RichText::new(locale.t(Msg::OvMatrix)).size(15.0).strong());
    ui.add_space(6.0);
    let mut selected: Option<Domain> = None;
    theme::responsive_grid(ui, report.domain_scores.len(), 260.0, 3, |ui, index| {
        let score = &report.domain_scores[index];
        if domain_card(ui, score, locale) {
            selected = Some(score.domain);
        }
    });
    if let Some(domain) = selected {
        app.filter_domain = Some(domain);
        app.filter_severity = None;
        app.search_query.clear();
        app.active_tab = AppTab::Findings;
    }

    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(locale.t(Msg::OvTop)).size(15.0).strong());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button(locale.t(Msg::OvOpenFindings)).clicked() {
                app.filter_domain = None;
                app.filter_severity = None;
                app.search_query.clear();
                app.active_tab = AppTab::Findings;
            }
        });
    });
    ui.add_space(6.0);
    top_findings(app, &report, ui);
}

fn summary(app: &mut WinVerdictApp, report: &AuditReport, ui: &mut Ui) {
    let locale = app.locale();
    let snapshot = &report.snapshot;
    ui.horizontal(|ui| {
        ui.heading(RichText::new(locale.t(Msg::OvTitle)).size(19.0));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .button(locale.t(Msg::OvCopySummary))
                .on_hover_text(locale.t(Msg::OvCopySummaryHint))
                .clicked()
            {
                match summary_markdown(report, locale) {
                    Ok(text) => {
                        ui.ctx().copy_text(text);
                        app.set_toast(locale.t(Msg::OvCopied), false);
                    }
                    Err(err) => app.set_toast(locale.f(Msg::CxSaveFailed, &[&err]), true),
                }
            }
        });
    });
    let system = &snapshot.system;
    let uptime = format!("{:.1}", system.uptime_seconds as f64 / 3600.0);
    theme::muted(
        ui,
        format!(
            "{}  •  {}  •  {}  •  {}",
            system.os_name,
            system.os_build,
            system.architecture,
            locale.f(Msg::OvUptime, &[&uptime])
        ),
    );
    ui.add_space(8.0);

    ui.horizontal_wrapped(|ui| {
        for (text, color) in hardware_badges(report, locale) {
            theme::pill_badge(ui, &text, color);
        }
    });
    ui.add_space(10.0);
    ui.horizontal_wrapped(|ui| {
        for severity in [
            Severity::Critical,
            Severity::Warning,
            Severity::Advisory,
            Severity::Info,
        ] {
            let count = report
                .findings
                .iter()
                .filter(|f| f.severity == severity)
                .count();
            let text = format!("{count} {}", locale.severity(severity));
            // Colors draw attention only where there is something to see.
            let color = if count == 0 {
                theme::MUTED_DARK
            } else {
                theme::severity_color(severity)
            };
            theme::pill_badge(ui, &text, color);
        }
    });
}

fn hardware_badges(report: &AuditReport, locale: Locale) -> Vec<(String, Color32)> {
    let snapshot = &report.snapshot;
    let mut badges = Vec::new();
    if let Some(cpu) = &snapshot.cpu.data {
        let cores = match (cpu.performance_cores, cpu.efficiency_cores) {
            (Some(p), Some(e)) => format!("{p}P+{e}E"),
            _ => format!("{}C", cpu.physical_cores),
        };
        badges.push((
            format!(
                "{} ({cores} / {}T)",
                cpu.brand_name.trim(),
                cpu.logical_processors
            ),
            theme::CYAN,
        ));
    }
    if let Some(memory) = &snapshot.memory.data {
        let total = human_bytes(memory.total_physical_bytes);
        badges.push((
            locale.f(Msg::OvRamLoad, &[&total, &memory.memory_load_pct]),
            theme::CYAN,
        ));
    }
    for gpu in snapshot.gpu.data.iter().flat_map(|gpu| &gpu.adapters) {
        badges.push((
            format!("{} ({})", gpu.name, human_bytes(gpu.dedicated_vram_bytes)),
            theme::CYAN,
        ));
    }
    if let Some(ms) = snapshot
        .boot
        .data
        .as_ref()
        .and_then(|b| b.last_boot_total_ms)
    {
        let color = if ms > 30_000 {
            theme::AMBER
        } else {
            theme::EMERALD
        };
        badges.push((locale.f(Msg::OvLastBoot, &[&human_duration_ms(ms)]), color));
    }
    if let Some(power) = snapshot.power.data.as_ref().filter(|p| p.battery_present)
        && let Some(charge) = power.battery_percent
    {
        let text = match power.health_pct {
            Some(health) => locale.f(Msg::OvBatteryHealth, &[&charge, &format!("{health:.0}")]),
            None => locale.f(Msg::OvBattery, &[&charge]),
        };
        let color = if power.health_pct.is_some_and(|h| h < 75.0) {
            theme::AMBER
        } else {
            theme::EMERALD
        };
        badges.push((text, color));
    }
    badges
}

/// Returns whether the button that lists the findings of the domain was clicked.
fn domain_card(ui: &mut Ui, score: &DomainScore, locale: Locale) -> bool {
    let mut clicked = false;
    theme::card_frame(ui).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.set_min_height(92.0);
        ui.horizontal(|ui| {
            let name = RichText::new(locale.domain_short(score.domain))
                .strong()
                .size(13.5);
            ui.label(name)
                .on_hover_text(locale.domain_name(score.domain));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                theme::status_badge(ui, score.status, locale);
            });
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let Some(points) = score.score else {
                theme::muted(ui, locale.t(Msg::OvNotScored));
                return;
            };
            ui.label(
                RichText::new(points.to_string())
                    .size(24.0)
                    .strong()
                    .monospace()
                    .color(theme::ink(ui, theme::score_color(points))),
            );
            ui.label(RichText::new("/ 100").color(theme::muted_color(ui)));
            let findings: usize = score.finding_counts.values().sum();
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if findings == 0 {
                    theme::muted(ui, locale.t(Msg::OvNoIssues));
                } else if ui
                    .small_button(locale.f(Msg::OvViewFindings, &[&findings]))
                    .clicked()
                {
                    clicked = true;
                }
            });
        });
        if let Some(note) = &score.note {
            ui.add_space(4.0);
            theme::muted(ui, locale.probe_note(note));
        }
    });
    clicked
}

fn top_findings(app: &mut WinVerdictApp, report: &AuditReport, ui: &mut Ui) {
    let locale = app.locale();
    let mut top = report
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .take(5)
        .peekable();
    if top.peek().is_none() {
        theme::section(ui, "", |ui| {
            ui.label(
                RichText::new(locale.t(Msg::ReportNoFindings))
                    .color(theme::ink(ui, theme::EMERALD))
                    .strong(),
            );
        });
        return;
    }
    for finding in top {
        theme::card_frame(ui).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                theme::severity_badge(ui, finding.severity, locale);
                ui.label(
                    RichText::new(&finding.rule_id)
                        .monospace()
                        .color(theme::muted_color(ui)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(locale.t(Msg::OvInspect)).clicked() {
                        app.filter_domain = None;
                        app.filter_severity = None;
                        app.search_query = finding.rule_id.clone();
                        app.active_tab = AppTab::Findings;
                    }
                    theme::muted(ui, locale.f(Msg::Points, &[&finding.score_impact]));
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        let title = RichText::new(locale.finding_title(finding))
                            .strong()
                            .size(13.5);
                        ui.add(egui::Label::new(title).wrap());
                    });
                });
            });
            if let Some(evidence) = finding.evidence.first() {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(locale.evidence_line(evidence))
                        .size(12.0)
                        .monospace()
                        .color(theme::muted_color(ui)),
                );
            }
        });
        ui.add_space(6.0);
    }
}

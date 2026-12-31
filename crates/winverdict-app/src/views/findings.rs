use crate::fixes;
use crate::state::WinVerdictApp;
use crate::theme;
use egui::{Color32, CornerRadius, Frame, Margin, RichText, Ui};
use winverdict_collectors::open_settings_uri;
use winverdict_core::links::is_allowed_settings_uri;
use winverdict_core::{AuditReport, Domain, Finding, Locale, Msg, Severity};

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    let Some(report) = app.report.clone() else {
        super::no_report(app, ui);
        return;
    };
    let locale = app.locale();
    filters(app, ui);

    let query = app.search_query.trim().to_lowercase();
    let shown: Vec<_> = report
        .findings
        .iter()
        .filter(|f| app.filter_domain.is_none_or(|d| f.domain == d))
        .filter(|f| app.filter_severity.is_none_or(|s| f.severity == s))
        .filter(|f| matches_query(f, &query, locale))
        .collect();

    theme::muted(
        ui,
        locale.f(Msg::FiShowing, &[&shown.len(), &report.findings.len()]),
    );
    ui.add_space(6.0);
    if shown.is_empty() {
        theme::section(ui, "", |ui| {
            let text = if report.findings.is_empty() {
                Msg::ReportNoFindings
            } else {
                Msg::FiNoMatch
            };
            ui.label(RichText::new(locale.t(text)).color(theme::muted_color(ui)));
        });
    }
    for finding in shown {
        finding_card(app, &report, finding, ui);
    }
}

fn matches_query(finding: &Finding, query: &str, locale: Locale) -> bool {
    query.is_empty()
        || finding.rule_id.to_lowercase().contains(query)
        || locale.finding_title(finding).to_lowercase().contains(query)
        || locale
            .finding_summary(finding)
            .to_lowercase()
            .contains(query)
        || finding
            .evidence
            .iter()
            .any(|e| locale.evidence_line(e).to_lowercase().contains(query))
}

fn filters(app: &mut WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    theme::section(ui, "", |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(locale.t(Msg::FiSearch)).strong());
            ui.add(
                egui::TextEdit::singleline(&mut app.search_query)
                    .hint_text(locale.t(Msg::FiSearchHint))
                    .desired_width(240.0),
            );
            ui.separator();
            ui.label(RichText::new(locale.t(Msg::FiSeverity)).strong());
            ui.selectable_value(&mut app.filter_severity, None, locale.t(Msg::FiAll));
            for severity in [
                Severity::Critical,
                Severity::Warning,
                Severity::Advisory,
                Severity::Info,
            ] {
                ui.selectable_value(
                    &mut app.filter_severity,
                    Some(severity),
                    locale.severity(severity),
                );
            }
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(locale.t(Msg::FiDomain)).strong());
            ui.selectable_value(&mut app.filter_domain, None, locale.t(Msg::FiAll));
            for domain in Domain::ALL {
                ui.selectable_value(
                    &mut app.filter_domain,
                    Some(domain),
                    locale.domain_short(domain),
                );
            }
        });
    });
}

fn finding_card(app: &mut WinVerdictApp, report: &AuditReport, finding: &Finding, ui: &mut Ui) {
    let locale = app.locale();
    theme::section(ui, "", |ui| {
        ui.horizontal_wrapped(|ui| {
            theme::severity_badge(ui, finding.severity, locale);
            ui.label(
                RichText::new(&finding.rule_id)
                    .monospace()
                    .strong()
                    .color(theme::ink(ui, theme::CYAN)),
            );
            theme::muted(ui, locale.domain_short(finding.domain));
            theme::muted(ui, "•");
            let impact = if finding.score_impact > 0 {
                locale.f(Msg::Points, &[&finding.score_impact])
            } else {
                locale.t(Msg::FiNoImpact).to_string()
            };
            theme::muted(ui, impact);
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new(locale.finding_title(finding))
                .size(14.5)
                .strong(),
        );
        ui.add_space(4.0);
        ui.label(locale.finding_summary(finding));

        if !finding.evidence.is_empty() {
            ui.add_space(8.0);
            let fill = if ui.visuals().dark_mode {
                Color32::from_rgb(13, 19, 26)
            } else {
                Color32::from_rgb(245, 248, 252)
            };
            Frame::new()
                .fill(fill)
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    theme::muted(ui, locale.t(Msg::ReportEvidence));
                    ui.add_space(4.0);
                    for item in &finding.evidence {
                        let line = format!("• {}", locale.evidence_line(item));
                        ui.label(RichText::new(line).monospace().size(12.0));
                    }
                });
        }

        ui.add_space(8.0);
        ui.label(
            RichText::new(locale.t(Msg::ReportRecommendation))
                .strong()
                .color(theme::ink(ui, theme::EMERALD)),
        );
        ui.label(locale.finding_recommendation(finding));

        // Rejected links are not offered at all, e.g. from a report written by another version.
        let link = finding
            .settings_deeplink
            .as_deref()
            .filter(|uri| is_allowed_settings_uri(uri));
        let fixable = fixes::has_safe_fix(finding);
        if link.is_none() && !fixable {
            return;
        }
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if fixable {
                let fix = fixes::fix_for(report, finding);
                let enabled = fix.is_some() && !app.is_fixing();
                let button = egui::Button::new(RichText::new(locale.t(Msg::FiPreviewFix)).strong());
                let response = ui
                    .add_enabled(enabled, button)
                    .on_hover_text(locale.t(Msg::FiPreviewFixHint))
                    .on_disabled_hover_text(locale.t(Msg::FiNoFixTarget));
                if response.clicked()
                    && let Some(fix) = fix
                {
                    app.preview_fix(fix, ui.ctx());
                }
            }
            if let Some(uri) = link
                && ui
                    .button(locale.t(Msg::FiOpenSetting))
                    .on_hover_text(uri)
                    .clicked()
                && let Err(err) = open_settings_uri(uri)
            {
                app.set_toast(err, true);
            }
        });
    });
}

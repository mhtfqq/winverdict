use crate::state::{AppTab, WinVerdictApp};
use crate::theme;
use egui::{RichText, Ui};
use winverdict_core::{Domain, ProbeStatus, Severity, human_bytes, human_duration_ms};

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    let Some(report) = app.report.clone() else {
        theme::card_frame(ui).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(28.0);
                if app.scanning {
                    ui.heading("Analyzing your Windows 11 system...");
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(&app.scan_status)
                            .color(theme::muted_color(ui)),
                    );
                } else {
                    ui.heading("No audit report yet");
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Click Quick Scan or Full Scan in the top bar to run a 100% read-only audit.")
                            .color(theme::muted_color(ui)),
                    );
                }
                ui.add_space(28.0);
            });
        });
        return;
    };

    // Hero Summary Card: Verdict Gauge + System Identity + Severity Breakdown
    theme::card_frame(ui).show(ui, |ui| {
        ui.horizontal(|ui| {
            theme::draw_verdict_gauge(ui, report.overall_score, report.verdict_band);
            ui.add_space(16.0);

            ui.vertical(|ui| {
                ui.heading(RichText::new("Windows 11 Performance Verdict").size(19.0));
                ui.add_space(4.0);

                let sys = &report.snapshot.system;
                let uptime_hrs = sys.uptime_seconds as f64 / 3600.0;
                ui.label(
                    RichText::new(format!(
                        "{}  •  {}  •  {}  •  Uptime: {:.1}h",
                        sys.os_name, sys.os_build, sys.architecture, uptime_hrs
                    ))
                    .color(theme::muted_color(ui)),
                );

                ui.add_space(8.0);

                // Hardware Strip
                ui.horizontal_wrapped(|ui| {
                    if let Some(cpu) = &report.snapshot.cpu.data {
                        let topo = match (cpu.performance_cores, cpu.efficiency_cores) {
                            (Some(p), Some(e)) => {
                                format!(
                                    "{} ({p}P+{e}E / {}T)",
                                    cpu.brand_name, cpu.logical_processors
                                )
                            }
                            _ => format!(
                                "{} ({}C / {}T)",
                                cpu.brand_name, cpu.physical_cores, cpu.logical_processors
                            ),
                        };
                        theme::pill_badge(ui, &topo, theme::CYAN);
                    }
                    if let Some(mem) = &report.snapshot.memory.data {
                        let ram_str = format!(
                            "RAM: {} ({}% load)",
                            human_bytes(mem.total_physical_bytes),
                            mem.memory_load_pct
                        );
                        theme::pill_badge(ui, &ram_str, theme::INDIGO);
                    }
                    if let Some(boot) = &report.snapshot.boot.data
                        && let Some(ms) = boot.last_boot_total_ms
                    {
                        theme::pill_badge(
                            ui,
                            &format!("Last Boot: {}", human_duration_ms(ms)),
                            if ms > 30_000 {
                                theme::AMBER
                            } else {
                                theme::EMERALD
                            },
                        );
                    }
                    if let Some(gpu) = &report.snapshot.gpu.data
                        && let Some(primary_gpu) = gpu.adapters.first()
                    {
                        theme::pill_badge(
                            ui,
                            &format!(
                                "GPU: {} ({})",
                                primary_gpu.name,
                                human_bytes(primary_gpu.dedicated_vram_bytes)
                            ),
                            theme::CYAN,
                        );
                    }
                    if let Some(pwr) = &report.snapshot.power.data
                        && pwr.battery_present
                        && let Some(pct) = pwr.battery_percent
                    {
                        let health_txt = pwr
                            .health_pct
                            .map(|h| format!(" • {h:.0}% health"))
                            .unwrap_or_default();
                        theme::pill_badge(
                            ui,
                            &format!("Battery: {pct}%{health_txt}"),
                            if pwr.health_pct.is_some_and(|h| h < 75.0) {
                                theme::AMBER
                            } else {
                                theme::EMERALD
                            },
                        );
                    }
                });

                ui.add_space(10.0);

                // Finding counts by severity
                let crit = report
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::Critical)
                    .count();
                let warn = report
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::Warning)
                    .count();
                let adv = report
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::Advisory)
                    .count();
                let info = report
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::Info)
                    .count();

                ui.horizontal(|ui| {
                    theme::pill_badge(ui, &format!("{crit} Critical"), theme::CORAL);
                    theme::pill_badge(ui, &format!("{warn} Warning"), theme::AMBER);
                    theme::pill_badge(ui, &format!("{adv} Advisory"), theme::CYAN);
                    theme::pill_badge(ui, &format!("{info} Info"), theme::MUTED_DARK);
                });
            });
        });
    });

    ui.add_space(12.0);
    ui.label(
        RichText::new("9-Domain Diagnostic Matrix")
            .size(15.0)
            .strong(),
    );
    ui.add_space(6.0);

    // 3-column grid of all 9 diagnostic domains
    let mut clicked_domain: Option<Domain> = None;
    egui::Grid::new("domain_matrix_grid")
        .num_columns(3)
        .spacing([10.0, 10.0])
        .min_col_width(290.0)
        .show(ui, |ui| {
            for (idx, ds) in report.domain_scores.iter().enumerate() {
                theme::card_frame(ui).show(ui, |ui| {
                    ui.set_min_width(270.0);
                    ui.set_min_height(92.0);

                    ui.horizontal(|ui| {
                        ui.label(RichText::new(ds.domain.short_name()).strong().size(13.5));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            theme::status_badge(ui, ds.status);
                        });
                    });

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if let Some(sc) = ds.score {
                            ui.label(
                                RichText::new(format!("{sc}"))
                                    .size(24.0)
                                    .strong()
                                    .monospace()
                                    .color(theme::score_color(sc)),
                            );
                            ui.label(RichText::new("/ 100").color(theme::muted_color(ui)));

                            let total_findings: usize = ds.finding_counts.values().sum();
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .small_button(if total_findings > 0 {
                                            format!("View {total_findings} finding(s)")
                                        } else {
                                            "No issues".to_string()
                                        })
                                        .clicked()
                                    {
                                        clicked_domain = Some(ds.domain);
                                    }
                                },
                            );
                        } else {
                            let msg = if ds.status == ProbeStatus::Unsupported {
                                "Planned for v0.2 Deep Scan"
                            } else {
                                "Not scored"
                            };
                            ui.label(RichText::new(msg).size(12.0).color(theme::muted_color(ui)));
                        }
                    });

                    if let Some(note) = &ds.note {
                        ui.add_space(4.0);
                        ui.label(RichText::new(note).size(11.0).color(theme::muted_color(ui)));
                    }
                });

                if (idx + 1) % 3 == 0 {
                    ui.end_row();
                }
            }
        });

    if let Some(dom) = clicked_domain {
        app.filter_domain = Some(dom);
        app.filter_severity = None;
        app.active_tab = AppTab::Findings;
    }

    ui.add_space(14.0);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Top Priority Bottlenecks")
                .size(15.0)
                .strong(),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Open Findings Explorer").clicked() {
                app.filter_domain = None;
                app.active_tab = AppTab::Findings;
            }
        });
    });
    ui.add_space(6.0);

    let actionable: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .take(5)
        .collect();

    if actionable.is_empty() {
        theme::card_frame(ui).show(ui, |ui| {
            ui.label(
                RichText::new("No active bottlenecks detected across all 9 diagnostic domains.")
                    .color(theme::EMERALD)
                    .strong(),
            );
        });
    } else {
        let mut inspect_rule: Option<(Domain, String)> = None;
        for f in actionable {
            theme::card_frame(ui).show(ui, |ui| {
                ui.horizontal(|ui| {
                    theme::severity_badge(ui, f.severity);
                    ui.label(
                        RichText::new(&f.rule_id)
                            .monospace()
                            .color(theme::muted_color(ui)),
                    );
                    ui.label(RichText::new(&f.title).strong().size(13.5));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Inspect ->").clicked() {
                            inspect_rule = Some((f.domain, f.rule_id.clone()));
                        }
                        ui.label(
                            RichText::new(format!("-{} pts", f.score_impact))
                                .monospace()
                                .color(theme::severity_color(f.severity)),
                        );
                    });
                });
                if let Some(first_ev) = f.evidence.first() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("Evidence: {}", first_ev.summary_line()))
                            .size(12.0)
                            .monospace()
                            .color(theme::muted_color(ui)),
                    );
                }
            });
            ui.add_space(6.0);
        }
        if let Some((dom, rule_id)) = inspect_rule {
            app.filter_domain = Some(dom);
            app.filter_severity = None;
            app.search_query = rule_id;
            app.active_tab = AppTab::Findings;
        }
    }
}

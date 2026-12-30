use crate::state::WinVerdictApp;
use crate::theme;
use egui::{Color32, CornerRadius, Frame, Margin, RichText, Stroke, Ui};
use std::path::Path;
use winverdict_core::{StartupSource, human_bytes};
use winverdict_remediate::{
    DryRunPreview, RiskTier, SafeActionKind, create_system_restore_point, default_wslconfig_path,
    execute_clean_bucket, execute_empty_recycle_bin, execute_toggle_user_startup,
    execute_write_wslconfig, is_path_in_safe_allowlist, preview_clean_bucket,
    preview_toggle_user_startup, preview_write_wslconfig, rollback_journal_entry,
};

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    // Safety Policy Header + Optional System Restore Point Action
    theme::card_frame(ui).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.heading("Safe Remediator (Opt-In)");
            theme::pill_badge(ui, "Dry-Run Required", theme::EMERALD);
            theme::pill_badge(ui, "Undo Journal Enabled", theme::CYAN);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button("Create System Restore Point")
                    .on_hover_text(
                        "Creates a native Windows System Restore Point before making changes (requires Administrator mode).",
                    )
                    .clicked()
                {
                    match create_system_restore_point("WinVerdict Pre-Remediation Checkpoint") {
                        Ok(msg) => app.set_toast(msg, false),
                        Err(err) => app.set_toast(err, true),
                    }
                }
            });
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "Only Safe-tier user actions are exposed here. No action executes without an explicit Dry-Run Preview confirmation, and every reversible change can be rolled back in one click below.",
            )
            .size(12.0)
            .color(theme::muted_color(ui)),
        );
    });

    // Mandatory Dry-Run Preview Confirmation Modal/Card
    if let Some(preview) = app.pending_preview.clone() {
        ui.add_space(10.0);
        show_dry_run_confirmation(app, ui, &preview);
    }

    ui.add_space(10.0);

    let Some(report) = app.report.clone() else {
        theme::card_frame(ui).show(ui, |ui| {
            ui.label("Run a scan first to populate safe remediation candidates.");
        });
        return;
    };

    // -----------------------------------------------------------------------
    // 1. Safe Storage Hygiene Cleanup (Allowlisted Buckets + Recycle Bin)
    // -----------------------------------------------------------------------
    theme::card_frame(ui).show(ui, |ui| {
        ui.label(
            RichText::new("1. Selective Safe Cache & Temp Hygiene")
                .strong()
                .size(14.5),
        );
        ui.label(
            RichText::new(
                "Strictly restricted to vetted temporary, shader cache, crash dump, and Recycle Bin locations. Locked files are safely skipped.",
            )
            .size(11.5)
            .color(theme::muted_color(ui)),
        );
        ui.add_space(6.0);

        if let Some(stor) = &report.snapshot.storage.data {
            let candidates: Vec<_> = stor
                .reclaimable_buckets
                .iter()
                .filter(|b| {
                    b.safe_to_clean
                        && b.total_bytes > 0
                        && (b.category == "Recycle Bin"
                            || is_path_in_safe_allowlist(Path::new(&b.path)))
                })
                .collect();

            if candidates.is_empty() {
                ui.label(
                    RichText::new("No significant reclaimable cache buckets found.")
                        .color(theme::EMERALD),
                );
            } else {
                egui::Grid::new("remediate_cache_grid")
                    .num_columns(4)
                    .striped(true)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        for h in ["Category", "Size", "Location", "Action"] {
                            ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                        }
                        ui.end_row();

                        for b in candidates {
                            ui.label(RichText::new(&b.category).strong());
                            ui.label(RichText::new(human_bytes(b.total_bytes)).monospace());
                            ui.label(
                                RichText::new(&b.path)
                                    .monospace()
                                    .size(11.0)
                                    .color(theme::muted_color(ui)),
                            );
                            if ui.button("Preview Clean").clicked() {
                                if b.category == "Recycle Bin" {
                                    app.pending_recycle_est = Some((b.total_bytes, b.file_count));
                                    app.pending_preview = Some(DryRunPreview {
                                        action: SafeActionKind::EmptyRecycleBin,
                                        risk_tier: RiskTier::Safe,
                                        reversible: false,
                                        title: "Empty Windows Recycle Bin".to_string(),
                                        summary: format!(
                                            "Permanently empty approximately {} across {} item(s) currently in the Recycle Bin.",
                                            human_bytes(b.total_bytes),
                                            b.file_count
                                        ),
                                        affected_items: vec![format!(
                                            "Windows Recycle Bin (~{}, {} items)",
                                            human_bytes(b.total_bytes),
                                            b.file_count
                                        )],
                                        estimated_reclaim_bytes: Some(b.total_bytes),
                                        warnings: vec![
                                            "Emptying the Recycle Bin is permanent and cannot be rolled back via Undo Journal."
                                                .to_string(),
                                        ],
                                    });
                                } else {
                                    match preview_clean_bucket(&b.category, Path::new(&b.path)) {
                                        Ok(prev) => app.pending_preview = Some(prev),
                                        Err(e) => app.set_toast(e, true),
                                    }
                                }
                            }
                            ui.end_row();
                        }
                    });
            }
        }
    });

    ui.add_space(10.0);

    // -----------------------------------------------------------------------
    // 2. Reversible Current-User Startup App Manager (StartupApproved)
    // -----------------------------------------------------------------------
    theme::card_frame(ui).show(ui, |ui| {
        ui.label(
            RichText::new("2. Reversible Current-User Startup Manager (HKCU)")
                .strong()
                .size(14.5),
        );
        ui.label(
            RichText::new(
                "Uses Windows 11's native StartupApproved binary flag (identical to Task Manager) without deleting your Run entry. 100% lossless rollback.",
            )
            .size(11.5)
            .color(theme::muted_color(ui)),
        );
        ui.add_space(6.0);

        if let Some(boot) = &report.snapshot.boot.data {
            let hkcu_items: Vec<_> = boot
                .startup_items
                .iter()
                .filter(|s| s.source == StartupSource::HkcuRun)
                .collect();

            if hkcu_items.is_empty() {
                ui.label(
                    RichText::new("No HKCU\\...\\Run startup items detected.")
                        .color(theme::muted_color(ui)),
                );
            } else {
                egui::Grid::new("remediate_startup_grid")
                    .num_columns(4)
                    .striped(true)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        for h in ["Current State", "Application", "Command", "Action"] {
                            ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                        }
                        ui.end_row();

                        for item in hkcu_items {
                            if item.enabled {
                                theme::pill_badge(ui, "Enabled", theme::AMBER);
                            } else {
                                theme::pill_badge(ui, "Disabled", theme::MUTED_DARK);
                            }
                            ui.label(RichText::new(&item.name).strong());
                            ui.label(
                                RichText::new(&item.command)
                                    .monospace()
                                    .size(10.5)
                                    .color(theme::muted_color(ui)),
                            );
                            let btn = if item.enabled {
                                "Preview Disable"
                            } else {
                                "Preview Enable"
                            };
                            if ui.button(btn).clicked() {
                                app.pending_preview = Some(preview_toggle_user_startup(
                                    &item.name,
                                    &item.command,
                                    !item.enabled,
                                ));
                            }
                            ui.end_row();
                        }
                    });
            }
        }
    });

    ui.add_space(10.0);

    // -----------------------------------------------------------------------
    // 3. Reversible WSL2 .wslconfig Safe Generator
    // -----------------------------------------------------------------------
    theme::card_frame(ui).show(ui, |ui| {
        ui.label(
            RichText::new("3. Reversible WSL2 Memory Cap Generator (.wslconfig)")
                .strong()
                .size(14.5),
        );
        ui.label(
            RichText::new(
                "Prevents vmmemWSL from holding 50% of host RAM indefinitely while preserving all unrelated .wslconfig lines. 100% lossless rollback.",
            )
            .size(11.5)
            .color(theme::muted_color(ui)),
        );
        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            ui.label("WSL2 RAM Limit (GB):");
            ui.add(egui::Slider::new(&mut app.wsl_memory_gb, 2..=32).suffix(" GB"));
            ui.separator();
            ui.label("autoMemoryReclaim:");
            for mode in ["gradual", "dropcache", "disabled"] {
                if ui
                    .selectable_label(app.wsl_auto_reclaim == mode, mode)
                    .clicked()
                {
                    app.wsl_auto_reclaim = mode.to_string();
                }
            }
            if ui.button("Preview .wslconfig").clicked() {
                match default_wslconfig_path() {
                    Ok(path) => {
                        app.pending_preview = Some(preview_write_wslconfig(
                            &path,
                            app.wsl_memory_gb,
                            &app.wsl_auto_reclaim,
                        ));
                    }
                    Err(e) => app.set_toast(e, true),
                }
            }
        });
    });

    ui.add_space(12.0);

    // -----------------------------------------------------------------------
    // 4. Persistent Undo Journal & 1-Click Rollback
    // -----------------------------------------------------------------------
    theme::card_frame(ui).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "Undo Journal & Rollback History ({} entries)",
                    app.undo_journal.entries.len()
                ))
                .strong()
                .size(14.5),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(app.undo_journal.path().display().to_string())
                        .monospace()
                        .size(10.5)
                        .color(theme::muted_color(ui)),
                );
            });
        });
        ui.add_space(6.0);

        if app.undo_journal.entries.is_empty() {
            ui.label(
                RichText::new("No remediation actions have been applied yet.")
                    .color(theme::muted_color(ui)),
            );
        } else {
            let mut rollback_id: Option<String> = None;
            for entry in &app.undo_journal.entries {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(entry.timestamp.format("%Y-%m-%d %H:%M UTC").to_string())
                            .monospace()
                            .size(11.0)
                            .color(theme::muted_color(ui)),
                    );
                    ui.label(RichText::new(&entry.title).strong());
                    if entry.rolled_back {
                        theme::pill_badge(ui, "Rolled Back", theme::EMERALD);
                    } else if entry.reversible {
                        theme::pill_badge(ui, "Reversible", theme::CYAN);
                        if ui.small_button("Rollback").clicked() {
                            rollback_id = Some(entry.id.clone());
                        }
                    } else {
                        theme::pill_badge(ui, "Non-Reversible Cache", theme::MUTED_DARK);
                    }
                });
                ui.label(
                    RichText::new(&entry.detail)
                        .size(11.5)
                        .color(theme::muted_color(ui)),
                );
                ui.separator();
            }

            if let Some(id) = rollback_id {
                match rollback_journal_entry(&mut app.undo_journal, &id) {
                    Ok(msg) => {
                        app.set_toast(format!("{msg} Run Quick Scan to refresh state."), false);
                    }
                    Err(e) => app.set_toast(e, true),
                }
            }
        }
    });
}

fn show_dry_run_confirmation(app: &mut WinVerdictApp, ui: &mut Ui, preview: &DryRunPreview) {
    let border = if preview.reversible {
        theme::CYAN
    } else {
        theme::AMBER
    };
    let fill = if ui.visuals().dark_mode {
        Color32::from_rgb(17, 29, 41)
    } else {
        Color32::from_rgb(239, 246, 255)
    };

    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.5, border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                theme::pill_badge(ui, "DRY-RUN PREVIEW", border);
                theme::pill_badge(ui, preview.risk_tier.label(), theme::EMERALD);
                if preview.reversible {
                    theme::pill_badge(ui, "100% Reversible", theme::CYAN);
                } else {
                    theme::pill_badge(ui, "Non-Reversible", theme::AMBER);
                }
                ui.label(RichText::new(&preview.title).size(15.0).strong());
            });

            ui.add_space(6.0);
            ui.label(&preview.summary);

            if !preview.affected_items.is_empty() {
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .max_height(130.0)
                    .show(ui, |ui| {
                        for item in &preview.affected_items {
                            ui.label(RichText::new(item).monospace().size(11.5));
                        }
                    });
            }

            for w in &preview.warnings {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Note: {w}"))
                        .size(11.5)
                        .color(theme::AMBER),
                );
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Confirm & Apply Safe Action").clicked() {
                    let result = match &preview.action {
                        SafeActionKind::CleanCacheBucket { category, path } => {
                            execute_clean_bucket(category, Path::new(path))
                        }
                        SafeActionKind::EmptyRecycleBin => {
                            let (b, n) = app.pending_recycle_est.unwrap_or((0, 0));
                            execute_empty_recycle_bin(b, n)
                        }
                        SafeActionKind::ToggleUserStartup { name, enable } => {
                            execute_toggle_user_startup(name, *enable)
                        }
                        SafeActionKind::ConfigureWslConfig {
                            memory_gb,
                            auto_reclaim,
                        } => default_wslconfig_path()
                            .and_then(|p| execute_write_wslconfig(&p, *memory_gb, auto_reclaim)),
                    };

                    match result {
                        Ok(outcome) => {
                            let summary = outcome.summary.clone();
                            if let Err(e) = app.undo_journal.record(outcome.journal_entry) {
                                app.set_toast(
                                    format!("{summary} (Warning: journal write failed: {e})"),
                                    true,
                                );
                            } else {
                                app.set_toast(
                                    format!("{summary} Run Quick Scan to verify updated score."),
                                    false,
                                );
                            }
                            app.pending_preview = None;
                            app.pending_recycle_est = None;
                        }
                        Err(e) => {
                            app.set_toast(e, true);
                        }
                    }
                }
                if ui.button("Cancel").clicked() {
                    app.pending_preview = None;
                    app.pending_recycle_est = None;
                }
            });
        });
}

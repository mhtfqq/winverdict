use crate::state::{ForensicsSubTab, WinVerdictApp};
use crate::theme;
use egui::{RichText, Ui};
use winverdict_core::{AuditReport, human_bytes, human_duration_ms};

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    let Some(report) = app.report.clone() else {
        ui.label("Run a scan first to inspect System Forensics.");
        return;
    };

    ui.horizontal_wrapped(|ui| {
        for (sub, label) in [
            (ForensicsSubTab::BootPersistence, "Boot & Persistence"),
            (ForensicsSubTab::StorageHygiene, "Storage & Hygiene"),
            (ForensicsSubTab::MemoryHardware, "Memory & Hardware"),
            (ForensicsSubTab::KernelGpuDisplay, "Kernel, GPU & Display"),
            (
                ForensicsSubTab::PowerNetworkRel,
                "Power, Network & Reliability",
            ),
        ] {
            if ui
                .selectable_label(app.forensics_tab == sub, RichText::new(label).strong())
                .clicked()
            {
                app.forensics_tab = sub;
            }
        }
    });
    ui.add_space(10.0);

    match app.forensics_tab {
        ForensicsSubTab::BootPersistence => show_boot_forensics(&report, ui),
        ForensicsSubTab::StorageHygiene => show_storage_forensics(&report, ui),
        ForensicsSubTab::MemoryHardware => show_memory_forensics(&report, ui),
        ForensicsSubTab::KernelGpuDisplay => show_kernel_gpu_forensics(&report, ui),
        ForensicsSubTab::PowerNetworkRel => show_power_network_forensics(&report, ui),
    }
}

fn show_boot_forensics(report: &AuditReport, ui: &mut Ui) {
    let Some(boot) = &report.snapshot.boot.data else {
        ui.label("Boot telemetry unavailable.");
        return;
    };

    // Event ID 100 Summary Tiles
    ui.horizontal_wrapped(|ui| {
        theme::stat_card(
            ui,
            "Total Boot Time (Event 100)",
            &boot
                .last_boot_total_ms
                .map(human_duration_ms)
                .unwrap_or_else(|| "N/A".to_string()),
            "Main + Post-Boot",
            boot.last_boot_total_ms
                .map(|ms| {
                    if ms > 30_000 {
                        theme::AMBER
                    } else {
                        theme::EMERALD
                    }
                })
                .unwrap_or(theme::MUTED_DARK),
        );
        theme::stat_card(
            ui,
            "Main Path Boot",
            &boot
                .main_path_boot_ms
                .map(human_duration_ms)
                .unwrap_or_else(|| "N/A".to_string()),
            "Kernel + Services + Logon",
            theme::CYAN,
        );
        theme::stat_card(
            ui,
            "Post-Boot Stabilization",
            &boot
                .post_boot_ms
                .map(human_duration_ms)
                .unwrap_or_else(|| "N/A".to_string()),
            "Desktop & Startup Apps",
            theme::INDIGO,
        );
        let enabled_cnt = boot.startup_items.iter().filter(|s| s.enabled).count();
        theme::stat_card(
            ui,
            "Active Startup Entries",
            &format!("{enabled_cnt}"),
            &format!(
                "{} total ({} 3rd-party svcs)",
                boot.startup_items.len(),
                boot.third_party_auto_services.len()
            ),
            if enabled_cnt > 8 {
                theme::AMBER
            } else {
                theme::EMERALD
            },
        );
    });

    ui.add_space(10.0);

    // Event ID 101 Boot Degradation Culprits
    theme::card_frame(ui).show(ui, |ui| {
        ui.label(
            RichText::new("Boot Degradation Culprits (Event ID 101)")
                .strong()
                .size(14.0),
        );
        ui.add_space(6.0);
        if boot.boot_degradations.is_empty() {
            ui.label(
                RichText::new(
                    "No application boot degradation events recorded in Diagnostics-Performance.",
                )
                .color(theme::muted_color(ui)),
            );
        } else {
            egui::Grid::new("boot_deg_grid")
                .num_columns(4)
                .striped(true)
                .spacing([14.0, 5.0])
                .show(ui, |ui| {
                    for h in ["Application", "Degradation", "Total Time", "Path"] {
                        ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                    }
                    ui.end_row();
                    for ev in boot.boot_degradations.iter().take(15) {
                        ui.label(RichText::new(&ev.name).strong());
                        ui.label(
                            RichText::new(format!("+{}", human_duration_ms(ev.degradation_ms)))
                                .monospace()
                                .color(if ev.degradation_ms >= 1500 {
                                    theme::AMBER
                                } else {
                                    theme::CYAN
                                }),
                        );
                        ui.label(RichText::new(human_duration_ms(ev.total_time_ms)).monospace());
                        ui.label(
                            RichText::new(ev.path.as_deref().unwrap_or("—"))
                                .size(11.5)
                                .color(theme::muted_color(ui)),
                        );
                        ui.end_row();
                    }
                });
        }
    });

    ui.add_space(10.0);

    // Startup Items Inventory
    theme::card_frame(ui).show(ui, |ui| {
        ui.label(
            RichText::new("Registry & Startup Folder Inventory")
                .strong()
                .size(14.0),
        );
        ui.add_space(6.0);
        if boot.startup_items.is_empty() {
            ui.label("No startup entries found.");
        } else {
            egui::Grid::new("startup_grid")
                .num_columns(4)
                .striped(true)
                .spacing([12.0, 5.0])
                .show(ui, |ui| {
                    for h in ["Status", "Name", "Source", "Command"] {
                        ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                    }
                    ui.end_row();
                    for s in &boot.startup_items {
                        if s.enabled {
                            theme::pill_badge(ui, "Enabled", theme::AMBER);
                        } else {
                            theme::pill_badge(ui, "Disabled", theme::MUTED_DARK);
                        }
                        ui.label(RichText::new(&s.name).strong());
                        ui.label(
                            RichText::new(s.source.label())
                                .size(11.5)
                                .color(theme::muted_color(ui)),
                        );
                        ui.label(RichText::new(&s.command).monospace().size(11.0));
                        ui.end_row();
                    }
                });
        }
    });

    ui.add_space(10.0);

    // Third-Party Auto-Start Services
    theme::card_frame(ui).show(ui, |ui| {
        ui.label(
            RichText::new(format!(
                "Third-Party Auto-Start Services ({})",
                boot.third_party_auto_services.len()
            ))
            .strong()
            .size(14.0),
        );
        ui.add_space(6.0);
        if boot.third_party_auto_services.is_empty() {
            ui.label(
                RichText::new("No non-Windows auto-start services detected.")
                    .color(theme::muted_color(ui)),
            );
        } else {
            egui::Grid::new("services_grid")
                .num_columns(3)
                .striped(true)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    for h in ["State", "Display Name", "Binary Path"] {
                        ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                    }
                    ui.end_row();
                    for svc in boot.third_party_auto_services.iter().take(25) {
                        theme::pill_badge(
                            ui,
                            if svc.running { "Running" } else { "Stopped" },
                            if svc.running {
                                theme::CYAN
                            } else {
                                theme::MUTED_DARK
                            },
                        );
                        ui.label(RichText::new(&svc.display_name).strong());
                        ui.label(RichText::new(&svc.binary_path).monospace().size(11.0));
                        ui.end_row();
                    }
                });
        }
    });
}

fn show_storage_forensics(report: &AuditReport, ui: &mut Ui) {
    let Some(stor) = &report.snapshot.storage.data else {
        ui.label("Storage telemetry unavailable.");
        return;
    };

    // Logical Volumes Capacity Cards
    theme::card_frame(ui).show(ui, |ui| {
        ui.label(RichText::new("Fixed Volumes").strong().size(14.0));
        ui.add_space(6.0);
        for vol in &stor.volumes {
            let used_ratio = if vol.total_bytes > 0 {
                vol.used_bytes() as f32 / vol.total_bytes as f32
            } else {
                0.0
            };
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        vol.mount_point,
                        if vol.label.is_empty() {
                            "Local Disk"
                        } else {
                            &vol.label
                        }
                    ))
                    .strong(),
                );
                if vol.is_os_volume {
                    theme::pill_badge(ui, "OS Volume", theme::CYAN);
                }
                if vol.is_dev_drive {
                    theme::pill_badge(ui, "ReFS / Dev Drive", theme::EMERALD);
                }
                ui.label(
                    RichText::new(&vol.filesystem)
                        .size(11.5)
                        .color(theme::muted_color(ui)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} free / {} ({:.1}% free)",
                            human_bytes(vol.free_bytes),
                            human_bytes(vol.total_bytes),
                            vol.free_pct()
                        ))
                        .monospace()
                        .color(if vol.free_pct() < 15.0 {
                            theme::CORAL
                        } else {
                            theme::EMERALD
                        }),
                    );
                });
            });
            ui.add(egui::ProgressBar::new(used_ratio).desired_height(8.0));
            ui.add_space(8.0);
        }
    });

    ui.add_space(10.0);

    // Physical Drives Hardware Table
    theme::card_frame(ui).show(ui, |ui| {
        ui.label(
            RichText::new("Physical Storage Hardware & Latency")
                .strong()
                .size(14.0),
        );
        ui.add_space(6.0);
        egui::Grid::new("drives_grid")
            .num_columns(7)
            .striped(true)
            .spacing([12.0, 5.0])
            .show(ui, |ui| {
                for h in [
                    "Drive",
                    "Model",
                    "Bus",
                    "Media",
                    "TRIM",
                    "Temp",
                    "Latency (R / W)",
                ] {
                    ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                }
                ui.end_row();
                for d in &stor.physical_drives {
                    ui.label(
                        RichText::new(format!(
                            "#{}{}",
                            d.drive_index,
                            if d.is_os_drive { " (OS)" } else { "" }
                        ))
                        .monospace(),
                    );
                    ui.label(RichText::new(&d.model).strong());
                    ui.label(&d.bus_type);
                    let media = match d.incurs_seek_penalty {
                        Some(true) => "HDD (Rotational)",
                        Some(false) => "SSD / Flash",
                        None => "Needs Admin",
                    };
                    ui.label(media);
                    ui.label(match d.trim_supported {
                        Some(true) => "Supported",
                        Some(false) => "No",
                        None => "—",
                    });
                    ui.label(
                        d.temperature_celsius
                            .map(|t| format!("{t}°C"))
                            .unwrap_or_else(|| "—".to_string()),
                    );
                    let lat = match (d.avg_read_latency_ms, d.avg_write_latency_ms) {
                        (Some(r), Some(w)) => format!("{r:.2} / {w:.2} ms"),
                        _ => "—".to_string(),
                    };
                    ui.label(RichText::new(lat).monospace());
                    ui.end_row();
                }
            });
    });

    ui.add_space(10.0);

    // Reclaimable Cache Hygiene Breakdown
    theme::card_frame(ui).show(ui, |ui| {
        let total_reclaimable: u64 = stor.reclaimable_buckets.iter().map(|b| b.total_bytes).sum();
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Reclaimable Cache & Temp Forensics")
                    .strong()
                    .size(14.0),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                theme::pill_badge(
                    ui,
                    &format!("Total: {}", human_bytes(total_reclaimable)),
                    if total_reclaimable > 5 * 1024 * 1024 * 1024 {
                        theme::AMBER
                    } else {
                        theme::CYAN
                    },
                );
            });
        });
        ui.add_space(6.0);
        if stor.reclaimable_buckets.is_empty() {
            ui.label("No significant cache or temp directories detected.");
        } else {
            let max_b = stor.reclaimable_buckets[0].total_bytes.max(1);
            for b in &stor.reclaimable_buckets {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&b.category).strong());
                    ui.label(
                        RichText::new(format!("({} files)", b.file_count))
                            .size(11.5)
                            .color(theme::muted_color(ui)),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(human_bytes(b.total_bytes))
                                .monospace()
                                .strong(),
                        );
                    });
                });
                ui.add(
                    egui::ProgressBar::new(b.total_bytes as f32 / max_b as f32).desired_height(6.0),
                );
                ui.label(
                    RichText::new(&b.path)
                        .monospace()
                        .size(10.5)
                        .color(theme::muted_color(ui)),
                );
                ui.add_space(6.0);
            }
        }
    });
}

fn show_memory_forensics(report: &AuditReport, ui: &mut Ui) {
    let Some(mem) = &report.snapshot.memory.data else {
        ui.label("Memory telemetry unavailable.");
        return;
    };

    let commit_pct = if mem.commit_limit_bytes > 0 {
        (mem.commit_total_bytes as f64 / mem.commit_limit_bytes as f64) * 100.0
    } else {
        0.0
    };

    ui.horizontal_wrapped(|ui| {
        theme::stat_card(
            ui,
            "Physical RAM",
            &human_bytes(mem.total_physical_bytes),
            &format!("{} available", human_bytes(mem.available_physical_bytes)),
            theme::CYAN,
        );
        theme::stat_card(
            ui,
            "Commit Charge",
            &format!("{commit_pct:.1}%"),
            &format!(
                "{} / {}",
                human_bytes(mem.commit_total_bytes),
                human_bytes(mem.commit_limit_bytes)
            ),
            if commit_pct > 80.0 {
                theme::AMBER
            } else {
                theme::EMERALD
            },
        );
        theme::stat_card(
            ui,
            "Kernel Non-Paged Pool",
            &human_bytes(mem.kernel_nonpaged_bytes),
            &format!("Paged: {}", human_bytes(mem.kernel_paged_bytes)),
            if mem.kernel_nonpaged_bytes > 1_600 * 1024 * 1024 {
                theme::CORAL
            } else {
                theme::INDIGO
            },
        );
        theme::stat_card(
            ui,
            "Hard Page Faults",
            &mem.page_reads_per_sec
                .map(|v| format!("{v:.1} /s"))
                .unwrap_or_else(|| "N/A".to_string()),
            &format!("System Handles: {}", mem.system_handle_count),
            theme::EMERALD,
        );
    });

    ui.add_space(10.0);

    // SMBIOS Type 17 DIMM Table
    theme::card_frame(ui).show(ui, |ui| {
        ui.label(
            RichText::new(format!(
                "SMBIOS Type 17 Physical Memory Modules ({} populated / {} total slots)",
                mem.smbios_dimms.len(),
                mem.total_dimm_slots
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "?".to_string())
            ))
            .strong()
            .size(14.0),
        );
        ui.add_space(6.0);
        if mem.smbios_dimms.is_empty() {
            ui.label(
                RichText::new("No SMBIOS Type 17 entries exposed by firmware.")
                    .color(theme::muted_color(ui)),
            );
        } else {
            egui::Grid::new("smbios_grid")
                .num_columns(6)
                .striped(true)
                .spacing([14.0, 5.0])
                .show(ui, |ui| {
                    for h in [
                        "Slot",
                        "Bank",
                        "Capacity",
                        "Type",
                        "Configured / Rated",
                        "Manufacturer",
                    ] {
                        ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                    }
                    ui.end_row();
                    for d in &mem.smbios_dimms {
                        ui.label(RichText::new(&d.device_locator).strong().monospace());
                        ui.label(&d.bank_locator);
                        ui.label(RichText::new(format!("{} MB", d.size_mb)).monospace());
                        ui.label(&d.memory_type);
                        let spd = format!(
                            "{} / {} MT/s",
                            d.configured_speed_mts
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "—".to_string()),
                            d.rated_speed_mts
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "—".to_string())
                        );
                        ui.label(RichText::new(spd).monospace());
                        ui.label(&d.manufacturer);
                        ui.end_row();
                    }
                });
        }
    });

    ui.add_space(10.0);

    // Handle / GDI / USER Object Outliers
    theme::card_frame(ui).show(ui, |ui| {
        ui.label(RichText::new("Process Handle & GDI/USER Object Outliers").strong().size(14.0));
        ui.add_space(6.0);
        if mem.handle_outliers.is_empty() {
            ui.label(
                RichText::new("No handle or GDI/USER object outliers detected (>5,000 handles or >1,500 GDI/USER objects).")
                    .color(theme::EMERALD),
            );
        } else {
            egui::Grid::new("handles_grid")
                .num_columns(5)
                .striped(true)
                .spacing([14.0, 5.0])
                .show(ui, |ui| {
                    for h in ["PID", "Process", "Handles", "GDI Objects", "USER Objects"] {
                        ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                    }
                    ui.end_row();
                    for p in &mem.handle_outliers {
                        ui.label(RichText::new(format!("{}", p.pid)).monospace());
                        ui.label(RichText::new(&p.name).strong());
                        ui.label(RichText::new(format!("{}", p.handle_count)).monospace());
                        ui.label(RichText::new(format!("{}", p.gdi_objects)).monospace());
                        ui.label(RichText::new(format!("{}", p.user_objects)).monospace());
                        ui.end_row();
                    }
                });
        }
    });
}

fn show_kernel_gpu_forensics(report: &AuditReport, ui: &mut Ui) {
    // Kernel & Timer Latency
    if let Some(k) = &report.snapshot.kernel.data {
        let dpc_isr = k.dpc_time_pct.unwrap_or(0.0) + k.interrupt_time_pct.unwrap_or(0.0);
        ui.horizontal_wrapped(|ui| {
            theme::stat_card(
                ui,
                "DPC + Interrupt Time",
                &format!("{dpc_isr:.2}%"),
                &format!(
                    "DPC {:.2}% / ISR {:.2}%",
                    k.dpc_time_pct.unwrap_or(0.0),
                    k.interrupt_time_pct.unwrap_or(0.0)
                ),
                if dpc_isr > 5.0 {
                    theme::CORAL
                } else {
                    theme::EMERALD
                },
            );
            theme::stat_card(
                ui,
                "Global Timer Resolution",
                &k.timer_current_res_ms
                    .map(|v| format!("{v:.2} ms"))
                    .unwrap_or_else(|| "N/A".to_string()),
                "Default idle ~15.6 ms",
                if k.timer_current_res_ms.is_some_and(|v| v <= 1.05) {
                    theme::AMBER
                } else {
                    theme::CYAN
                },
            );
            theme::stat_card(
                ui,
                "Loaded Kernel Drivers",
                &format!("{}", k.loaded_driver_count),
                "Active .sys modules",
                theme::INDIGO,
            );
            let crashes = k.whea_error_count_30d
                + k.bugcheck_count_30d
                + k.unexpected_shutdown_count_30d
                + k.minidump_count_30d;
            theme::stat_card(
                ui,
                "Kernel Incidents (30d)",
                &format!("{crashes}"),
                &format!(
                    "WHEA: {} • BSOD: {} • Dumps: {}",
                    k.whea_error_count_30d, k.bugcheck_count_30d, k.minidump_count_30d
                ),
                if crashes > 0 {
                    theme::CORAL
                } else {
                    theme::EMERALD
                },
            );
        });
        ui.add_space(10.0);
    }

    // DXGI GPU Adapters & VRAM
    if let Some(gpu) = &report.snapshot.gpu.data {
        theme::card_frame(ui).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("DXGI GPU Adapters & VRAM Budget")
                        .strong()
                        .size(14.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(hags) = gpu.hags_enabled {
                        theme::pill_badge(
                            ui,
                            if hags {
                                "HAGS: Enabled"
                            } else {
                                "HAGS: Disabled"
                            },
                            theme::CYAN,
                        );
                    }
                    theme::pill_badge(
                        ui,
                        &format!("TDR Resets (30d): {}", gpu.tdr_reset_count_30d),
                        if gpu.tdr_reset_count_30d > 0 {
                            theme::CORAL
                        } else {
                            theme::EMERALD
                        },
                    );
                });
            });
            ui.add_space(6.0);
            if gpu.adapters.is_empty() {
                ui.label("No hardware DXGI adapters reported.");
            } else {
                egui::Grid::new("gpu_adapters_grid")
                    .num_columns(5)
                    .striped(true)
                    .spacing([12.0, 5.0])
                    .show(ui, |ui| {
                        for h in [
                            "Adapter",
                            "Dedicated VRAM",
                            "VRAM Used / Budget",
                            "Shared RAM Spillover",
                            "dwm.exe RAM",
                        ] {
                            ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                        }
                        ui.end_row();
                        for a in &gpu.adapters {
                            ui.label(RichText::new(&a.name).strong());
                            ui.label(
                                RichText::new(human_bytes(a.dedicated_vram_bytes)).monospace(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} / {}",
                                    human_bytes(a.local_usage_bytes),
                                    human_bytes(a.local_budget_bytes)
                                ))
                                .monospace(),
                            );
                            ui.label(
                                RichText::new(human_bytes(a.non_local_usage_bytes)).monospace(),
                            );
                            ui.label(
                                RichText::new(
                                    gpu.dwm_private_bytes
                                        .map(human_bytes)
                                        .unwrap_or_else(|| "—".to_string()),
                                )
                                .monospace(),
                            );
                            ui.end_row();
                        }
                    });
            }
        });

        ui.add_space(10.0);

        // Display Refresh Rate Audit Table
        theme::card_frame(ui).show(ui, |ui| {
            ui.label(
                RichText::new("Displays & Refresh Rate Audit")
                    .strong()
                    .size(14.0),
            );
            ui.add_space(6.0);
            if gpu.displays.is_empty() {
                ui.label("No active desktop displays detected.");
            } else {
                egui::Grid::new("display_modes_grid")
                    .num_columns(5)
                    .striped(true)
                    .spacing([14.0, 5.0])
                    .show(ui, |ui| {
                        for h in [
                            "Monitor",
                            "Role",
                            "Resolution",
                            "Current Hz",
                            "Max Supported Hz",
                        ] {
                            ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                        }
                        ui.end_row();
                        for d in &gpu.displays {
                            ui.label(RichText::new(&d.monitor_name).strong());
                            ui.label(if d.is_primary { "Primary" } else { "Secondary" });
                            ui.label(
                                RichText::new(format!("{}x{}", d.width, d.height)).monospace(),
                            );
                            let mismatch = d.max_supported_refresh_hz
                                >= d.current_refresh_hz.saturating_add(15);
                            ui.label(
                                RichText::new(format!("{} Hz", d.current_refresh_hz))
                                    .monospace()
                                    .color(if mismatch {
                                        theme::AMBER
                                    } else {
                                        theme::EMERALD
                                    }),
                            );
                            ui.label(
                                RichText::new(format!("{} Hz", d.max_supported_refresh_hz))
                                    .monospace(),
                            );
                            ui.end_row();
                        }
                    });
            }
        });
    }
}

fn show_power_network_forensics(report: &AuditReport, ui: &mut Ui) {
    // Power, Battery & Modern Standby
    if let Some(pwr) = &report.snapshot.power.data {
        ui.horizontal_wrapped(|ui| {
            theme::stat_card(
                ui,
                "Active Power Plan",
                &pwr.active_scheme_name,
                match pwr.on_ac_power {
                    Some(true) => "Source: AC Wall Power",
                    Some(false) => "Source: Battery (DC)",
                    None => "Source: Unknown",
                },
                theme::CYAN,
            );
            if pwr.battery_present {
                theme::stat_card(
                    ui,
                    "Battery Health",
                    &pwr.health_pct
                        .map(|h| format!("{h:.1}%"))
                        .unwrap_or_else(|| "N/A".to_string()),
                    &format!(
                        "{} / {} mWh (Cycles: {})",
                        pwr.full_charged_capacity_mwh
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "?".to_string()),
                        pwr.designed_capacity_mwh
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "?".to_string()),
                        pwr.cycle_count
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "?".to_string()),
                    ),
                    if pwr.health_pct.is_some_and(|h| h < 75.0) {
                        theme::AMBER
                    } else {
                        theme::EMERALD
                    },
                );
                theme::stat_card(
                    ui,
                    "Power Draw",
                    &pwr.discharge_rate_mw
                        .map(|mw| format!("{:.1} W", mw as f64 / 1000.0))
                        .unwrap_or_else(|| {
                            if pwr.is_charging {
                                "Charging".to_string()
                            } else {
                                "AC Idle".to_string()
                            }
                        }),
                    &format!(
                        "Charge: {}%",
                        pwr.battery_percent
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "?".to_string())
                    ),
                    theme::INDIGO,
                );
            }
            theme::stat_card(
                ui,
                "Modern Standby (7d)",
                &format!("{} exits", pwr.modern_standby_exits_7d),
                &format!("{} entries (Events 506/507)", pwr.modern_standby_entries_7d),
                if pwr.battery_present && pwr.modern_standby_exits_7d >= 25 {
                    theme::AMBER
                } else {
                    theme::EMERALD
                },
            );
        });
        ui.add_space(10.0);
    }

    // Network Adapters & Reliability
    if let Some(nr) = &report.snapshot.network_reliability.data {
        theme::card_frame(ui).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Active Physical Network Adapters")
                        .strong()
                        .size(14.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    theme::pill_badge(
                        ui,
                        &format!("Active IPv4 TCP Sockets: {}", nr.active_tcp_connections),
                        theme::CYAN,
                    );
                });
            });
            ui.add_space(6.0);
            if nr.adapters.is_empty() {
                ui.label("No active physical Ethernet or Wi-Fi adapters detected.");
            } else {
                egui::Grid::new("nic_grid")
                    .num_columns(5)
                    .striped(true)
                    .spacing([12.0, 5.0])
                    .show(ui, |ui| {
                        for h in [
                            "Interface",
                            "Type",
                            "Link Speed",
                            "In/Out Errors",
                            "Discards",
                        ] {
                            ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                        }
                        ui.end_row();
                        for nic in &nr.adapters {
                            ui.label(RichText::new(&nic.alias).strong());
                            ui.label(if nic.is_wireless { "Wi-Fi" } else { "Ethernet" });
                            ui.label(
                                RichText::new(format!("{} Mbps", nic.link_speed_mbps)).monospace(),
                            );
                            ui.label(
                                RichText::new(format!("{} / {}", nic.in_errors, nic.out_errors))
                                    .monospace(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} / {}",
                                    nic.in_discards, nic.out_discards
                                ))
                                .monospace(),
                            );
                            ui.end_row();
                        }
                    });
            }
        });

        ui.add_space(10.0);

        // OS Reliability, Crash Storms, Defender & WSL2
        theme::card_frame(ui).show(ui, |ui| {
            ui.label(RichText::new("OS Reliability (14d), Defender & WSL2").strong().size(14.0));
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                theme::pill_badge(
                    ui,
                    &format!("Disk I/O Errors (14d): {}", nr.disk_error_events_14d),
                    if nr.disk_error_events_14d > 0 {
                        theme::CORAL
                    } else {
                        theme::EMERALD
                    },
                );
                if let Some(wsl) = nr.wsl_memory_bytes {
                    theme::pill_badge(
                        ui,
                        &format!(
                            "WSL2 (vmmem): {} (cap: {})",
                            human_bytes(wsl),
                            nr.wslconfig_memory_cap.as_deref().unwrap_or("none")
                        ),
                        theme::INDIGO,
                    );
                }
                if let Some(def_cpu) = nr.defender_cpu_pct {
                    theme::pill_badge(
                        ui,
                        &format!("Defender MsMpEng CPU: {def_cpu:.1}%"),
                        if def_cpu >= 12.0 {
                            theme::AMBER
                        } else {
                            theme::MUTED_DARK
                        },
                    );
                }
            });

            ui.add_space(8.0);
            if nr.app_reliability_clusters.is_empty() {
                ui.label(
                    RichText::new("No application crash or hang events (Event 1000/1002) recorded in the last 14 days.")
                        .color(theme::EMERALD),
                );
            } else {
                egui::Grid::new("reliability_grid")
                    .num_columns(3)
                    .striped(true)
                    .spacing([16.0, 5.0])
                    .show(ui, |ui| {
                        for h in ["Application", "Crashes (Event 1000)", "Hangs (Event 1002)"] {
                            ui.label(RichText::new(h).strong().color(theme::muted_color(ui)));
                        }
                        ui.end_row();
                        for c in &nr.app_reliability_clusters {
                            ui.label(RichText::new(&c.app_name).strong());
                            ui.label(RichText::new(format!("{}", c.crash_count_14d)).monospace());
                            ui.label(RichText::new(format!("{}", c.hang_count_14d)).monospace());
                            ui.end_row();
                        }
                    });
            }
        });
    }
}

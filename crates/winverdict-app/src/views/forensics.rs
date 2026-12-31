use crate::state::{ForensicsSubTab, WinVerdictApp};
use crate::theme::{self, Stat};
use egui::{RichText, Ui};
use winverdict_core::{
    AuditReport, Locale, Msg, ShellExtensionKind, StorageTelemetry, human_bytes, human_duration_ms,
};

/// Long inventories are cut off here; exported JSON always contains everything.
const MAX_ROWS: usize = 60;

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    let Some(report) = app.report.clone() else {
        super::no_report(app, ui);
        return;
    };
    let locale = app.locale();
    ui.horizontal_wrapped(|ui| {
        for (tab, label) in [
            (ForensicsSubTab::BootPersistence, Msg::FoTabBoot),
            (ForensicsSubTab::ShellExtensions, Msg::FoTabShell),
            (ForensicsSubTab::StorageHygiene, Msg::FoTabStorage),
            (ForensicsSubTab::MemoryHardware, Msg::FoTabMemory),
            (ForensicsSubTab::KernelGpuDisplay, Msg::FoTabKernel),
            (ForensicsSubTab::PowerNetworkRel, Msg::FoTabPower),
        ] {
            let text = RichText::new(locale.t(label)).strong();
            ui.selectable_value(&mut app.forensics_tab, tab, text);
        }
    });
    ui.add_space(10.0);

    let shown = match app.forensics_tab {
        ForensicsSubTab::BootPersistence => boot(&report, locale, ui),
        ForensicsSubTab::ShellExtensions => {
            shell_extensions(&report, &mut app.shell_third_party_only, locale, ui)
        }
        ForensicsSubTab::StorageHygiene => storage(&report, locale, ui),
        ForensicsSubTab::MemoryHardware => memory(&report, locale, ui),
        ForensicsSubTab::KernelGpuDisplay => kernel_and_gpu(&report, locale, ui),
        ForensicsSubTab::PowerNetworkRel => power_and_network(&report, locale, ui),
    };
    if shown.is_none() {
        theme::section(ui, "", |ui| ui.label(locale.t(Msg::Unavailable)));
    }
}

fn or_na<T>(value: Option<T>, locale: Locale, format: impl Fn(T) -> String) -> String {
    value.map_or_else(|| locale.t(Msg::NotAvailable).to_string(), format)
}

fn warn_if(condition: bool, color: egui::Color32) -> egui::Color32 {
    if condition { color } else { theme::EMERALD }
}

/// Table with a shared "none found" text and a cut-off for very long lists.
fn list<T>(
    ui: &mut Ui,
    id: &str,
    locale: Locale,
    headers: &[&str],
    items: &[T],
    row: impl Fn(&mut Ui, &T),
) {
    if items.is_empty() {
        theme::muted(ui, locale.t(Msg::FoNone));
        return;
    }
    theme::table(ui, id, headers, |ui| {
        for item in items.iter().take(MAX_ROWS) {
            row(ui, item);
            ui.end_row();
        }
    });
    if items.len() > MAX_ROWS {
        theme::muted(ui, locale.f(Msg::FoMore, &[&(items.len() - MAX_ROWS)]));
    }
}

fn boot(report: &AuditReport, locale: Locale, ui: &mut Ui) -> Option<()> {
    let boot = report.snapshot.boot.data.as_ref()?;
    let duration = |ms: Option<u64>| or_na(ms, locale, human_duration_ms);
    let neutral = |ms: Option<u64>| ms.map_or(theme::MUTED_DARK, |_| theme::CYAN);
    let recorded = or_na(boot.last_boot_time, locale, |time| {
        super::local_time(time, "%Y-%m-%d %H:%M")
    });
    let enabled = boot.startup_items.iter().filter(|s| s.enabled).count();
    theme::stat_row(
        ui,
        &[
            Stat::new(
                locale.t(Msg::FoBootTotal),
                duration(boot.last_boot_total_ms),
                recorded,
                match boot.last_boot_total_ms {
                    None => theme::MUTED_DARK,
                    Some(ms) => warn_if(ms > 30_000, theme::AMBER),
                },
            ),
            Stat::new(
                locale.t(Msg::FoBootMain),
                duration(boot.main_path_boot_ms),
                locale.t(Msg::FoBootMainSub),
                neutral(boot.main_path_boot_ms),
            ),
            Stat::new(
                locale.t(Msg::FoBootPost),
                duration(boot.post_boot_ms),
                locale.t(Msg::FoBootPostSub),
                neutral(boot.post_boot_ms),
            ),
            Stat::new(
                locale.t(Msg::FoStartupActive),
                enabled.to_string(),
                locale.f(
                    Msg::FoStartupSub,
                    &[
                        &boot.startup_items.len(),
                        &boot.third_party_auto_services.len(),
                    ],
                ),
                warn_if(enabled > 8, theme::AMBER),
            ),
        ],
    );

    theme::section(ui, locale.t(Msg::FoCulprits), |ui| {
        if boot.boot_degradations.is_empty() {
            // An unreadable log is not the same as a log without delays.
            let text = match &report.snapshot.boot.note {
                Some(note) => locale.probe_note(note),
                None => locale.t(Msg::FoCulpritsNone).to_string(),
            };
            theme::muted(ui, text);
            return;
        }
        let headers = [
            locale.t(Msg::ColName),
            locale.t(Msg::FoColDelay),
            locale.t(Msg::FoColTotal),
            locale.t(Msg::FoColTime),
            locale.t(Msg::ColPath),
        ];
        list(
            ui,
            "boot_culprits",
            locale,
            &headers,
            &boot.boot_degradations,
            |ui, event| {
                ui.label(RichText::new(&event.name).strong());
                theme::mono(ui, format!("+{}", human_duration_ms(event.degradation_ms)));
                theme::mono(ui, human_duration_ms(event.total_time_ms));
                theme::mono(
                    ui,
                    or_na(event.timestamp, locale, |t| {
                        super::local_time(t, "%Y-%m-%d")
                    }),
                );
                theme::path_label(ui, event.path.as_deref().unwrap_or("-"));
            },
        );
    });

    theme::section(ui, locale.t(Msg::FoStartupItems), |ui| {
        let headers = [
            locale.t(Msg::ColStatus),
            locale.t(Msg::ColName),
            locale.t(Msg::FoColSource),
            locale.t(Msg::FoColCommand),
        ];
        list(
            ui,
            "startup_items",
            locale,
            &headers,
            &boot.startup_items,
            |ui, item| {
                state_badge(ui, item.enabled, Msg::Enabled, Msg::Disabled, locale);
                ui.label(RichText::new(&item.name).strong());
                theme::muted(ui, item.source.label());
                theme::path_label(ui, &item.command);
            },
        );
    });

    let services = &boot.third_party_auto_services;
    theme::section(ui, &locale.f(Msg::FoServices, &[&services.len()]), |ui| {
        let headers = [
            locale.t(Msg::ColStatus),
            locale.t(Msg::ColName),
            locale.t(Msg::ColPath),
        ];
        list(ui, "services", locale, &headers, services, |ui, service| {
            state_badge(ui, service.running, Msg::FoRunning, Msg::FoStopped, locale);
            ui.label(RichText::new(&service.display_name).strong());
            theme::path_label(ui, &service.binary_path);
        });
    });

    let tasks = &boot.scheduled_tasks;
    theme::section(ui, &locale.f(Msg::FoTasks, &[&tasks.len()]), |ui| {
        let headers = [
            locale.t(Msg::ColStatus),
            locale.t(Msg::ColName),
            locale.t(Msg::FoColTrigger),
            locale.t(Msg::FoColCommand),
        ];
        list(ui, "tasks", locale, &headers, tasks, |ui, task| {
            state_badge(ui, task.enabled, Msg::Enabled, Msg::Disabled, locale);
            ui.label(RichText::new(&task.name).strong())
                .on_hover_text(&task.path);
            theme::muted(ui, &task.trigger_summary);
            theme::path_label(ui, &task.command);
        });
    });
    Some(())
}

fn state_badge(ui: &mut Ui, on: bool, on_text: Msg, off_text: Msg, locale: Locale) {
    if on {
        theme::pill_badge(ui, locale.t(on_text), theme::CYAN);
    } else {
        theme::pill_badge(ui, locale.t(off_text), theme::MUTED_DARK);
    }
}

fn shell_extensions(
    report: &AuditReport,
    third_party_only: &mut bool,
    locale: Locale,
    ui: &mut Ui,
) -> Option<()> {
    let extensions = &report.snapshot.boot.data.as_ref()?.shell_extensions;
    let count = |kind, third_party: bool| {
        extensions
            .iter()
            .filter(|e| e.kind == kind && (e.third_party || !third_party))
            .count()
    };
    let menus = count(ShellExtensionKind::ContextMenu, true);
    let overlays = count(ShellExtensionKind::IconOverlay, false);
    let missing = extensions.iter().filter(|e| e.dll_missing).count();
    theme::stat_row(
        ui,
        &[
            Stat::new(
                locale.t(Msg::FoShellMenus),
                menus.to_string(),
                locale.f(
                    Msg::FoShellMenusSub,
                    &[&count(ShellExtensionKind::ContextMenu, false)],
                ),
                warn_if(menus > 9, theme::AMBER),
            ),
            Stat::new(
                locale.t(Msg::FoShellOverlays),
                overlays.to_string(),
                locale.t(Msg::FoShellOverlaysSub),
                warn_if(overlays > 15, theme::AMBER),
            ),
            Stat::new(
                locale.t(Msg::FoShellMissing),
                missing.to_string(),
                locale.t(Msg::FoShellMissingSub),
                warn_if(missing > 0, theme::AMBER),
            ),
        ],
    );
    theme::section(ui, locale.t(Msg::FoTabShell), |ui| {
        theme::muted(ui, locale.t(Msg::FoShellIntro));
        ui.checkbox(third_party_only, locale.t(Msg::FoShellOnlyThirdParty));
        ui.add_space(6.0);
        let rows: Vec<_> = extensions
            .iter()
            .filter(|e| e.third_party || !*third_party_only)
            .collect();
        let headers = [
            locale.t(Msg::ColType),
            locale.t(Msg::ColName),
            locale.t(Msg::FoColVendor),
            locale.t(Msg::FoColScope),
            locale.t(Msg::ColPath),
        ];
        list(ui, "shell_ext", locale, &headers, &rows, |ui, entry| {
            ui.label(locale.t(match entry.kind {
                ShellExtensionKind::ContextMenu => Msg::FoShellContextMenu,
                ShellExtensionKind::IconOverlay => Msg::FoShellIconOverlay,
            }));
            ui.label(RichText::new(&entry.name).strong())
                .on_hover_text(&entry.clsid);
            ui.label(
                entry
                    .vendor
                    .as_deref()
                    .unwrap_or(locale.t(Msg::FoVendorUnknown)),
            );
            theme::path_label(ui, &entry.scopes.join(", "));
            ui.horizontal(|ui| {
                if entry.dll_missing {
                    theme::pill_badge(ui, locale.t(Msg::FoShellMissingBadge), theme::AMBER);
                }
                theme::path_label(ui, entry.dll_path.as_deref().unwrap_or("-"));
            });
        });
    });
    Some(())
}

fn storage(report: &AuditReport, locale: Locale, ui: &mut Ui) -> Option<()> {
    let storage = report.snapshot.storage.data.as_ref()?;
    theme::section(ui, locale.t(Msg::FoVolumes), |ui| {
        for volume in &storage.volumes {
            ui.horizontal(|ui| {
                let label = if volume.label.is_empty() {
                    locale.t(Msg::FoLocalDisk)
                } else {
                    &volume.label
                };
                ui.label(RichText::new(format!("{} ({label})", volume.mount_point)).strong());
                if volume.is_os_volume {
                    theme::pill_badge(ui, locale.t(Msg::FoOsVolume), theme::CYAN);
                }
                if volume.is_dev_drive {
                    theme::pill_badge(ui, "Dev Drive", theme::CYAN);
                }
                theme::muted(ui, &volume.filesystem);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(locale.f(
                        Msg::FoVolumeFree,
                        &[
                            &human_bytes(volume.free_bytes),
                            &human_bytes(volume.total_bytes),
                            &format!("{:.1}", volume.free_pct()),
                        ],
                    ));
                });
            });
            let used = volume.used_bytes() as f32 / volume.total_bytes.max(1) as f32;
            ui.add(egui::ProgressBar::new(used).desired_height(8.0));
            ui.add_space(8.0);
        }
    });

    theme::section(ui, locale.t(Msg::FoDrives), |ui| {
        let headers = [
            locale.t(Msg::FoColDrive),
            locale.t(Msg::FoColModel),
            locale.t(Msg::FoColBus),
            locale.t(Msg::FoColMedia),
            "TRIM",
            locale.t(Msg::FoColTemp),
            locale.t(Msg::FoColLatency),
        ];
        let drives = &storage.physical_drives;
        list(ui, "drives", locale, &headers, drives, |ui, drive| {
            let role = if drive.is_os_drive { " (OS)" } else { "" };
            theme::mono(ui, format!("#{}{role}", drive.drive_index));
            ui.label(RichText::new(&drive.model).strong());
            ui.label(&drive.bus_type);
            ui.label(match drive.incurs_seek_penalty {
                Some(true) => "HDD",
                Some(false) => "SSD",
                None => "-",
            });
            ui.label(match drive.trim_supported {
                Some(true) => locale.t(Msg::FoYes),
                Some(false) => locale.t(Msg::FoNo),
                None => "-",
            });
            match drive.temperature_celsius {
                Some(celsius) => theme::mono(ui, format!("{celsius} °C")),
                None if drive.temperature_needs_admin => {
                    ui.label(locale.t(Msg::StatusNeedsAdmin));
                }
                None => theme::mono(ui, "-"),
            }
            let ms = |value: Option<f64>| value.map_or("-".to_string(), |v| format!("{v:.2}"));
            theme::mono(
                ui,
                format!(
                    "{} / {} ms",
                    ms(drive.avg_read_latency_ms),
                    ms(drive.avg_write_latency_ms)
                ),
            );
        });
    });
    reclaimable(storage, locale, ui);
    Some(())
}

fn reclaimable(storage: &StorageTelemetry, locale: Locale, ui: &mut Ui) {
    theme::section(ui, locale.t(Msg::FoReclaimable), |ui| {
        let buckets = &storage.reclaimable_buckets;
        if buckets.is_empty() {
            theme::muted(ui, locale.t(Msg::FoNone));
        }
        let largest = buckets.iter().map(|b| b.total_bytes).max().unwrap_or(0);
        for bucket in buckets {
            ui.horizontal(|ui| {
                ui.label(RichText::new(locale.bucket_name(&bucket.category)).strong());
                theme::muted(ui, locale.f(Msg::FoFiles, &[&bucket.file_count]));
                if !bucket.safe_to_clean {
                    theme::pill_badge(ui, locale.t(Msg::FoNotCleaned), theme::MUTED_DARK);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    theme::mono(ui, human_bytes(bucket.total_bytes));
                });
            });
            let share = bucket.total_bytes as f32 / largest.max(1) as f32;
            ui.add(egui::ProgressBar::new(share).desired_height(6.0));
            theme::path_label(ui, &bucket.path);
            ui.add_space(6.0);
        }
    });
}

fn memory(report: &AuditReport, locale: Locale, ui: &mut Ui) -> Option<()> {
    let memory = report.snapshot.memory.data.as_ref()?;
    let commit = memory.commit_total_bytes as f64 / memory.commit_limit_bytes.max(1) as f64 * 100.0;
    theme::stat_row(
        ui,
        &[
            Stat::new(
                locale.t(Msg::FoRam),
                human_bytes(memory.total_physical_bytes),
                locale.f(
                    Msg::FoRamFree,
                    &[&human_bytes(memory.available_physical_bytes)],
                ),
                theme::CYAN,
            ),
            Stat::new(
                locale.t(Msg::MetricCommitCharge),
                format!("{commit:.1}%"),
                format!(
                    "{} / {}",
                    human_bytes(memory.commit_total_bytes),
                    human_bytes(memory.commit_limit_bytes)
                ),
                warn_if(commit > 80.0, theme::AMBER),
            ),
            Stat::new(
                locale.t(Msg::FoPool),
                human_bytes(memory.kernel_nonpaged_bytes),
                locale.f(Msg::FoPoolSub, &[&human_bytes(memory.kernel_paged_bytes)]),
                theme::CYAN,
            ),
            Stat::new(
                locale.t(Msg::MetricHardFaults),
                or_na(memory.page_reads_per_sec, locale, |v| format!("{v:.1} /s")),
                locale.f(Msg::FoHandlesSub, &[&memory.system_handle_count]),
                theme::CYAN,
            ),
        ],
    );

    let slots = memory
        .total_dimm_slots
        .map_or("?".to_string(), |n| n.to_string());
    let title = locale.f(Msg::FoDimms, &[&memory.smbios_dimms.len(), &slots]);
    theme::section(ui, &title, |ui| {
        let headers = [
            locale.t(Msg::FoColSlot),
            locale.t(Msg::ColSize),
            locale.t(Msg::ColType),
            locale.t(Msg::FoColSpeed),
            locale.t(Msg::FoColMaker),
        ];
        let dimms = &memory.smbios_dimms;
        list(ui, "dimms", locale, &headers, dimms, |ui, dimm| {
            ui.label(RichText::new(&dimm.device_locator).strong())
                .on_hover_text(&dimm.bank_locator);
            theme::mono(ui, human_bytes(dimm.size_mb * 1024 * 1024));
            ui.label(&dimm.memory_type);
            let speed = |mts: Option<u32>| mts.map_or("-".to_string(), |v| v.to_string());
            theme::mono(
                ui,
                format!(
                    "{} / {} MT/s",
                    speed(dimm.configured_speed_mts),
                    speed(dimm.rated_speed_mts)
                ),
            );
            ui.label(&dimm.manufacturer);
        });
    });

    theme::section(ui, locale.t(Msg::FoOutliers), |ui| {
        if memory.handle_outliers.is_empty() {
            theme::muted(ui, locale.t(Msg::FoOutliersNone));
            return;
        }
        let headers = [
            "PID",
            locale.t(Msg::ColProcess),
            locale.t(Msg::ColHandles),
            "GDI",
            "USER",
        ];
        let outliers = &memory.handle_outliers;
        list(ui, "outliers", locale, &headers, outliers, |ui, process| {
            theme::mono(ui, process.pid.to_string());
            ui.label(RichText::new(&process.name).strong());
            theme::mono(ui, process.handle_count.to_string());
            theme::mono(ui, process.gdi_objects.to_string());
            theme::mono(ui, process.user_objects.to_string());
        });
    });
    Some(())
}

fn kernel_and_gpu(report: &AuditReport, locale: Locale, ui: &mut Ui) -> Option<()> {
    let kernel = report.snapshot.kernel.data.as_ref();
    let gpu = report.snapshot.gpu.data.as_ref();
    if kernel.is_none() && gpu.is_none() {
        return None;
    }
    if let Some(kernel) = kernel {
        let latency = kernel
            .dpc_time_pct
            .zip(kernel.interrupt_time_pct)
            .map(|(dpc, isr)| dpc + isr);
        let crashes = kernel.bugcheck_count_30d.max(kernel.minidump_count_30d);
        let incidents =
            kernel.whea_error_count_30d + crashes + kernel.unexpected_shutdown_count_30d;
        theme::stat_row(
            ui,
            &[
                Stat::new(
                    locale.t(Msg::MetricKernelLatency),
                    or_na(latency, locale, |v| format!("{v:.2}%")),
                    locale.f(
                        Msg::LvDpcSub,
                        &[
                            &format!("{:.2}", kernel.dpc_time_pct.unwrap_or(0.0)),
                            &format!("{:.2}", kernel.interrupt_time_pct.unwrap_or(0.0)),
                        ],
                    ),
                    warn_if(latency.is_some_and(|v| v > 5.0), theme::CORAL),
                ),
                Stat::new(
                    locale.t(Msg::MetricTimerResolution),
                    or_na(kernel.timer_current_res_ms, locale, |v| {
                        format!("{v:.2} ms")
                    }),
                    locale.t(Msg::FoTimerSub),
                    theme::CYAN,
                ),
                Stat::new(
                    locale.t(Msg::FoDrivers),
                    kernel.loaded_driver_count.to_string(),
                    ".sys",
                    theme::CYAN,
                ),
                Stat::new(
                    locale.t(Msg::FoIncidents),
                    incidents.to_string(),
                    locale.f(
                        Msg::FoIncidentsSub,
                        &[
                            &kernel.whea_error_count_30d,
                            &crashes,
                            &kernel.unexpected_shutdown_count_30d,
                        ],
                    ),
                    warn_if(incidents > 0, theme::CORAL),
                ),
            ],
        );
        if !kernel.recent_kernel_events.is_empty() {
            theme::section(ui, locale.t(Msg::FoEvents), |ui| {
                let headers = [
                    locale.t(Msg::FoColTime),
                    locale.t(Msg::FoColSource),
                    "ID",
                    locale.t(Msg::FoColDetails),
                ];
                let events = &kernel.recent_kernel_events;
                list(
                    ui,
                    "kernel_events",
                    locale,
                    &headers,
                    events,
                    |ui, event| {
                        theme::mono(
                            ui,
                            or_na(event.timestamp, locale, |t| {
                                super::local_time(t, "%Y-%m-%d %H:%M")
                            }),
                        );
                        ui.label(&event.provider);
                        theme::mono(ui, event.event_id.to_string());
                        theme::path_label(ui, &event.summary);
                    },
                );
            });
        }
    }

    if let Some(gpu) = gpu {
        theme::section(ui, locale.t(Msg::FoGpus), |ui| {
            ui.horizontal_wrapped(|ui| {
                if let Some(hags) = gpu.hags_enabled {
                    let state = locale.t(if hags { Msg::Enabled } else { Msg::Disabled });
                    theme::pill_badge(ui, &format!("HAGS: {state}"), theme::CYAN);
                }
                let resets = gpu.tdr_reset_count_30d;
                theme::pill_badge(
                    ui,
                    &locale.f(Msg::FoTdr, &[&resets]),
                    warn_if(resets > 0, theme::CORAL),
                );
                if let Some(bytes) = gpu.dwm_private_bytes {
                    let text = format!("dwm.exe: {}", human_bytes(bytes));
                    theme::pill_badge(ui, &text, theme::MUTED_DARK);
                }
            });
            ui.add_space(6.0);
            let headers = [
                locale.t(Msg::FoColModel),
                locale.t(Msg::FoColVram),
                locale.t(Msg::FoColVramUsed),
                locale.t(Msg::FoColShared),
            ];
            list(
                ui,
                "gpus",
                locale,
                &headers,
                &gpu.adapters,
                |ui, adapter| {
                    ui.label(RichText::new(&adapter.name).strong());
                    theme::mono(ui, human_bytes(adapter.dedicated_vram_bytes));
                    theme::mono(ui, human_bytes(adapter.local_usage_bytes));
                    theme::mono(ui, human_bytes(adapter.non_local_usage_bytes));
                },
            );
        });
        theme::section(ui, locale.t(Msg::FoDisplays), |ui| {
            let headers = [
                locale.t(Msg::ColName),
                locale.t(Msg::FoColResolution),
                locale.t(Msg::FoColRefresh),
            ];
            let displays = &gpu.displays;
            list(ui, "displays", locale, &headers, displays, |ui, display| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&display.monitor_name).strong());
                    if display.is_primary {
                        theme::pill_badge(ui, locale.t(Msg::FoPrimary), theme::CYAN);
                    }
                });
                theme::mono(ui, format!("{} x {}", display.width, display.height));
                theme::mono(
                    ui,
                    format!(
                        "{} / {} Hz",
                        display.current_refresh_hz, display.max_supported_refresh_hz
                    ),
                );
            });
        });
    }
    Some(())
}

fn power_and_network(report: &AuditReport, locale: Locale, ui: &mut Ui) -> Option<()> {
    let power = report.snapshot.power.data.as_ref();
    let network = report.snapshot.network_reliability.data.as_ref();
    if power.is_none() && network.is_none() {
        return None;
    }
    if let Some(power) = power {
        let mut stats = vec![Stat::new(
            locale.t(Msg::FoPlan),
            &power.active_scheme_name,
            match power.on_ac_power {
                Some(true) => locale.t(Msg::FoOnAc),
                Some(false) => locale.t(Msg::FoOnBattery),
                None => locale.t(Msg::NotAvailable),
            },
            theme::CYAN,
        )];
        if power.battery_present {
            let number = |value: Option<u32>| value.map_or("?".to_string(), |v| v.to_string());
            let full = number(power.full_charged_capacity_mwh);
            let design = number(power.designed_capacity_mwh);
            // Many batteries do not report how often they were charged.
            let capacity = match power.cycle_count {
                Some(cycles) => locale.f(Msg::FoBatterySub, &[&full, &design, &cycles]),
                None => locale.f(Msg::FoBatteryCapacity, &[&full, &design]),
            };
            stats.push(Stat::new(
                locale.t(Msg::MetricBatteryHealth),
                or_na(power.health_pct, locale, |h| format!("{h:.1}%")),
                capacity,
                warn_if(power.health_pct.is_some_and(|h| h < 75.0), theme::AMBER),
            ));
            let draw = match power.discharge_rate_mw {
                Some(mw) => format!("{:.1} W", f64::from(mw) / 1000.0),
                None if power.is_charging => locale.t(Msg::FoCharging).to_string(),
                None => locale.t(Msg::FoIdleAc).to_string(),
            };
            let charge = power
                .battery_percent
                .map_or("?".to_string(), |p| p.to_string());
            stats.push(Stat::new(
                locale.t(Msg::FoDraw),
                draw,
                locale.f(Msg::FoCharge, &[&charge]),
                theme::CYAN,
            ));
        }
        stats.push(Stat::new(
            locale.t(Msg::FoStandby),
            locale.f(Msg::FoStandbyValue, &[&power.modern_standby_exits_7d]),
            locale.f(Msg::FoStandbySub, &[&power.modern_standby_entries_7d]),
            theme::CYAN,
        ));
        theme::stat_row(ui, &stats);
    }

    if let Some(network) = network {
        theme::section(ui, locale.t(Msg::FoNics), |ui| {
            ui.horizontal_wrapped(|ui| {
                let sockets = locale.f(Msg::FoTcp, &[&network.active_tcp_connections]);
                theme::pill_badge(ui, &sockets, theme::CYAN);
                if let Some(rate) = network.network_bytes_per_sec {
                    let text = locale.f(Msg::FoThroughput, &[&human_bytes(rate as u64)]);
                    theme::pill_badge(ui, &text, theme::CYAN);
                }
            });
            ui.add_space(6.0);
            let headers = [
                locale.t(Msg::ColName),
                locale.t(Msg::ColType),
                locale.t(Msg::FoColLink),
                locale.t(Msg::FoColErrors),
                locale.t(Msg::FoColDiscards),
            ];
            let adapters = &network.adapters;
            list(ui, "nics", locale, &headers, adapters, |ui, nic| {
                ui.label(RichText::new(&nic.alias).strong())
                    .on_hover_text(&nic.description);
                ui.label(if nic.is_wireless { "Wi-Fi" } else { "Ethernet" });
                theme::mono(ui, format!("{} Mbps", nic.link_speed_mbps));
                theme::mono(ui, format!("{} / {}", nic.in_errors, nic.out_errors));
                theme::mono(ui, format!("{} / {}", nic.in_discards, nic.out_discards));
            });
        });
        theme::section(ui, locale.t(Msg::FoReliability), |ui| {
            ui.horizontal_wrapped(|ui| {
                let errors = network.disk_error_events_14d;
                theme::pill_badge(
                    ui,
                    &locale.f(Msg::FoDiskErrors, &[&errors]),
                    warn_if(errors > 0, theme::CORAL),
                );
                if let Some(bytes) = network.wsl_memory_bytes {
                    let text = locale.f(Msg::FoWsl, &[&human_bytes(bytes)]);
                    theme::pill_badge(ui, &text, theme::CYAN);
                }
                if let Some(cpu) = network.defender_cpu_pct {
                    let text = format!("Microsoft Defender: CPU {cpu:.1}%");
                    theme::pill_badge(ui, &text, theme::MUTED_DARK);
                }
            });
            ui.add_space(6.0);
            let headers = [
                locale.t(Msg::ColName),
                locale.t(Msg::FoColCrashes),
                locale.t(Msg::FoColHangs),
            ];
            let apps = &network.app_reliability_clusters;
            list(ui, "reliability", locale, &headers, apps, |ui, app| {
                ui.label(RichText::new(&app.app_name).strong());
                theme::mono(ui, app.crash_count_14d.to_string());
                theme::mono(ui, app.hang_count_14d.to_string());
            });
        });
    }
    Some(())
}

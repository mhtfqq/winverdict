use crate::state::{ProcessSortKey, WinVerdictApp};
use crate::theme;
use egui::{RichText, Ui};
use egui_plot::{Legend, Line, Plot, PlotPoints};
use winverdict_core::human_bytes;

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.heading("Live Telemetry Monitor (1 Hz)");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            theme::pill_badge(
                ui,
                &format!("{} / 60s buffered", app.live_ticks.len()),
                theme::CYAN,
            );
        });
    });
    ui.label(
        RichText::new("Powered by locale-invariant PDH English counters. Sampling pauses automatically when you switch away from this tab.")
            .size(11.5)
            .color(theme::muted_color(ui)),
    );
    ui.add_space(8.0);

    // Live KPI Strip
    if let Some(last) = app.live_ticks.back() {
        ui.horizontal_wrapped(|ui| {
            theme::stat_card(
                ui,
                "CPU Utilization",
                &format!("{:.1}%", last.cpu_util_pct),
                &format!("Freq: {:.0}% of max", last.cpu_freq_pct),
                if last.cpu_util_pct > 80.0 {
                    theme::AMBER
                } else {
                    theme::CYAN
                },
            );
            theme::stat_card(
                ui,
                "Memory Load",
                &format!("{:.0}%", last.memory_load_pct),
                &format!("Hard Faults: {:.1}/s", last.hard_page_faults_per_sec),
                if last.hard_page_faults_per_sec > 25.0 {
                    theme::CORAL
                } else {
                    theme::EMERALD
                },
            );
            theme::stat_card(
                ui,
                "Disk Read Latency",
                &format!("{:.2} ms", last.disk_read_latency_ms),
                &format!("Write: {:.2} ms", last.disk_write_latency_ms),
                if last.disk_read_latency_ms > 15.0 || last.disk_write_latency_ms > 15.0 {
                    theme::AMBER
                } else {
                    theme::EMERALD
                },
            );
            theme::stat_card(
                ui,
                "Disk Queue Depth",
                &format!("{:.2}", last.disk_queue_length),
                "PhysicalDisk(_Total)",
                if last.disk_queue_length > 2.0 {
                    theme::CORAL
                } else {
                    theme::INDIGO
                },
            );
            let dpc_isr = last.dpc_time_pct + last.interrupt_time_pct;
            theme::stat_card(
                ui,
                "Kernel DPC + ISR",
                &format!("{dpc_isr:.2}%"),
                &format!(
                    "DPC {:.1}% / ISR {:.1}%",
                    last.dpc_time_pct, last.interrupt_time_pct
                ),
                if dpc_isr > 5.0 {
                    theme::CORAL
                } else {
                    theme::EMERALD
                },
            );
        });
    } else {
        theme::card_frame(ui).show(ui, |ui| {
            ui.label("Warming up PDH live counters (first sample arrives in ~1 second)...");
        });
    }

    ui.add_space(10.0);

    // Real-time Rolling Plots
    let cpu_pts: PlotPoints<'_> = app
        .live_ticks
        .iter()
        .map(|t| [t.timestamp_secs, t.cpu_util_pct])
        .collect();
    let freq_pts: PlotPoints<'_> = app
        .live_ticks
        .iter()
        .map(|t| [t.timestamp_secs, t.cpu_freq_pct])
        .collect();
    let fault_pts: PlotPoints<'_> = app
        .live_ticks
        .iter()
        .map(|t| [t.timestamp_secs, t.hard_page_faults_per_sec])
        .collect();
    let read_lat_pts: PlotPoints<'_> = app
        .live_ticks
        .iter()
        .map(|t| [t.timestamp_secs, t.disk_read_latency_ms])
        .collect();
    let write_lat_pts: PlotPoints<'_> = app
        .live_ticks
        .iter()
        .map(|t| [t.timestamp_secs, t.disk_write_latency_ms])
        .collect();
    let dpc_pts: PlotPoints<'_> = app
        .live_ticks
        .iter()
        .map(|t| [t.timestamp_secs, t.dpc_time_pct])
        .collect();
    let isr_pts: PlotPoints<'_> = app
        .live_ticks
        .iter()
        .map(|t| [t.timestamp_secs, t.interrupt_time_pct])
        .collect();

    ui.columns(2, |cols| {
        theme::card_frame(&cols[0]).show(&mut cols[0], |ui| {
            ui.label(RichText::new("CPU Utilization & Frequency (%)").strong());
            Plot::new("plot_cpu_live")
                .height(145.0)
                .legend(Legend::default())
                .include_y(0.0)
                .include_y(100.0)
                .allow_zoom(false)
                .allow_drag(false)
                .show(ui, |plot_ui| {
                    plot_ui.line(
                        Line::new("CPU Utilization %", cpu_pts)
                            .color(theme::CYAN)
                            .width(2.0),
                    );
                    plot_ui.line(
                        Line::new("% of Max Frequency", freq_pts)
                            .color(theme::EMERALD)
                            .width(1.6),
                    );
                });
        });

        theme::card_frame(&cols[1]).show(&mut cols[1], |ui| {
            ui.label(RichText::new("Kernel DPC & Interrupt Latency Overhead (%)").strong());
            Plot::new("plot_dpc_live")
                .height(145.0)
                .legend(Legend::default())
                .include_y(0.0)
                .include_y(10.0)
                .allow_zoom(false)
                .allow_drag(false)
                .show(ui, |plot_ui| {
                    plot_ui.line(
                        Line::new("% DPC Time", dpc_pts)
                            .color(theme::CORAL)
                            .width(2.0),
                    );
                    plot_ui.line(
                        Line::new("% Interrupt Time", isr_pts)
                            .color(theme::AMBER)
                            .width(1.8),
                    );
                });
        });
    });

    ui.add_space(8.0);

    ui.columns(2, |cols| {
        theme::card_frame(&cols[0]).show(&mut cols[0], |ui| {
            ui.label(RichText::new("Hard Page Faults (Page Reads/sec)").strong());
            Plot::new("plot_faults_live")
                .height(140.0)
                .legend(Legend::default())
                .include_y(0.0)
                .include_y(10.0)
                .allow_zoom(false)
                .allow_drag(false)
                .show(ui, |plot_ui| {
                    plot_ui.line(
                        Line::new("Page Reads/sec", fault_pts)
                            .color(theme::AMBER)
                            .width(2.0),
                    );
                });
        });

        theme::card_frame(&cols[1]).show(&mut cols[1], |ui| {
            ui.label(RichText::new("Physical Disk Latency (ms)").strong());
            Plot::new("plot_disk_live")
                .height(140.0)
                .legend(Legend::default())
                .include_y(0.0)
                .include_y(10.0)
                .allow_zoom(false)
                .allow_drag(false)
                .show(ui, |plot_ui| {
                    plot_ui.line(
                        Line::new("Read ms", read_lat_pts)
                            .color(theme::INDIGO)
                            .width(2.0),
                    );
                    plot_ui.line(
                        Line::new("Write ms", write_lat_pts)
                            .color(theme::CORAL)
                            .width(2.0),
                    );
                });
        });
    });

    ui.add_space(12.0);

    // Top Processes Snapshot Table from Latest Audit
    theme::card_frame(ui).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Process Profiler Snapshot (Top 25)")
                    .size(14.5)
                    .strong(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                for (key, lbl) in [
                    (ProcessSortKey::Handles, "Handles"),
                    (ProcessSortKey::DiskIo, "Disk I/O"),
                    (ProcessSortKey::PrivateRam, "Private RAM"),
                    (ProcessSortKey::Cpu, "CPU %"),
                ] {
                    if ui.selectable_label(app.process_sort == key, lbl).clicked() {
                        app.process_sort = key;
                    }
                }
                ui.label(RichText::new("Sort by:").color(theme::muted_color(ui)));
            });
        });
        ui.add_space(6.0);

        let Some(procs) = app
            .report
            .as_ref()
            .and_then(|r| r.snapshot.process.data.as_ref())
        else {
            ui.label(
                RichText::new(
                    "Run a scan to populate per-process CPU, RAM, I/O, and EcoQoS metrics.",
                )
                .color(theme::muted_color(ui)),
            );
            return;
        };

        let mut list = procs.processes.clone();
        match app.process_sort {
            ProcessSortKey::Cpu => list.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct)),
            ProcessSortKey::PrivateRam => list.sort_by_key(|a| std::cmp::Reverse(a.private_bytes)),
            ProcessSortKey::DiskIo => list.sort_by(|a, b| {
                (b.io_read_bytes_per_sec + b.io_write_bytes_per_sec)
                    .total_cmp(&(a.io_read_bytes_per_sec + a.io_write_bytes_per_sec))
            }),
            ProcessSortKey::Handles => list.sort_by_key(|a| std::cmp::Reverse(a.handle_count)),
        }

        egui::Grid::new("process_table_grid")
            .num_columns(7)
            .striped(true)
            .spacing([14.0, 5.0])
            .show(ui, |ui| {
                for hdr in [
                    "PID",
                    "Process",
                    "CPU %",
                    "Private RAM",
                    "I/O (R+W)",
                    "Handles",
                    "EcoQoS",
                ] {
                    ui.label(RichText::new(hdr).strong().color(theme::muted_color(ui)));
                }
                ui.end_row();

                for p in list.iter().take(25) {
                    ui.label(RichText::new(format!("{}", p.pid)).monospace());
                    ui.label(RichText::new(&p.name).strong());
                    ui.label(
                        RichText::new(format!("{:.1}%", p.cpu_pct))
                            .monospace()
                            .color(if p.cpu_pct >= 12.0 {
                                theme::AMBER
                            } else {
                                ui.visuals().text_color()
                            }),
                    );
                    ui.label(RichText::new(human_bytes(p.private_bytes)).monospace());
                    let io_tot = (p.io_read_bytes_per_sec + p.io_write_bytes_per_sec) as u64;
                    ui.label(RichText::new(format!("{}/s", human_bytes(io_tot))).monospace());
                    ui.label(RichText::new(format!("{}", p.handle_count)).monospace());
                    match p.eco_qos_enabled {
                        Some(true) => theme::pill_badge(ui, "EcoQoS", theme::EMERALD),
                        Some(false) => {
                            ui.label(
                                RichText::new("Normal")
                                    .size(11.5)
                                    .color(theme::muted_color(ui)),
                            );
                        }
                        None => {
                            ui.label(RichText::new("—").color(theme::muted_color(ui)));
                        }
                    }
                    ui.end_row();
                }
            });
    });
}

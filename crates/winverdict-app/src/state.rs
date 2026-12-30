use crate::{APP_VERSION, theme, views};
use crossbeam_channel::{Receiver, bounded};
use std::collections::VecDeque;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use winverdict_collectors::{LiveTick, collect_snapshot, is_elevated, relaunch_as_admin};
use winverdict_core::{
    AuditReport, CollectionContext, Domain, ScanProgressEvent, Severity, SnapshotDiff,
};
use winverdict_engine::{compare_reports, evaluate_snapshot};
use winverdict_remediate::{
    DryRunPreview, UndoJournal, default_journal_path, recommended_wsl_memory_gb,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTab {
    Overview,
    Findings,
    LiveMonitor,
    Forensics,
    SafeRemediate,
    CompareExport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForensicsSubTab {
    BootPersistence,
    StorageHygiene,
    MemoryHardware,
    KernelGpuDisplay,
    PowerNetworkRel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSortKey {
    Cpu,
    PrivateRam,
    DiskIo,
    Handles,
}

pub struct WinVerdictApp {
    pub dark_mode: bool,
    pub elevated: bool,
    pub active_tab: AppTab,
    pub forensics_tab: ForensicsSubTab,

    // Active Audit Report & Scan Worker
    pub report: Option<AuditReport>,
    pub scanning: bool,
    pub scan_progress: f32,
    pub scan_status: String,
    pub scan_cancel: Option<Arc<AtomicBool>>,
    pub scan_rx: Option<Receiver<ScanProgressEvent>>,

    // Findings Explorer Filters
    pub filter_domain: Option<Domain>,
    pub filter_severity: Option<Severity>,
    pub search_query: String,

    // Live Monitor (1 Hz rolling telemetry active only on LiveMonitor tab)
    pub live_ticks: VecDeque<LiveTick>,
    pub live_stop: Option<Arc<AtomicBool>>,
    pub live_rx: Option<Receiver<LiveTick>>,
    pub process_sort: ProcessSortKey,

    // Compare & Export State
    pub baseline_report: Option<(String, AuditReport)>,
    pub target_report: Option<(String, AuditReport)>,
    pub snapshot_diff: Option<SnapshotDiff>,
    pub anonymize_export: bool,

    // Safe Remediator State (v0.3)
    pub undo_journal: UndoJournal,
    pub pending_preview: Option<DryRunPreview>,
    pub pending_recycle_est: Option<(u64, u64)>,
    pub wsl_memory_gb: u32,
    pub wsl_auto_reclaim: String,

    // Non-intrusive notification bar (message, is_error)
    pub toast: Option<(String, bool)>,
}

impl WinVerdictApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let dark_mode = true;
        theme::apply_theme(&cc.egui_ctx, dark_mode);

        let mut app = Self {
            dark_mode,
            elevated: is_elevated(),
            active_tab: AppTab::Overview,
            forensics_tab: ForensicsSubTab::BootPersistence,
            report: None,
            scanning: false,
            scan_progress: 0.0,
            scan_status: "Ready".to_string(),
            scan_cancel: None,
            scan_rx: None,
            filter_domain: None,
            filter_severity: None,
            search_query: String::new(),
            live_ticks: VecDeque::with_capacity(65),
            live_stop: None,
            live_rx: None,
            process_sort: ProcessSortKey::Cpu,
            baseline_report: None,
            target_report: None,
            snapshot_diff: None,
            anonymize_export: true,
            undo_journal: UndoJournal::load_or_new(default_journal_path()),
            pending_preview: None,
            pending_recycle_est: None,
            wsl_memory_gb: 8,
            wsl_auto_reclaim: "gradual".to_string(),
            toast: None,
        };

        // Run an initial fast, read-only Quick Scan so the dashboard populates right away.
        app.start_scan(true, cc.egui_ctx.clone());
        app
    }

    pub fn set_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        self.toast = Some((msg.into(), is_error));
    }

    pub fn start_scan(&mut self, quick_mode: bool, egui_ctx: egui::Context) {
        if self.scanning {
            return;
        }

        let ctx = CollectionContext::new(self.elevated, quick_mode);
        let cancel = ctx.cancel.clone();
        let (tx, rx) = bounded::<ScanProgressEvent>(32);

        self.scanning = true;
        self.scan_progress = 0.02;
        self.scan_status = if quick_mode {
            "Starting Quick Audit...".to_string()
        } else {
            "Starting Full Deep Audit (4s profiler)...".to_string()
        };
        self.scan_cancel = Some(cancel);
        self.scan_rx = Some(rx);

        std::thread::Builder::new()
            .name("winverdict-scan".to_string())
            .spawn(move || {
                let maybe_snap = collect_snapshot(&ctx, |ev| {
                    let _ = tx.send(ev);
                    egui_ctx.request_repaint();
                });

                if ctx.is_cancelled() {
                    let _ = tx.send(ScanProgressEvent::Cancelled);
                    egui_ctx.request_repaint();
                    return;
                }

                match maybe_snap {
                    Some(snapshot) => {
                        let _ = tx.send(ScanProgressEvent::EvaluatingRules);
                        egui_ctx.request_repaint();
                        let report = evaluate_snapshot(snapshot, APP_VERSION);
                        let _ = tx.send(ScanProgressEvent::Completed(Box::new(report)));
                        egui_ctx.request_repaint();
                    }
                    None => {
                        let _ = tx.send(ScanProgressEvent::Cancelled);
                        egui_ctx.request_repaint();
                    }
                }
            })
            .ok();
    }

    pub fn cancel_scan(&mut self) {
        if let Some(flag) = &self.scan_cancel {
            flag.store(true, Ordering::Relaxed);
            self.scan_status = "Cancelling scan...".to_string();
        }
    }

    pub fn recompute_diff(&mut self) {
        self.snapshot_diff = match (&self.baseline_report, &self.target_report) {
            (Some((_, b)), Some((_, t))) => Some(compare_reports(b, t)),
            _ => None,
        };
    }

    fn sync_live_monitor(&mut self, egui_ctx: &egui::Context) {
        let should_run = self.active_tab == AppTab::LiveMonitor;
        if should_run && self.live_rx.is_none() {
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = stop.clone();
            let ctx_bg = egui_ctx.clone();
            let (tx, rx) = bounded::<LiveTick>(16);

            self.live_stop = Some(stop);
            self.live_rx = Some(rx);

            #[cfg(windows)]
            let _ = std::thread::Builder::new()
                .name("winverdict-live".to_string())
                .spawn(move || {
                    let mut sampler = winverdict_collectors::LiveSampler::new();
                    while !stop_bg.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_secs(1));
                        if stop_bg.load(Ordering::Relaxed) {
                            break;
                        }
                        let tick = sampler.sample();
                        if tx.send(tick).is_err() {
                            break;
                        }
                        ctx_bg.request_repaint();
                    }
                });
        } else if !should_run && self.live_rx.is_some() {
            if let Some(stop) = self.live_stop.take() {
                stop.store(true, Ordering::Relaxed);
            }
            self.live_rx = None;
        }
    }

    fn poll_channels(&mut self) {
        if let Some(rx) = &self.scan_rx {
            let mut finished = false;
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    ScanProgressEvent::Started { quick_mode, .. } => {
                        self.scan_progress = 0.05;
                        self.scan_status = if quick_mode {
                            "Running Quick Scan...".to_string()
                        } else {
                            "Running Full Scan...".to_string()
                        };
                    }
                    ScanProgressEvent::DomainStarted {
                        domain,
                        step_index,
                        total_steps,
                    } => {
                        self.scan_progress =
                            ((step_index - 1) as f32 / total_steps as f32).max(0.08);
                        self.scan_status = format!(
                            "[{step_index}/{total_steps}] Probing {}...",
                            domain.short_name()
                        );
                    }
                    ScanProgressEvent::DomainFinished {
                        domain,
                        step_index,
                        total_steps,
                        duration_ms,
                    } => {
                        self.scan_progress = (step_index as f32 / total_steps as f32) * 0.92;
                        self.scan_status = format!(
                            "[{step_index}/{total_steps}] {} done ({duration_ms} ms)",
                            domain.short_name()
                        );
                    }
                    ScanProgressEvent::EvaluatingRules => {
                        self.scan_progress = 0.96;
                        self.scan_status =
                            "Evaluating diagnostic rules & health score...".to_string();
                    }
                    ScanProgressEvent::Completed(report) => {
                        if let Some(mem) = &report.snapshot.memory.data {
                            self.wsl_memory_gb =
                                recommended_wsl_memory_gb(mem.total_physical_bytes);
                        }
                        self.report = Some(*report);
                        self.scan_progress = 1.0;
                        self.scan_status = "Audit complete".to_string();
                        finished = true;
                    }
                    ScanProgressEvent::Cancelled => {
                        self.scan_status = "Scan cancelled".to_string();
                        finished = true;
                    }
                    ScanProgressEvent::Error(e) => {
                        self.scan_status = format!("Scan error: {e}");
                        self.toast = Some((e, true));
                        finished = true;
                    }
                }
            }
            if finished {
                self.scanning = false;
                self.scan_cancel = None;
                self.scan_rx = None;
            }
        }

        if let Some(rx) = &self.live_rx {
            while let Ok(tick) = rx.try_recv() {
                if self.live_ticks.len() >= 60 {
                    self.live_ticks.pop_front();
                }
                self.live_ticks.push_back(tick);
            }
        }
    }
}

impl Drop for WinVerdictApp {
    fn drop(&mut self) {
        if let Some(stop) = &self.live_stop {
            stop.store(true, Ordering::Relaxed);
        }
        if let Some(cancel) = &self.scan_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
    }
}

impl eframe::App for WinVerdictApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_channels();
        self.sync_live_monitor(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // Top Command Toolbar
        egui::Panel::top("top_bar")
            .exact_size(52.0)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new("WinVerdict")
                            .size(18.0)
                            .strong()
                            .color(theme::CYAN),
                    );
                    ui.label(
                        egui::RichText::new(format!("v{APP_VERSION}"))
                            .size(11.5)
                            .color(theme::muted_color(ui)),
                    );

                    ui.separator();

                    // Privilege Mode Badge & Optional UAC Relaunch
                    if self.elevated {
                        theme::pill_badge(ui, "Admin Mode", theme::EMERALD);
                    } else {
                        theme::pill_badge(ui, "Standard Mode", theme::INDIGO);
                        if ui
                            .button("Relaunch as Admin")
                            .on_hover_text("Optional: unlocks raw NVMe SMART/thermal IOCTLs and protected process telemetry.")
                            .clicked()
                        {
                            match relaunch_as_admin() {
                                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                                Err(err) => self.set_toast(err, true),
                            }
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(6.0);

                        let theme_label = if self.dark_mode { "Light" } else { "Dark" };
                        if ui.button(theme_label).clicked() {
                            self.dark_mode = !self.dark_mode;
                            theme::apply_theme(&ctx, self.dark_mode);
                        }

                        if self.scanning {
                            if ui.button("Cancel").clicked() {
                                self.cancel_scan();
                            }
                            ui.add(
                                egui::ProgressBar::new(self.scan_progress)
                                    .desired_width(150.0)
                                    .animate(true),
                            );
                            ui.label(
                                egui::RichText::new(&self.scan_status)
                                    .size(11.5)
                                    .color(theme::muted_color(ui)),
                            );
                        } else {
                            if ui
                                .button("Full Scan")
                                .on_hover_text("4-second live process/I/O sample + deep developer cache hygiene scan.")
                                .clicked()
                            {
                                self.start_scan(false, ctx.clone());
                            }
                            if ui
                                .button("Quick Scan")
                                .on_hover_text("Fast read-only audit across all v0.1 Core domains.")
                                .clicked()
                            {
                                self.start_scan(true, ctx.clone());
                            }
                        }
                    });
                });
            });

        // Optional Toast Banner
        if let Some((msg, is_err)) = self.toast.clone() {
            egui::Panel::bottom("toast_bar").show(ui, |ui| {
                ui.horizontal(|ui| {
                    let col = if is_err { theme::CORAL } else { theme::EMERALD };
                    ui.label(egui::RichText::new(msg).color(col).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Dismiss").clicked() {
                            self.toast = None;
                        }
                    });
                });
            });
        }

        // Left Navigation Rail
        egui::Panel::left("nav_rail")
            .resizable(false)
            .exact_size(188.0)
            .show(ui, |ui| {
                ui.add_space(10.0);
                let nav_items = [
                    (AppTab::Overview, "Overview Dashboard"),
                    (AppTab::Findings, "Findings Explorer"),
                    (AppTab::LiveMonitor, "Live Monitor"),
                    (AppTab::Forensics, "System Forensics"),
                    (AppTab::SafeRemediate, "Safe Remediator"),
                    (AppTab::CompareExport, "Compare & Export"),
                ];
                for (tab, label) in nav_items {
                    let selected = self.active_tab == tab;
                    let text = if selected {
                        egui::RichText::new(label).strong().color(theme::CYAN)
                    } else {
                        egui::RichText::new(label)
                    };
                    if ui
                        .add_sized([168.0, 34.0], egui::Button::selectable(selected, text))
                        .clicked()
                    {
                        self.active_tab = tab;
                    }
                    ui.add_space(4.0);
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new("Read-Only Audit • Opt-In Safe Fixes")
                            .size(10.5)
                            .color(theme::muted_color(ui)),
                    );
                    if let Some(rep) = &self.report {
                        ui.label(
                            egui::RichText::new(format!(
                                "Last scan: {}",
                                rep.captured_at.format("%H:%M:%S UTC")
                            ))
                            .size(11.0)
                            .color(theme::muted_color(ui)),
                        );
                    }
                });
            });

        // Main Workspace Content
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_space(4.0);
                    match self.active_tab {
                        AppTab::Overview => views::overview::show(self, ui),
                        AppTab::Findings => views::findings::show(self, ui),
                        AppTab::LiveMonitor => views::live_monitor::show(self, ui),
                        AppTab::Forensics => views::forensics::show(self, ui),
                        AppTab::SafeRemediate => views::remediate::show(self, ui),
                        AppTab::CompareExport => views::compare::show(self, ui),
                    }
                    ui.add_space(16.0);
                });
        });
    }
}

use crate::alerts::{self, Alert, AlertMonitor, Reading};
use crate::fixes::{DEFAULT_WSL_RECLAIM, FixOutcome, FixRequest, FixTask};
use crate::settings::Settings;
use crate::storage::StorageAnalyzer;
use crate::{APP_VERSION, fonts, theme, views};
use crossbeam_channel::{Receiver, Sender, bounded, unbounded};
use egui::{RichText, ViewportCommand};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
#[cfg(windows)]
use winverdict_collectors::win32::tray::{TrayConfig, TrayEvent, TrayIcon};
use winverdict_collectors::{
    LiveTick, collect_snapshot, fixed_drives, is_elevated, relaunch_as_admin, search::FileSearch,
    windows_dir,
};
use winverdict_core::fsutil::app_data_dir;
use winverdict_core::{
    AuditReport, CollectionContext, Domain, Locale, Msg, ScanProgressEvent, Severity, SnapshotDiff,
};
use winverdict_engine::{HistoryEntry, HistoryStore, compare_reports, evaluate_snapshot};
use winverdict_remediate::{
    DryRunPreview, Remediator, RollbackPayload, SafeActionKind, UndoJournal, default_journal_path,
    recommended_wsl_memory_gb,
};

const LIVE_HISTORY: usize = 60;
const TOAST_DURATION: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTab {
    Overview,
    Findings,
    LiveMonitor,
    Forensics,
    Trends,
    Search,
    Storage,
    SafeRemediate,
    CompareExport,
}

impl AppTab {
    const ALL: [(AppTab, Msg); 9] = [
        (AppTab::Overview, Msg::NavOverview),
        (AppTab::Findings, Msg::NavFindings),
        (AppTab::LiveMonitor, Msg::NavLive),
        (AppTab::Forensics, Msg::NavForensics),
        (AppTab::Trends, Msg::NavTrends),
        (AppTab::Search, Msg::NavSearch),
        (AppTab::Storage, Msg::NavStorage),
        (AppTab::SafeRemediate, Msg::NavRemediate),
        (AppTab::CompareExport, Msg::NavCompare),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForensicsSubTab {
    BootPersistence,
    ShellExtensions,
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

/// Progress of a running scan, localized only when drawn so a language switch applies at once.
#[derive(Debug, Clone, Copy)]
enum ScanStatus {
    Starting,
    Probing(Domain, usize, usize),
    Evaluating,
    Cancelling,
}

struct ScanJob {
    cancel: Arc<AtomicBool>,
    events: Receiver<ScanProgressEvent>,
    progress: f32,
    status: ScanStatus,
}

/// One row of the live process table, independent of the platform collector.
pub struct ProcessRow {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f64,
    pub private_bytes: u64,
    pub io_bytes_per_sec: f64,
    pub handle_count: u32,
}

enum LiveUpdate {
    Tick(LiveTick),
    Processes(Vec<ProcessRow>),
}

struct LiveSession {
    stop: Arc<AtomicBool>,
    updates: Receiver<LiveUpdate>,
}

impl Drop for LiveSession {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

struct FixJob {
    result: Receiver<(FixOutcome, UndoJournal)>,
}

struct Toast {
    text: String,
    is_error: bool,
    shown_at: Instant,
}

/// Background thread behind the tray notifications. Dropping it wakes and ends the thread.
struct AlertWatcher {
    alerts: Receiver<Alert>,
    _stop: Sender<()>,
}

/// A report that was loaded from a file, or the current scan when `name` is `None`.
pub struct ComparedReport {
    pub name: Option<String>,
    pub report: Arc<AuditReport>,
}

pub struct WinVerdictApp {
    pub settings: Settings,
    settings_path: Option<PathBuf>,
    pub elevated: bool,
    pub active_tab: AppTab,
    pub forensics_tab: ForensicsSubTab,
    pub shell_third_party_only: bool,

    pub report: Option<Arc<AuditReport>>,
    scan: Option<ScanJob>,

    pub filter_domain: Option<Domain>,
    pub filter_severity: Option<Severity>,
    pub search_query: String,

    pub live_ticks: VecDeque<LiveTick>,
    pub live_processes: Vec<ProcessRow>,
    live: Option<LiveSession>,
    pub process_sort: ProcessSortKey,

    history_store: Option<HistoryStore>,
    pub history: Vec<HistoryEntry>,
    pub confirm_clear_history: bool,

    pub before: Option<ComparedReport>,
    pub after: Option<ComparedReport>,
    pub snapshot_diff: Option<SnapshotDiff>,
    pub anonymize_export: bool,

    pub search: views::search::SearchState,
    pub storage: StorageAnalyzer,

    pub undo_journal: UndoJournal,
    pub pending_preview: Option<DryRunPreview>,
    fix_job: Option<FixJob>,
    /// Startup states changed since the last scan, which the report does not know about.
    pub startup_changes: BTreeMap<String, bool>,
    pub wsl_memory_gb: u32,
    pub wsl_auto_reclaim: String,

    toast: Option<Toast>,

    #[cfg(windows)]
    tray: Option<(TrayIcon, Receiver<TrayEvent>)>,
    alerts: Option<AlertWatcher>,
    window_hidden: bool,
    quitting: bool,
}

impl WinVerdictApp {
    pub fn new(cc: &eframe::CreationContext<'_>, settings_path: Option<PathBuf>) -> Self {
        let settings = settings_path
            .as_deref()
            .map(Settings::load)
            .unwrap_or_default();
        let mut app = Self::create(
            &cc.egui_ctx,
            settings,
            settings_path,
            HistoryStore::in_app_data(),
            UndoJournal::load_or_new(default_journal_path()),
        );
        app.sync_tray(&cc.egui_ctx);
        // An initial read-only Quick Scan populates the dashboard right away.
        app.start_scan(true, &cc.egui_ctx);
        app
    }

    /// The app without its background work.
    pub fn create(
        ctx: &egui::Context,
        settings: Settings,
        settings_path: Option<PathBuf>,
        history_store: Option<HistoryStore>,
        undo_journal: UndoJournal,
    ) -> Self {
        ctx.set_fonts(fonts::definitions(&windows_dir().join("Fonts")));
        theme::apply_theme(ctx, settings.dark_mode);

        let history = history_store
            .as_ref()
            .map(HistoryStore::load)
            .unwrap_or_default();

        Self {
            settings,
            settings_path,
            elevated: is_elevated(),
            active_tab: AppTab::Overview,
            forensics_tab: ForensicsSubTab::BootPersistence,
            shell_third_party_only: true,
            report: None,
            scan: None,
            filter_domain: None,
            filter_severity: None,
            search_query: String::new(),
            live_ticks: VecDeque::with_capacity(LIVE_HISTORY),
            live_processes: Vec::new(),
            live: None,
            process_sort: ProcessSortKey::Cpu,
            history_store,
            history,
            confirm_clear_history: false,
            before: None,
            after: None,
            snapshot_diff: None,
            anonymize_export: true,
            search: Default::default(),
            storage: StorageAnalyzer::default(),
            undo_journal,
            pending_preview: None,
            fix_job: None,
            startup_changes: BTreeMap::new(),
            wsl_memory_gb: 8,
            wsl_auto_reclaim: DEFAULT_WSL_RECLAIM.to_string(),
            toast: None,
            #[cfg(windows)]
            tray: None,
            alerts: None,
            window_hidden: false,
            quitting: false,
        }
    }

    pub fn locale(&self) -> Locale {
        self.settings.language
    }

    pub fn set_toast(&mut self, text: impl Into<String>, is_error: bool) {
        self.toast = Some(Toast {
            text: text.into(),
            is_error,
            shown_at: Instant::now(),
        });
    }

    pub fn is_scanning(&self) -> bool {
        self.scan.is_some()
    }

    pub fn scan_status_text(&self) -> String {
        let locale = self.locale();
        match self.scan.as_ref().map(|scan| scan.status) {
            None => String::new(),
            Some(ScanStatus::Starting) => locale.t(Msg::ScanStarting).to_string(),
            Some(ScanStatus::Probing(domain, step, total)) => locale.f(
                Msg::ScanProbing,
                &[&step, &total, &locale.domain_short(domain)],
            ),
            Some(ScanStatus::Evaluating) => locale.t(Msg::ScanEvaluating).to_string(),
            Some(ScanStatus::Cancelling) => locale.t(Msg::ScanCancelling).to_string(),
        }
    }

    pub fn start_scan(&mut self, quick_mode: bool, egui_ctx: &egui::Context) {
        if self.scan.is_some() {
            return;
        }
        let ctx = CollectionContext::new(self.elevated, quick_mode);
        let cancel = ctx.cancel.clone();
        let (tx, events) = unbounded();
        let egui_ctx = egui_ctx.clone();

        let spawned = std::thread::Builder::new()
            .name("winverdict-scan".to_string())
            .spawn(move || {
                let send = |event| {
                    let _ = tx.send(event);
                    egui_ctx.request_repaint();
                };
                match collect_snapshot(&ctx, send).filter(|_| !ctx.is_cancelled()) {
                    Some(snapshot) => {
                        send(ScanProgressEvent::EvaluatingRules);
                        let report = evaluate_snapshot(snapshot, APP_VERSION);
                        send(ScanProgressEvent::Completed(Box::new(report)));
                    }
                    None => send(ScanProgressEvent::Cancelled),
                }
            });
        match spawned {
            Ok(_) => {
                self.scan = Some(ScanJob {
                    cancel,
                    events,
                    progress: 0.02,
                    status: ScanStatus::Starting,
                });
            }
            Err(err) => self.set_toast(self.locale().f(Msg::ScanFailed, &[&err]), true),
        }
    }

    fn cancel_scan(&mut self) {
        if let Some(scan) = &mut self.scan {
            scan.cancel.store(true, Ordering::Relaxed);
            scan.status = ScanStatus::Cancelling;
        }
    }

    fn poll_scan(&mut self) {
        let Some(scan) = &mut self.scan else { return };
        let mut outcome = None;
        loop {
            match scan.events.try_recv() {
                Ok(ScanProgressEvent::DomainStarted {
                    domain,
                    step_index,
                    total_steps,
                }) => {
                    scan.progress = ((step_index - 1) as f32 / total_steps as f32).max(0.02);
                    if !matches!(scan.status, ScanStatus::Cancelling) {
                        scan.status = ScanStatus::Probing(domain, step_index, total_steps);
                    }
                }
                Ok(ScanProgressEvent::EvaluatingRules) => {
                    scan.progress = 0.97;
                    scan.status = ScanStatus::Evaluating;
                }
                Ok(
                    ScanProgressEvent::Started { .. } | ScanProgressEvent::DomainFinished { .. },
                ) => {}
                Ok(ScanProgressEvent::Completed(report)) => outcome = Some(Ok(Some(report))),
                Ok(ScanProgressEvent::Cancelled) => outcome = Some(Ok(None)),
                Ok(ScanProgressEvent::Error(err)) => outcome = Some(Err(err)),
                Err(crossbeam_channel::TryRecvError::Empty) => break,
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    // The worker always reports a result first, unless it died.
                    outcome.get_or_insert_with(|| Err("scan thread ended".to_string()));
                    break;
                }
            }
        }
        let Some(outcome) = outcome else { return };
        self.scan = None;
        match outcome {
            Ok(Some(report)) => self.accept_report(*report),
            Ok(None) => {}
            Err(err) => self.set_toast(self.locale().f(Msg::ScanFailed, &[&err]), true),
        }
    }

    fn accept_report(&mut self, report: AuditReport) {
        if let Some(memory) = &report.snapshot.memory.data {
            self.wsl_memory_gb = recommended_wsl_memory_gb(memory.total_physical_bytes);
        }
        self.record_history(&report);
        self.startup_changes.clear();
        self.report = Some(Arc::new(report));
    }

    fn record_history(&mut self, report: &AuditReport) {
        let retention = self.settings.history_retention;
        let Some(store) = self.history_store.as_ref().filter(|_| retention > 0) else {
            return;
        };
        let result = store.record(&HistoryEntry::from_report(report), retention);
        self.history = store.load();
        if let Err(err) = result {
            self.set_toast(self.locale().f(Msg::TrFailed, &[&err]), true);
        }
    }

    pub fn clear_history(&mut self) {
        let Some(store) = &self.history_store else {
            return;
        };
        let result = store.clear();
        self.history = store.load();
        if let Err(err) = result {
            self.set_toast(self.locale().f(Msg::TrFailed, &[&err]), true);
        }
    }

    pub fn recompute_diff(&mut self) {
        self.snapshot_diff = match (&self.before, &self.after) {
            (Some(before), Some(after)) => Some(compare_reports(&before.report, &after.report)),
            _ => None,
        };
    }

    // --- Safe Remediator ---------------------------------------------------------------------

    pub fn is_fixing(&self) -> bool {
        self.fix_job.is_some()
    }

    /// Opens a dry-run preview of `request`.
    pub fn preview_fix(&mut self, request: FixRequest, ctx: &egui::Context) {
        self.active_tab = if views::storage::is_storage_request(&request) {
            AppTab::Storage
        } else {
            AppTab::SafeRemediate
        };
        self.pending_preview = None;
        self.start_fix(FixTask::Preview(request), ctx);
    }

    /// Runs one task at a time, because each one works on a copy of the journal.
    pub fn start_fix(&mut self, task: FixTask, ctx: &egui::Context) {
        if self.fix_job.is_some() {
            return;
        }
        let mut journal = self.undo_journal.clone();
        let (tx, result) = bounded(1);
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("winverdict-fix".to_string())
            .spawn(move || {
                let outcome = task.run(&Remediator::default(), &mut journal);
                let _ = tx.send((outcome, journal));
                ctx.request_repaint();
            });
        match spawned {
            Ok(_) => self.fix_job = Some(FixJob { result }),
            Err(err) => self.set_toast(err.to_string(), true),
        }
    }

    pub fn poll_fix(&mut self) {
        let Some(job) = &self.fix_job else { return };
        let (outcome, journal) = match job.result.try_recv() {
            Ok(done) => done,
            Err(crossbeam_channel::TryRecvError::Empty) => return,
            Err(crossbeam_channel::TryRecvError::Disconnected) => {
                self.fix_job = None;
                return;
            }
        };
        self.fix_job = None;
        self.undo_journal = journal;
        let locale = self.locale();
        let with_hint = |text: &str| format!("{text} {}", locale.t(Msg::ReRescan));
        match outcome {
            FixOutcome::Previewed(Ok(preview)) => self.pending_preview = Some(preview),
            FixOutcome::Executed(Ok(entry)) => {
                self.pending_preview = None;
                if let Some(SafeActionKind::ToggleUserStartup { name, enable }) = &entry.action {
                    self.startup_changes.insert(name.clone(), *enable);
                }
                let detail = entry.localized_detail(locale);
                if let RollbackPayload::RecycledFiles { files } = &entry.rollback_payload {
                    let files: Vec<_> = files.iter().map(|f| f.file.clone()).collect();
                    self.storage.forget(&files);
                    self.set_toast(detail, false);
                } else {
                    self.set_toast(with_hint(&detail), false);
                }
            }
            FixOutcome::RolledBack(Ok(())) => {
                self.pending_preview = None;
                self.startup_changes.clear();
                self.set_toast(with_hint(locale.t(Msg::FixRolledBack)), false);
            }
            FixOutcome::RestorePoint(Ok(sequence)) => {
                self.set_toast(locale.f(Msg::FixRestorePointDone, &[&sequence]), false);
            }
            FixOutcome::Previewed(Err(err))
            | FixOutcome::Executed(Err(err))
            | FixOutcome::RolledBack(Err(err))
            | FixOutcome::RestorePoint(Err(err)) => self.set_toast(err.text(locale), true),
        }
    }

    // --- File Search -------------------------------------------------------------------------

    /// Starts indexing when the tab is opened for the first time, and pauses updates of the
    /// results while nobody sees them.
    fn poll_search(&mut self, ctx: &egui::Context) {
        let minimized = ctx.input(|i| i.viewport().minimized) == Some(true);
        let visible = self.active_tab == AppTab::Search && !self.window_hidden && !minimized;
        if visible && self.search.service.is_none() {
            let cache = app_data_dir().map(|dir| dir.join("search_index"));
            let repaint = ctx.clone();
            match FileSearch::start(fixed_drives(), cache, move || repaint.request_repaint()) {
                Ok(service) => self.search.service = Some(service),
                Err(err) => {
                    self.set_toast(err.to_string(), true);
                    self.active_tab = AppTab::Overview;
                }
            }
        }
        if let Some(service) = &self.search.service {
            service.set_active(visible);
        }
        self.search.poll();
    }

    // --- Storage Analyzer --------------------------------------------------------------------

    /// Accepts finished work, and keeps the lists current while they are visible.
    fn poll_storage(&mut self, ctx: &egui::Context) {
        self.storage.poll();
        self.poll_storage_refresh();
        let minimized = ctx.input(|i| i.viewport().minimized) == Some(true);
        if self.active_tab == AppTab::Storage && !self.window_hidden && !minimized {
            self.storage.auto_refresh(ctx);
        }
    }

    pub fn poll_storage_refresh(&mut self) {
        let Some(refreshed) = self.storage.poll_refresh() else {
            return;
        };
        let is_deletion =
            |p: &DryRunPreview| matches!(p.action, SafeActionKind::RecycleFiles { .. });
        if refreshed.removed.is_some_and(|n| n > 0) && !self.is_fixing() {
            // It may list files that are gone.
            self.pending_preview.take_if(|p| is_deletion(p));
        }
        if refreshed.manual {
            let locale = self.locale();
            match (refreshed.removed, self.storage.report()) {
                (Some(count), _) => self.set_toast(locale.f(Msg::StRefreshed, &[&count]), false),
                (None, Some(report)) => {
                    self.set_toast(locale.f(Msg::StRefreshNoRoot, &[&report.root]), true);
                }
                (None, None) => {}
            }
        }
    }

    // --- Live Monitor ------------------------------------------------------------------------

    /// Samples only while the Live Monitor is actually visible.
    fn sync_live_monitor(&mut self, ctx: &egui::Context) {
        let minimized = ctx.input(|i| i.viewport().minimized) == Some(true);
        let wanted = self.active_tab == AppTab::LiveMonitor && !self.window_hidden && !minimized;
        if !wanted {
            self.live = None;
        } else if self.live.is_none() {
            self.live_ticks.clear();
            self.live_processes.clear();
            self.live = start_live_session(ctx);
        }
        let Some(live) = &self.live else { return };
        while let Ok(update) = live.updates.try_recv() {
            match update {
                LiveUpdate::Tick(tick) => {
                    if self.live_ticks.len() >= LIVE_HISTORY {
                        self.live_ticks.pop_front();
                    }
                    self.live_ticks.push_back(tick);
                }
                LiveUpdate::Processes(rows) => self.live_processes = rows,
            }
        }
    }

    // --- Tray --------------------------------------------------------------------------------

    /// Creates or removes the tray icon and the alert thread according to the settings.
    fn sync_tray(&mut self, ctx: &egui::Context) {
        #[cfg(windows)]
        {
            // Labels are fixed at creation, so a language change also recreates the icon.
            self.tray = None;
            if self.settings.tray_enabled {
                self.tray = create_tray(self.locale(), ctx);
                if self.tray.is_none() {
                    self.settings.tray_enabled = false;
                    self.set_toast(self.locale().t(Msg::TrayFailed), true);
                }
            }
        }
        #[cfg(not(windows))]
        {
            self.settings.tray_enabled = false;
        }
        let wanted = self.settings.tray_enabled && self.settings.tray_notifications;
        if !wanted {
            self.alerts = None;
        } else if self.alerts.is_none() {
            self.alerts = start_alert_watcher(ctx);
        }
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        self.window_hidden = false;
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
        ctx.request_repaint();
    }

    pub fn quit(&mut self, ctx: &egui::Context) {
        self.quitting = true;
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    #[cfg(windows)]
    fn poll_tray(&mut self, ctx: &egui::Context) {
        let Some((_, events)) = &self.tray else {
            return;
        };
        let events: Vec<TrayEvent> = events.try_iter().collect();
        for event in events {
            match event {
                TrayEvent::Open => self.show_window(ctx),
                TrayEvent::Quit => self.quit(ctx),
            }
        }
        if let (Some((tray, _)), Some(watcher)) = (&self.tray, &self.alerts) {
            for alert in watcher.alerts.try_iter() {
                tray.notify(&alert.title(self.locale()), &alert.body(self.locale()));
            }
        }
        if self.quitting || self.window_hidden {
            return;
        }
        let (closing, minimized) = ctx.input(|i| {
            let viewport = i.viewport();
            (viewport.close_requested(), viewport.minimized == Some(true))
        });
        if closing {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
        }
        if closing || minimized {
            self.window_hidden = true;
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }
    }

    #[cfg(not(windows))]
    fn poll_tray(&mut self, _ctx: &egui::Context) {}

    // --- Settings ----------------------------------------------------------------------------

    /// Applies and stores changed settings.
    fn settings_changed(&mut self, previous: &Settings, ctx: &egui::Context) {
        let tray = |s: &Settings| (s.tray_enabled, s.tray_notifications, s.language);
        if tray(previous) != tray(&self.settings) {
            self.sync_tray(ctx);
        }
        if previous.language != self.settings.language {
            ctx.send_viewport_cmd(ViewportCommand::Title(window_title(self.locale())));
        }
        if previous.dark_mode != self.settings.dark_mode {
            theme::apply_theme(ctx, self.settings.dark_mode);
        }
        if let Some(path) = &self.settings_path
            && let Err(err) = self.settings.save(path)
        {
            self.set_toast(self.locale().f(Msg::SetSaveFailed, &[&err]), true);
        }
    }
}

pub fn window_title(locale: Locale) -> String {
    format!("WinVerdict {APP_VERSION} - {}", locale.t(Msg::WindowTitle))
}

#[cfg(windows)]
fn start_live_session(ctx: &egui::Context) -> Option<LiveSession> {
    use winverdict_collectors::{LiveSampler, process::LiveProcessSampler};

    let stop = Arc::new(AtomicBool::new(false));
    let (tx, updates) = bounded(16);
    let (stopped, ctx) = (stop.clone(), ctx.clone());
    std::thread::Builder::new()
        .name("winverdict-live".to_string())
        .spawn(move || {
            let mut counters = LiveSampler::new();
            let mut processes = LiveProcessSampler::new();
            for second in 1u64.. {
                std::thread::sleep(Duration::from_secs(1));
                if stopped.load(Ordering::Relaxed) {
                    return;
                }
                // A full channel means the window is not being drawn; skip instead of blocking.
                let _ = tx.try_send(LiveUpdate::Tick(counters.sample()));
                if second.is_multiple_of(2) {
                    let rows = processes
                        .sample()
                        .into_iter()
                        .map(|p| ProcessRow {
                            pid: p.pid,
                            name: p.name,
                            cpu_pct: p.cpu_pct,
                            private_bytes: p.private_bytes,
                            io_bytes_per_sec: p.io_bytes_per_sec,
                            handle_count: p.handle_count,
                        })
                        .collect();
                    let _ = tx.try_send(LiveUpdate::Processes(rows));
                }
                ctx.request_repaint();
            }
        })
        .ok()?;
    Some(LiveSession { stop, updates })
}

#[cfg(not(windows))]
fn start_live_session(_ctx: &egui::Context) -> Option<LiveSession> {
    None
}

#[cfg(windows)]
fn create_tray(locale: Locale, ctx: &egui::Context) -> Option<(TrayIcon, Receiver<TrayEvent>)> {
    let icon = crate::icon::build_app_icon();
    let (tx, events) = unbounded();
    let ctx = ctx.clone();
    let tray = TrayIcon::new(
        TrayConfig {
            tooltip: "WinVerdict".to_string(),
            open_label: locale.t(Msg::TrayOpen).to_string(),
            quit_label: locale.t(Msg::TrayQuit).to_string(),
            rgba: icon.rgba,
            size: icon.width,
        },
        move |event| {
            let _ = tx.send(event);
            ctx.request_repaint();
        },
    )?;
    Some((tray, events))
}

#[cfg(windows)]
fn start_alert_watcher(ctx: &egui::Context) -> Option<AlertWatcher> {
    let (stop, stopped) = bounded::<()>(0);
    let (tx, alerts) = unbounded();
    let ctx = ctx.clone();
    std::thread::Builder::new()
        .name("winverdict-alerts".to_string())
        .spawn(move || {
            let mut counters = winverdict_collectors::LiveSampler::new();
            let mut monitor = AlertMonitor::default();
            // Times out once per interval until the other end is dropped.
            while stopped.recv_timeout(alerts::CHECK_INTERVAL)
                == Err(crossbeam_channel::RecvTimeoutError::Timeout)
            {
                let tick = counters.sample();
                let reading = Reading {
                    drive_celsius: winverdict_collectors::hottest_drive_celsius(),
                    memory_load_pct: tick.memory_load_pct,
                    page_reads_per_sec: tick.hard_page_faults_per_sec,
                };
                for alert in monitor.update(reading, Instant::now()) {
                    let _ = tx.send(alert);
                    ctx.request_repaint();
                }
            }
        })
        .ok()?;
    Some(AlertWatcher {
        alerts,
        _stop: stop,
    })
}

#[cfg(not(windows))]
fn start_alert_watcher(_ctx: &egui::Context) -> Option<AlertWatcher> {
    None
}

impl Drop for WinVerdictApp {
    fn drop(&mut self) {
        self.cancel_scan();
    }
}

impl eframe::App for WinVerdictApp {
    /// Also runs while the window is hidden in the tray, but only when a thread asks for it.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_scan();
        self.poll_fix();
        self.poll_search(ctx);
        self.poll_storage(ctx);
        self.poll_tray(ctx);
        self.sync_live_monitor(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.show(ui);
    }

    /// Shows through the hairline that fractional display scaling leaves between panels.
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }
}

impl WinVerdictApp {
    pub fn show(&mut self, ui: &mut egui::Ui) {
        let previous = self.settings.clone();

        egui::Panel::top("top_bar")
            .exact_size(50.0)
            .show(ui, |ui| self.toolbar(ui));
        self.toast_bar(ui);
        egui::Panel::left("nav_rail")
            .resizable(false)
            .exact_size(188.0)
            .show(ui, |ui| self.navigation(ui));
        if self.active_tab == AppTab::Storage {
            views::storage::selection_bar(self, ui);
        }
        if self.pending_preview.is_none() {
            views::remediate::forget_seen_preview(ui.ctx());
        }

        egui::CentralPanel::default().show(ui, |ui| {
            // Each tab keeps its own scroll position.
            egui::ScrollArea::vertical()
                .id_salt(self.active_tab as u8)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    // Leaves room for the scroll bar, which floats over the content.
                    ui.set_max_width(ui.available_width() - 10.0);
                    ui.add_space(4.0);
                    match self.active_tab {
                        AppTab::Overview => views::overview::show(self, ui),
                        AppTab::Findings => views::findings::show(self, ui),
                        AppTab::LiveMonitor => views::live_monitor::show(self, ui),
                        AppTab::Forensics => views::forensics::show(self, ui),
                        AppTab::Trends => views::trends::show(self, ui),
                        AppTab::Search => views::search::show(self, ui),
                        AppTab::Storage => views::storage::show(self, ui),
                        AppTab::SafeRemediate => views::remediate::show(self, ui),
                        AppTab::CompareExport => views::compare::show(self, ui),
                    }
                    ui.add_space(16.0);
                });
        });

        if self.settings != previous {
            self.settings_changed(&previous, ui.ctx());
        }
    }

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        let locale = self.locale();
        let ctx = ui.ctx().clone();
        ui.horizontal_centered(|ui| {
            ui.add_space(6.0);
            ui.label(
                RichText::new("WinVerdict")
                    .size(18.0)
                    .strong()
                    .color(theme::ink(ui, theme::CYAN)),
            );
            theme::muted(ui, format!("v{APP_VERSION}"));
            ui.separator();
            if self.elevated {
                theme::pill_badge(ui, locale.t(Msg::PrivilegeAdmin), theme::EMERALD);
            } else {
                theme::pill_badge(ui, locale.t(Msg::PrivilegeStandard), theme::INDIGO);
                if ui
                    .button(locale.t(Msg::BarRelaunch))
                    .on_hover_text(locale.t(Msg::BarRelaunchHint))
                    .clicked()
                {
                    match relaunch_as_admin() {
                        Ok(()) => self.quit(&ctx),
                        Err(err) => self.set_toast(err, true),
                    }
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(6.0);
                self.settings_menu(ui);
                for language in Locale::ALL.into_iter().rev() {
                    let selected = self.settings.language == language;
                    if ui
                        .selectable_label(selected, language.badge())
                        .on_hover_text(language.native_name())
                        .clicked()
                    {
                        self.settings.language = language;
                    }
                }
                ui.separator();
                if let Some(scan) = &self.scan {
                    let progress = scan.progress;
                    if ui.button(locale.t(Msg::Cancel)).clicked() {
                        self.cancel_scan();
                    }
                    let text = RichText::new(self.scan_status_text()).size(11.5);
                    let width = ui.available_width().clamp(80.0, 240.0);
                    ui.add(
                        egui::ProgressBar::new(progress)
                            .desired_width(width)
                            .text(text),
                    );
                } else {
                    for (quick, label, hint) in [
                        (false, Msg::BarFullScan, Msg::BarFullScanHint),
                        (true, Msg::BarQuickScan, Msg::BarQuickScanHint),
                    ] {
                        if ui
                            .button(locale.t(label))
                            .on_hover_text(locale.t(hint))
                            .clicked()
                        {
                            self.start_scan(quick, &ctx);
                        }
                    }
                }
            });
        });
    }

    fn settings_menu(&mut self, ui: &mut egui::Ui) {
        use egui::containers::menu::{MenuButton, MenuConfig};

        let locale = self.locale();
        let settings = &mut self.settings;
        let stay_open =
            MenuConfig::new().close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
        MenuButton::new(locale.t(Msg::BarSettings))
            .config(stay_open)
            .ui(ui, |ui| {
                ui.set_min_width(250.0);
                ui.radio_value(&mut settings.dark_mode, true, locale.t(Msg::BarThemeDark));
                ui.radio_value(&mut settings.dark_mode, false, locale.t(Msg::BarThemeLight));
                ui.separator();
                ui.label(RichText::new(locale.t(Msg::SetHistory)).strong());
                for count in crate::settings::RETENTION_CHOICES {
                    let label = if count == 0 {
                        locale.t(Msg::SetHistoryOff).to_string()
                    } else {
                        locale.f(Msg::SetHistoryKeep, &[&count])
                    };
                    ui.radio_value(&mut settings.history_retention, count, label);
                }
                ui.separator();
                ui.checkbox(&mut settings.tray_enabled, locale.t(Msg::SetTray))
                    .on_hover_text(locale.t(Msg::SetTrayHint));
                ui.add_enabled_ui(settings.tray_enabled, |ui| {
                    ui.checkbox(&mut settings.tray_notifications, locale.t(Msg::SetNotify))
                        .on_hover_text(locale.t(Msg::SetNotifyHint));
                });
            });
    }

    fn toast_bar(&mut self, ui: &mut egui::Ui) {
        let Some(toast) = &self.toast else { return };
        // Errors stay until they are dismissed.
        if !toast.is_error {
            let age = toast.shown_at.elapsed();
            if age >= TOAST_DURATION {
                self.toast = None;
                return;
            }
            ui.ctx().request_repaint_after(TOAST_DURATION - age);
        }
        let color = if toast.is_error {
            theme::CORAL
        } else {
            theme::EMERALD
        };
        let mut dismissed = false;
        egui::Panel::bottom("toast_bar").show(ui, |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                dismissed = ui
                    .small_button(self.settings.language.t(Msg::Dismiss))
                    .clicked();
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let text = RichText::new(&toast.text)
                        .color(theme::ink(ui, color))
                        .strong();
                    ui.add(egui::Label::new(text).wrap());
                });
            });
        });
        if dismissed {
            self.toast = None;
        }
    }

    fn navigation(&mut self, ui: &mut egui::Ui) {
        let locale = self.locale();
        ui.add_space(10.0);
        for (tab, label) in AppTab::ALL {
            let selected = self.active_tab == tab;
            let button = egui::Button::selectable(selected, locale.t(label));
            if ui.add_sized([168.0, 34.0], button).clicked() {
                self.active_tab = tab;
            }
            ui.add_space(4.0);
        }
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(8.0);
            theme::muted(ui, locale.t(Msg::NavFooter));
            if let Some(report) = &self.report {
                let time = views::local_time(report.captured_at, "%H:%M");
                theme::muted(ui, locale.f(Msg::NavLastScan, &[&time]));
            }
        });
    }
}

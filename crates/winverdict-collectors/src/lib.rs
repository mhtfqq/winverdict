#[cfg(windows)]
pub mod boot;
#[cfg(windows)]
pub mod cpu;
#[cfg(windows)]
pub mod gpu;
#[cfg(windows)]
pub mod kernel;
#[cfg(windows)]
pub mod memory;
#[cfg(windows)]
pub mod network_reliability;
#[cfg(windows)]
pub mod power;
#[cfg(windows)]
pub mod process;
pub mod search;
#[cfg(windows)]
pub mod shell_ext;
#[cfg(windows)]
pub mod space;
#[cfg(windows)]
pub mod storage;
#[cfg(windows)]
pub mod win32;

#[cfg(windows)]
pub use space::scan as scan_space;
#[cfg(windows)]
pub use win32::{fixed_drives, is_on_local_drive, local_drives, show_in_explorer, windows_dir};

use chrono::Utc;
use winverdict_core::links::is_allowed_settings_uri;
use winverdict_core::{
    CollectionContext, Domain, SNAPSHOT_SCHEMA_VERSION, ScanProgressEvent, TelemetrySnapshot,
};
#[cfg(not(windows))]
use winverdict_core::{ProbeOutcome, SystemIdentity};

/// Single 1 Hz sample used by the Live Monitor dashboard tab.
#[derive(Debug, Clone)]
pub struct LiveTick {
    pub timestamp_secs: f64,
    pub cpu_util_pct: f64,
    pub cpu_freq_pct: f64,
    pub memory_load_pct: f64,
    pub hard_page_faults_per_sec: f64,
    pub disk_read_latency_ms: f64,
    pub disk_write_latency_ms: f64,
    pub disk_queue_length: f64,
    pub dpc_time_pct: f64,
    pub interrupt_time_pct: f64,
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    win32::is_current_process_elevated()
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
pub fn relaunch_as_admin() -> Result<(), String> {
    win32::relaunch_current_exe_elevated()
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<(), String> {
    Err("Administrator elevation is only supported on Windows.".to_string())
}

/// Opens a Windows Settings page from the fixed list in [`winverdict_core::links`].
///
/// Reports can be loaded from files, so a prefix check alone would let a crafted report pass
/// arbitrary parameters to a protocol handler.
#[cfg(windows)]
pub fn open_settings_uri(uri: &str) -> Result<(), String> {
    if !is_allowed_settings_uri(uri) {
        return Err("Refusing to open non-whitelisted URI.".to_string());
    }
    win32::shell_open_uri(uri)
}

#[cfg(not(windows))]
pub fn open_settings_uri(_uri: &str) -> Result<(), String> {
    Err("Windows Settings deep-links are only supported on Windows.".to_string())
}

/// Executes all 9 diagnostic domain collectors and streams
/// real-time progress events back to the caller.
#[cfg(windows)]
pub fn collect_snapshot<F>(ctx: &CollectionContext, mut on_progress: F) -> Option<TelemetrySnapshot>
where
    F: FnMut(ScanProgressEvent),
{
    let total_steps = Domain::ALL.len();
    on_progress(ScanProgressEvent::Started {
        total_steps,
        quick_mode: ctx.quick_mode,
    });

    let system = win32::collect_system_identity();
    if ctx.is_cancelled() {
        return None;
    }

    // 1. Boot, Startup & Persistence
    on_progress(ScanProgressEvent::DomainStarted {
        domain: Domain::Boot,
        step_index: 1,
        total_steps,
    });
    let boot = boot::collect(ctx);
    on_progress(ScanProgressEvent::DomainFinished {
        domain: Domain::Boot,
        step_index: 1,
        total_steps,
        duration_ms: boot.duration_ms,
    });
    if ctx.is_cancelled() {
        return None;
    }

    // 2. CPU, Topology & Throttling
    on_progress(ScanProgressEvent::DomainStarted {
        domain: Domain::Cpu,
        step_index: 2,
        total_steps,
    });
    let cpu = cpu::collect(ctx);
    on_progress(ScanProgressEvent::DomainFinished {
        domain: Domain::Cpu,
        step_index: 2,
        total_steps,
        duration_ms: cpu.duration_ms,
    });
    if ctx.is_cancelled() {
        return None;
    }

    // 3. Live Process & I/O Profiler (also enriches Memory, GPU dwm.exe, Defender & WSL2)
    on_progress(ScanProgressEvent::DomainStarted {
        domain: Domain::Process,
        step_index: 3,
        total_steps,
    });
    let logical_cores = cpu
        .data
        .as_ref()
        .map(|c| c.logical_processors.max(1))
        .unwrap_or(1);
    let process = process::collect(ctx, logical_cores);
    on_progress(ScanProgressEvent::DomainFinished {
        domain: Domain::Process,
        step_index: 3,
        total_steps,
        duration_ms: process.duration_ms,
    });
    if ctx.is_cancelled() {
        return None;
    }

    // 4. Memory & Leak Forensics
    on_progress(ScanProgressEvent::DomainStarted {
        domain: Domain::Memory,
        step_index: 4,
        total_steps,
    });
    let memory = memory::collect(ctx, process.data.as_ref());
    on_progress(ScanProgressEvent::DomainFinished {
        domain: Domain::Memory,
        step_index: 4,
        total_steps,
        duration_ms: memory.duration_ms,
    });
    if ctx.is_cancelled() {
        return None;
    }

    // 5. Storage Health, Latency & Hygiene
    on_progress(ScanProgressEvent::DomainStarted {
        domain: Domain::Storage,
        step_index: 5,
        total_steps,
    });
    let storage = storage::collect(ctx);
    on_progress(ScanProgressEvent::DomainFinished {
        domain: Domain::Storage,
        step_index: 5,
        total_steps,
        duration_ms: storage.duration_ms,
    });
    if ctx.is_cancelled() {
        return None;
    }

    // 6. Kernel, Driver & Timer Latency
    on_progress(ScanProgressEvent::DomainStarted {
        domain: Domain::Kernel,
        step_index: 6,
        total_steps,
    });
    let kernel = kernel::collect(ctx);
    on_progress(ScanProgressEvent::DomainFinished {
        domain: Domain::Kernel,
        step_index: 6,
        total_steps,
        duration_ms: kernel.duration_ms,
    });
    if ctx.is_cancelled() {
        return None;
    }

    // 7. GPU, VRAM & Display Pipeline
    on_progress(ScanProgressEvent::DomainStarted {
        domain: Domain::Gpu,
        step_index: 7,
        total_steps,
    });
    let gpu = gpu::collect(ctx, process.data.as_ref());
    on_progress(ScanProgressEvent::DomainFinished {
        domain: Domain::Gpu,
        step_index: 7,
        total_steps,
        duration_ms: gpu.duration_ms,
    });
    if ctx.is_cancelled() {
        return None;
    }

    // 8. Power, Battery & Modern Standby
    on_progress(ScanProgressEvent::DomainStarted {
        domain: Domain::Power,
        step_index: 8,
        total_steps,
    });
    let power = power::collect(ctx);
    on_progress(ScanProgressEvent::DomainFinished {
        domain: Domain::Power,
        step_index: 8,
        total_steps,
        duration_ms: power.duration_ms,
    });
    if ctx.is_cancelled() {
        return None;
    }

    // 9. Network & OS Reliability
    on_progress(ScanProgressEvent::DomainStarted {
        domain: Domain::NetworkReliability,
        step_index: 9,
        total_steps,
    });
    let network_reliability = network_reliability::collect(ctx, process.data.as_ref());
    on_progress(ScanProgressEvent::DomainFinished {
        domain: Domain::NetworkReliability,
        step_index: 9,
        total_steps,
        duration_ms: network_reliability.duration_ms,
    });
    if ctx.is_cancelled() {
        return None;
    }

    Some(TelemetrySnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        captured_at: Utc::now(),
        elevated: ctx.elevated,
        quick_mode: Some(ctx.quick_mode),
        system,
        boot,
        cpu,
        memory,
        process,
        storage,
        kernel,
        gpu,
        power,
        network_reliability,
    })
}

#[cfg(not(windows))]
pub fn collect_snapshot<F>(_ctx: &CollectionContext, _on_progress: F) -> Option<TelemetrySnapshot>
where
    F: FnMut(ScanProgressEvent),
{
    Some(TelemetrySnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        captured_at: Utc::now(),
        elevated: false,
        quick_mode: None,
        system: SystemIdentity::default(),
        boot: ProbeOutcome::unsupported("Win32 collectors require Windows."),
        cpu: ProbeOutcome::unsupported("Win32 collectors require Windows."),
        memory: ProbeOutcome::unsupported("Win32 collectors require Windows."),
        process: ProbeOutcome::unsupported("Win32 collectors require Windows."),
        storage: ProbeOutcome::unsupported("Win32 collectors require Windows."),
        kernel: ProbeOutcome::unsupported("Win32 collectors require Windows."),
        gpu: ProbeOutcome::unsupported("Win32 collectors require Windows."),
        power: ProbeOutcome::unsupported("Win32 collectors require Windows."),
        network_reliability: ProbeOutcome::unsupported("Win32 collectors require Windows."),
    })
}

/// Persistent lightweight live monitor sampler (keeps one PDH query open for 1 Hz ticks).
#[cfg(windows)]
pub struct LiveSampler {
    query: Option<win32::PdhQuery>,
    cpu_util: LiveCounter,
    cpu_freq: LiveCounter,
    page_reads: LiveCounter,
    disk_read_sec: LiveCounter,
    disk_write_sec: LiveCounter,
    disk_queue: LiveCounter,
    dpc_time: LiveCounter,
    interrupt_time: LiveCounter,
    start: std::time::Instant,
}

#[cfg(windows)]
type LiveCounter = Option<windows::Win32::System::Performance::PDH_HCOUNTER>;

#[cfg(windows)]
impl LiveSampler {
    pub fn new() -> Self {
        let mut query = win32::PdhQuery::open().ok();
        let mut add = |path: &str| query.as_mut()?.add_english_counter(path).ok();
        let cpu_util = add(r"\Processor Information(_Total)\% Processor Utility");
        let cpu_freq = add(r"\Processor Information(_Total)\% of Maximum Frequency");
        let page_reads = add(r"\Memory\Page Reads/sec");
        let disk_read_sec = add(r"\PhysicalDisk(*)\Avg. Disk sec/Read");
        let disk_write_sec = add(r"\PhysicalDisk(*)\Avg. Disk sec/Write");
        let disk_queue = add(r"\PhysicalDisk(_Total)\Current Disk Queue Length");
        let dpc_time = add(r"\Processor(_Total)\% DPC Time");
        let interrupt_time = add(r"\Processor(_Total)\% Interrupt Time");

        if let Some(q) = query.as_mut() {
            let _ = q.collect();
        }

        Self {
            query,
            cpu_util,
            cpu_freq,
            page_reads,
            disk_read_sec,
            disk_write_sec,
            disk_queue,
            dpc_time,
            interrupt_time,
            start: std::time::Instant::now(),
        }
    }

    pub fn sample(&mut self) -> LiveTick {
        let collected = self.query.as_mut().is_some_and(|q| q.collect().is_ok());
        let query = self.query.as_ref().filter(|_| collected);
        let read = |counter: LiveCounter| -> f64 {
            query
                .zip(counter)
                .and_then(|(q, c)| q.read_f64(c))
                .unwrap_or(0.0)
                .max(0.0)
        };
        // The slowest disk matters; an average over idle disks would hide it.
        let slowest_ms = |counter: LiveCounter| -> f64 {
            query.zip(counter).map_or(0.0, |(q, c)| {
                q.read_array(c)
                    .iter()
                    .filter(|(name, _)| name != "_Total")
                    .fold(0.0, |max: f64, (_, secs)| max.max(secs * 1000.0))
            })
        };

        LiveTick {
            timestamp_secs: self.start.elapsed().as_secs_f64(),
            cpu_util_pct: read(self.cpu_util).min(100.0),
            cpu_freq_pct: read(self.cpu_freq),
            memory_load_pct: memory::quick_memory_load_pct(),
            hard_page_faults_per_sec: read(self.page_reads),
            disk_read_latency_ms: slowest_ms(self.disk_read_sec),
            disk_write_latency_ms: slowest_ms(self.disk_write_sec),
            disk_queue_length: read(self.disk_queue),
            dpc_time_pct: read(self.dpc_time).min(100.0),
            interrupt_time_pct: read(self.interrupt_time).min(100.0),
        }
    }
}

#[cfg(windows)]
impl Default for LiveSampler {
    fn default() -> Self {
        Self::new()
    }
}

/// Highest temperature reported by any physical drive, without the rest of a storage scan.
#[cfg(windows)]
pub fn hottest_drive_celsius() -> Option<i32> {
    storage::hottest_drive_celsius()
}

/// Closes the console window that Windows opened only for this process, if any.
#[cfg(windows)]
pub fn release_own_console() {
    win32::release_own_console();
}

#[cfg(not(windows))]
pub fn release_own_console() {}

#[cfg(not(windows))]
pub use unsupported::{
    fixed_drives, is_on_local_drive, local_drives, scan_space, show_in_explorer,
};

#[cfg(not(windows))]
mod unsupported {
    use std::path::{Path, PathBuf};
    use winverdict_core::space::{SpaceProgress, SpaceReport};

    pub fn local_drives() -> Vec<PathBuf> {
        Vec::new()
    }

    pub fn fixed_drives() -> Vec<PathBuf> {
        Vec::new()
    }

    pub fn is_on_local_drive(_path: &Path) -> bool {
        false
    }

    pub fn show_in_explorer(_path: &Path) {}

    pub fn scan_space(_: &Path, _: u64, _: &SpaceProgress) -> Option<SpaceReport> {
        None
    }
}

#[cfg(not(windows))]
pub fn windows_dir() -> std::path::PathBuf {
    std::path::PathBuf::from("/")
}

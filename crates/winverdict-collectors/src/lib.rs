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
#[cfg(windows)]
pub mod storage;
#[cfg(windows)]
pub mod win32;

use chrono::Utc;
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

/// Safely opens a whitelisted native Windows Settings URI (`ms-settings:` or `windowsdefender:`).
#[cfg(windows)]
pub fn open_settings_uri(uri: &str) -> Result<(), String> {
    if !uri.starts_with("ms-settings:") && !uri.starts_with("windowsdefender:") {
        return Err("Refusing to open non-whitelisted URI.".to_string());
    }
    win32::shell_open_uri(uri)
}

#[cfg(not(windows))]
pub fn open_settings_uri(_uri: &str) -> Result<(), String> {
    Err("Windows Settings deep-links are only supported on Windows.".to_string())
}

/// Executes all 9 diagnostic domain collectors (v0.2 full coverage) and streams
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
    cpu_util: Option<windows::Win32::System::Performance::PDH_HCOUNTER>,
    cpu_freq: Option<windows::Win32::System::Performance::PDH_HCOUNTER>,
    page_reads: Option<windows::Win32::System::Performance::PDH_HCOUNTER>,
    disk_read_sec: Option<windows::Win32::System::Performance::PDH_HCOUNTER>,
    disk_write_sec: Option<windows::Win32::System::Performance::PDH_HCOUNTER>,
    disk_queue: Option<windows::Win32::System::Performance::PDH_HCOUNTER>,
    dpc_time: Option<windows::Win32::System::Performance::PDH_HCOUNTER>,
    interrupt_time: Option<windows::Win32::System::Performance::PDH_HCOUNTER>,
    start: std::time::Instant,
}

#[cfg(windows)]
impl LiveSampler {
    pub fn new() -> Self {
        let mut query = win32::PdhQuery::open().ok();
        let cpu_util = query.as_mut().and_then(|q| {
            q.add_english_counter(r"\Processor Information(_Total)\% Processor Utility")
                .ok()
        });
        let cpu_freq = query.as_mut().and_then(|q| {
            q.add_english_counter(r"\Processor Information(_Total)\% of Maximum Frequency")
                .ok()
        });
        let page_reads = query
            .as_mut()
            .and_then(|q| q.add_english_counter(r"\Memory\Page Reads/sec").ok());
        let disk_read_sec = query.as_mut().and_then(|q| {
            q.add_english_counter(r"\PhysicalDisk(_Total)\Avg. Disk sec/Read")
                .ok()
        });
        let disk_write_sec = query.as_mut().and_then(|q| {
            q.add_english_counter(r"\PhysicalDisk(_Total)\Avg. Disk sec/Write")
                .ok()
        });
        let disk_queue = query.as_mut().and_then(|q| {
            q.add_english_counter(r"\PhysicalDisk(_Total)\Current Disk Queue Length")
                .ok()
        });
        let dpc_time = query
            .as_mut()
            .and_then(|q| q.add_english_counter(r"\Processor(_Total)\% DPC Time").ok());
        let interrupt_time = query.as_mut().and_then(|q| {
            q.add_english_counter(r"\Processor(_Total)\% Interrupt Time")
                .ok()
        });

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
        let mut cpu_util_pct = 0.0;
        let mut cpu_freq_pct = 0.0;
        let mut hard_page_faults_per_sec = 0.0;
        let mut disk_read_latency_ms = 0.0;
        let mut disk_write_latency_ms = 0.0;
        let mut disk_queue_length = 0.0;
        let mut dpc_time_pct = 0.0;
        let mut interrupt_time_pct = 0.0;

        if let Some(q) = self.query.as_mut()
            && q.collect().is_ok()
        {
            if let Some(c) = self.cpu_util {
                cpu_util_pct = q.read_f64(c).unwrap_or(0.0).clamp(0.0, 100.0);
            }
            if let Some(c) = self.cpu_freq {
                cpu_freq_pct = q.read_f64(c).unwrap_or(0.0).max(0.0);
            }
            if let Some(c) = self.page_reads {
                hard_page_faults_per_sec = q.read_f64(c).unwrap_or(0.0).max(0.0);
            }
            if let Some(c) = self.disk_read_sec {
                disk_read_latency_ms = (q.read_f64(c).unwrap_or(0.0) * 1000.0).max(0.0);
            }
            if let Some(c) = self.disk_write_sec {
                disk_write_latency_ms = (q.read_f64(c).unwrap_or(0.0) * 1000.0).max(0.0);
            }
            if let Some(c) = self.disk_queue {
                disk_queue_length = q.read_f64(c).unwrap_or(0.0).max(0.0);
            }
            if let Some(c) = self.dpc_time {
                dpc_time_pct = q.read_f64(c).unwrap_or(0.0).clamp(0.0, 100.0);
            }
            if let Some(c) = self.interrupt_time {
                interrupt_time_pct = q.read_f64(c).unwrap_or(0.0).clamp(0.0, 100.0);
            }
        }

        let memory_load_pct = memory::quick_memory_load_pct();

        LiveTick {
            timestamp_secs: self.start.elapsed().as_secs_f64(),
            cpu_util_pct,
            cpu_freq_pct,
            memory_load_pct,
            hard_page_faults_per_sec,
            disk_read_latency_ms,
            disk_write_latency_ms,
            disk_queue_length,
            dpc_time_pct,
            interrupt_time_pct,
        }
    }
}

#[cfg(windows)]
impl Default for LiveSampler {
    fn default() -> Self {
        Self::new()
    }
}

use crate::win32::{OwnedHandle, SystemProcess, system_processes};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Threading::{
    GR_GDIOBJECTS, GR_USEROBJECTS, GetGuiResources, GetProcessInformation, OpenProcess,
    PROCESS_NAME_FORMAT, PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_LIMITED_INFORMATION, ProcessPowerThrottling, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;
use winverdict_core::{
    CollectionContext, PrivilegeLevel, ProbeOutcome, ProcessSample, ProcessTelemetry,
};

/// A process ID alone is reused by Windows, so rates are matched by ID and creation time.
type ProcessKey = (u32, u64);

/// Cumulative counters of the previous sample.
#[derive(Clone, Copy)]
struct Counters {
    cpu_100ns: u64,
    read_bytes: u64,
    write_bytes: u64,
}

fn key_and_counters(p: &SystemProcess) -> (ProcessKey, Counters) {
    (
        (p.pid, p.create_time),
        Counters {
            cpu_100ns: p.cpu_time_100ns,
            read_bytes: p.read_bytes,
            write_bytes: p.write_bytes,
        },
    )
}

/// `(cpu %, read bytes/s, write bytes/s)`; all zero for a process without a previous sample.
fn rates(
    p: &SystemProcess,
    previous: Option<&Counters>,
    elapsed_secs: f64,
    cores: f64,
) -> (f64, f64, f64) {
    let Some(prev) = previous else {
        return (0.0, 0.0, 0.0);
    };
    let cpu_secs = p.cpu_time_100ns.saturating_sub(prev.cpu_100ns) as f64 / 10_000_000.0;
    (
        (cpu_secs / (elapsed_secs * cores) * 100.0).clamp(0.0, 100.0),
        p.read_bytes.saturating_sub(prev.read_bytes) as f64 / elapsed_secs,
        p.write_bytes.saturating_sub(prev.write_bytes) as f64 / elapsed_secs,
    )
}

pub fn collect(ctx: &CollectionContext, logical_cores: u32) -> ProbeOutcome<ProcessTelemetry> {
    let start = Instant::now();
    let self_pid = std::process::id();

    let before: HashMap<ProcessKey, Counters> =
        system_processes().iter().map(key_and_counters).collect();
    let sample_start = Instant::now();
    if before.is_empty() {
        return ProbeOutcome::failed(
            start.elapsed().as_millis() as u64,
            "Could not enumerate running processes.",
        );
    }

    // Wait for the configured sampling window while remaining immediately cancellable.
    let target_wait = Duration::from_millis(ctx.sample_duration_ms.max(500));
    while sample_start.elapsed() < target_wait {
        if ctx.is_cancelled() {
            return ProbeOutcome::failed(start.elapsed().as_millis() as u64, "Scan cancelled.");
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let after = system_processes();
    let elapsed_secs = sample_start.elapsed().as_secs_f64().max(0.1);
    let cores = logical_cores.max(1) as f64;
    let total_processes_seen = after.len();
    let mut accessible = 0usize;
    let mut samples = Vec::with_capacity(after.len());

    for p in after {
        if p.pid == 0 || p.pid == self_pid {
            continue;
        }
        let previous = before.get(&(p.pid, p.create_time));
        let (cpu_pct, read_rate, write_rate) = rates(&p, previous, elapsed_secs, cores);
        let details = inspect_process(p.pid);
        accessible += usize::from(details.is_some());
        let details = details.unwrap_or_default();

        samples.push(ProcessSample {
            pid: p.pid,
            name: p.name,
            path: details.path,
            cpu_pct,
            working_set_bytes: p.working_set_bytes,
            private_bytes: p.private_bytes,
            io_read_bytes_per_sec: read_rate,
            io_write_bytes_per_sec: write_rate,
            handle_count: p.handle_count,
            gdi_objects: details.gdi_objects,
            user_objects: details.user_objects,
            eco_qos_enabled: details.eco_qos_enabled,
        });
    }

    samples.sort_by(|a, b| {
        b.cpu_pct
            .total_cmp(&a.cpu_pct)
            .then_with(|| b.private_bytes.cmp(&a.private_bytes))
    });

    let restricted = !ctx.elevated && accessible < samples.len();
    let telemetry = ProcessTelemetry {
        sample_duration_ms: (elapsed_secs * 1000.0) as u64,
        total_processes_seen,
        accessible_processes: accessible,
        processes: samples,
    };

    let elapsed_total = start.elapsed().as_millis() as u64;
    if restricted {
        ProbeOutcome::partial(
            telemetry,
            elapsed_total,
            PrivilegeLevel::Standard,
            "Paths and GDI/USER object counts of protected system processes require Administrator mode.",
        )
    } else {
        ProbeOutcome::ok(telemetry, elapsed_total, PrivilegeLevel::Standard)
    }
}

/// Attributes that need a process handle.
#[derive(Default)]
struct ProcessDetails {
    path: Option<String>,
    gdi_objects: u32,
    user_objects: u32,
    eco_qos_enabled: Option<bool>,
}

/// Returns `None` if the process is protected from the current user.
fn inspect_process(pid: u32) -> Option<ProcessDetails> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let guard = OwnedHandle(handle);
    Some(ProcessDetails {
        path: query_image_path(guard.0),
        gdi_objects: unsafe { GetGuiResources(guard.0, GR_GDIOBJECTS) },
        user_objects: unsafe { GetGuiResources(guard.0, GR_USEROBJECTS) },
        eco_qos_enabled: query_eco_qos(guard.0),
    })
}

fn query_image_path(process: HANDLE) -> Option<String> {
    // 32,767 characters is the maximum length of an extended Windows path.
    for capacity in [1024usize, 32_768] {
        let mut buf = vec![0u16; capacity];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_FORMAT(0),
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        };
        if ok.is_ok() {
            return Some(String::from_utf16_lossy(&buf[..len as usize]));
        }
    }
    None
}

/// EcoQoS / Efficiency Mode state.
fn query_eco_qos(process: HANDLE) -> Option<bool> {
    let mut state = PROCESS_POWER_THROTTLING_STATE {
        Version: 1,
        ControlMask: 0,
        StateMask: 0,
    };
    unsafe {
        GetProcessInformation(
            process,
            ProcessPowerThrottling,
            (&mut state as *mut PROCESS_POWER_THROTTLING_STATE).cast(),
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    }
    .ok()?;
    Some(state.ControlMask & state.StateMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED != 0)
}

/// One row of the live process table.
#[derive(Debug, Clone, PartialEq)]
pub struct LiveProcess {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f64,
    pub private_bytes: u64,
    pub io_bytes_per_sec: f64,
    pub handle_count: u32,
}

/// Computes per-process rates between consecutive calls to [`LiveProcessSampler::sample`].
pub struct LiveProcessSampler {
    previous: HashMap<ProcessKey, Counters>,
    sampled_at: Instant,
    cores: f64,
}

impl LiveProcessSampler {
    pub fn new() -> Self {
        Self {
            previous: system_processes().iter().map(key_and_counters).collect(),
            sampled_at: Instant::now(),
            cores: std::thread::available_parallelism().map_or(1.0, |n| n.get() as f64),
        }
    }

    pub fn sample(&mut self) -> Vec<LiveProcess> {
        let current = system_processes();
        let elapsed = self.sampled_at.elapsed().as_secs_f64().max(0.1);
        self.sampled_at = Instant::now();
        let rows = current
            .iter()
            .filter(|p| p.pid != 0)
            .map(|p| {
                let previous = self.previous.get(&(p.pid, p.create_time));
                let (cpu_pct, read, write) = rates(p, previous, elapsed, self.cores);
                LiveProcess {
                    pid: p.pid,
                    name: p.name.clone(),
                    cpu_pct,
                    private_bytes: p.private_bytes,
                    io_bytes_per_sec: read + write,
                    handle_count: p.handle_count,
                }
            })
            .collect();
        self.previous = current.iter().map(key_and_counters).collect();
        rows
    }
}

impl Default for LiveProcessSampler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_need_a_previous_sample_and_never_go_negative() {
        let p = SystemProcess {
            cpu_time_100ns: 40_000_000,
            read_bytes: 1_000,
            write_bytes: 10,
            ..Default::default()
        };
        assert_eq!(rates(&p, None, 2.0, 4.0), (0.0, 0.0, 0.0));
        let prev = Counters {
            cpu_100ns: 20_000_000,
            read_bytes: 0,
            write_bytes: 500,
        };
        // 2 CPU seconds over 2 s on 4 cores is 25%.
        assert_eq!(rates(&p, Some(&prev), 2.0, 4.0), (25.0, 500.0, 0.0));
    }
}

use crate::win32::{OwnedHandle, from_wide_slice};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
use windows::Win32::System::Threading::{
    GR_GDIOBJECTS, GR_USEROBJECTS, GetGuiResources, GetProcessHandleCount, GetProcessInformation,
    GetProcessIoCounters, GetProcessTimes, IO_COUNTERS, OpenProcess, PROCESS_NAME_FORMAT,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_LIMITED_INFORMATION, ProcessPowerThrottling, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;
use winverdict_core::{
    CollectionContext, PrivilegeLevel, ProbeOutcome, ProcessSample, ProcessTelemetry,
};

struct RawProcSnapshot {
    name: String,
    path: Option<String>,
    cpu_time_100ns: u64,
    io_read_bytes: u64,
    io_write_bytes: u64,
    working_set_bytes: u64,
    private_bytes: u64,
    handle_count: u32,
    gdi_objects: u32,
    user_objects: u32,
    eco_qos_enabled: Option<bool>,
}

pub fn collect(ctx: &CollectionContext, logical_cores: u32) -> ProbeOutcome<ProcessTelemetry> {
    let start = Instant::now();
    let self_pid = std::process::id();

    let (total_seen_1, snap1) = capture_all_processes(self_pid);

    // Wait for the configured sampling window while remaining immediately cancellable.
    let target_wait = Duration::from_millis(ctx.sample_duration_ms.max(500));
    let sample_start = Instant::now();
    while sample_start.elapsed() < target_wait {
        if ctx.is_cancelled() {
            return ProbeOutcome::failed(start.elapsed().as_millis() as u64, "Scan cancelled.");
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let elapsed_secs = sample_start.elapsed().as_secs_f64().max(0.1);
    let (total_seen_2, snap2) = capture_all_processes(self_pid);
    let accessible = snap2.len();

    let cores = logical_cores.max(1) as f64;
    let mut samples = Vec::with_capacity(snap2.len());

    for (pid, s2) in snap2 {
        let (cpu_pct, io_read_per_sec, io_write_per_sec) = if let Some(s1) = snap1.get(&pid) {
            let cpu_delta_100ns = s2.cpu_time_100ns.saturating_sub(s1.cpu_time_100ns);
            let cpu_delta_secs = cpu_delta_100ns as f64 / 10_000_000.0;
            let cpu_pct = ((cpu_delta_secs / (elapsed_secs * cores)) * 100.0).clamp(0.0, 100.0);

            let read_delta = s2.io_read_bytes.saturating_sub(s1.io_read_bytes) as f64;
            let write_delta = s2.io_write_bytes.saturating_sub(s1.io_write_bytes) as f64;
            (
                cpu_pct,
                read_delta / elapsed_secs,
                write_delta / elapsed_secs,
            )
        } else {
            (0.0, 0.0, 0.0)
        };

        samples.push(ProcessSample {
            pid,
            name: s2.name,
            path: s2.path,
            cpu_pct,
            working_set_bytes: s2.working_set_bytes,
            private_bytes: s2.private_bytes,
            io_read_bytes_per_sec: io_read_per_sec,
            io_write_bytes_per_sec: io_write_per_sec,
            handle_count: s2.handle_count,
            gdi_objects: s2.gdi_objects,
            user_objects: s2.user_objects,
            eco_qos_enabled: s2.eco_qos_enabled,
        });
    }

    samples.sort_by(|a, b| {
        b.cpu_pct
            .total_cmp(&a.cpu_pct)
            .then_with(|| b.private_bytes.cmp(&a.private_bytes))
    });

    let telemetry = ProcessTelemetry {
        sample_duration_ms: (elapsed_secs * 1000.0) as u64,
        total_processes_seen: total_seen_1.max(total_seen_2),
        accessible_processes: accessible,
        processes: samples,
    };

    let elapsed_total = start.elapsed().as_millis() as u64;
    if !ctx.elevated && accessible < telemetry.total_processes_seen {
        ProbeOutcome::partial(
            telemetry,
            elapsed_total,
            PrivilegeLevel::Standard,
            "Some protected system processes require Administrator mode for full telemetry.",
        )
    } else {
        ProbeOutcome::ok(telemetry, elapsed_total, PrivilegeLevel::Standard)
    }
}

fn capture_all_processes(self_pid: u32) -> (usize, HashMap<u32, RawProcSnapshot>) {
    let mut map = HashMap::new();
    let mut total_seen = 0usize;

    let Ok(snap_handle) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return (0, map);
    };
    let _guard = OwnedHandle(snap_handle);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    if unsafe { Process32FirstW(snap_handle, &mut entry) }.is_err() {
        return (0, map);
    }

    loop {
        total_seen += 1;
        let pid = entry.th32ProcessID;
        if pid != 0 && pid != self_pid {
            let name = from_wide_slice(&entry.szExeFile);
            if let Ok(hproc) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            {
                let _proc_guard = OwnedHandle(hproc);
                let raw = inspect_process(hproc, name);
                map.insert(pid, raw);
            }
        }

        if unsafe { Process32NextW(snap_handle, &mut entry) }.is_err() {
            break;
        }
    }

    (total_seen, map)
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn inspect_process(hproc: windows::Win32::Foundation::HANDLE, name: String) -> RawProcSnapshot {
    // Executable path
    let mut path_buf = vec![0u16; 1024];
    let mut path_len = path_buf.len() as u32;
    let path = if unsafe {
        QueryFullProcessImageNameW(
            hproc,
            PROCESS_NAME_FORMAT(0),
            PWSTR(path_buf.as_mut_ptr()),
            &mut path_len,
        )
    }
    .is_ok()
    {
        Some(String::from_utf16_lossy(&path_buf[..path_len as usize]))
    } else {
        None
    };

    // CPU times
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let cpu_time_100ns =
        if unsafe { GetProcessTimes(hproc, &mut creation, &mut exit, &mut kernel, &mut user) }
            .is_ok()
        {
            filetime_to_u64(kernel).saturating_add(filetime_to_u64(user))
        } else {
            0
        };

    // Memory counters
    let mut mem = PROCESS_MEMORY_COUNTERS_EX {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..Default::default()
    };
    let (working_set_bytes, private_bytes) = if unsafe {
        GetProcessMemoryInfo(
            hproc,
            (&mut mem as *mut PROCESS_MEMORY_COUNTERS_EX) as *mut _,
            mem.cb,
        )
    }
    .is_ok()
    {
        (mem.WorkingSetSize as u64, mem.PrivateUsage as u64)
    } else {
        (0, 0)
    };

    // I/O counters
    let mut io = IO_COUNTERS::default();
    let (io_read_bytes, io_write_bytes) = if unsafe { GetProcessIoCounters(hproc, &mut io) }.is_ok()
    {
        (io.ReadTransferCount, io.WriteTransferCount)
    } else {
        (0, 0)
    };

    // Handle, GDI & USER object counts
    let mut handle_count = 0u32;
    let _ = unsafe { GetProcessHandleCount(hproc, &mut handle_count) };
    let gdi_objects = unsafe { GetGuiResources(hproc, GR_GDIOBJECTS) };
    let user_objects = unsafe { GetGuiResources(hproc, GR_USEROBJECTS) };

    // EcoQoS / Efficiency Mode state
    let mut throttling = PROCESS_POWER_THROTTLING_STATE {
        Version: 1,
        ControlMask: 0,
        StateMask: 0,
    };
    let eco_qos_enabled = if unsafe {
        GetProcessInformation(
            hproc,
            ProcessPowerThrottling,
            (&mut throttling as *mut PROCESS_POWER_THROTTLING_STATE) as *mut _,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    }
    .is_ok()
    {
        let active = (throttling.ControlMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0
            && (throttling.StateMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0;
        Some(active)
    } else {
        None
    };

    RawProcSnapshot {
        name,
        path,
        cpu_time_100ns,
        io_read_bytes,
        io_write_bytes,
        working_set_bytes,
        private_bytes,
        handle_count,
        gdi_objects,
        user_objects,
        eco_qos_enabled,
    }
}

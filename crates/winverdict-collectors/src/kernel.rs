use crate::win32::{
    PdhQuery, extract_xml_attr, extract_xml_tag_text, extract_xml_time_created,
    query_event_log_xmls, to_wide,
};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::ProcessStatus::EnumDeviceDrivers;
use windows::core::{PCWSTR, s};
use winverdict_core::{
    CollectionContext, KernelCrashEvent, KernelTelemetry, PrivilegeLevel, ProbeOutcome,
};

const THIRTY_DAYS_MS: u64 = 30 * 24 * 3600 * 1000;
const THIRTY_DAYS_SECS: u64 = 30 * 24 * 3600;

pub fn collect(ctx: &CollectionContext) -> ProbeOutcome<KernelTelemetry> {
    let start = Instant::now();
    let mut telemetry = KernelTelemetry::default();
    let mut notes = Vec::new();

    // 1. PDH DPC / Interrupt Latency Overhead (locale-invariant English counters)
    if !ctx.is_cancelled() {
        collect_pdh_dpc_interrupt(&mut telemetry);
    }

    // 2. Read-only System Timer Resolution via ntdll!NtQueryTimerResolution
    if let Some((min_ms, max_ms, curr_ms)) = query_system_timer_resolution_ms() {
        telemetry.timer_min_res_ms = Some(min_ms);
        telemetry.timer_max_res_ms = Some(max_ms);
        telemetry.timer_current_res_ms = Some(curr_ms);
    }

    // 3. Loaded Kernel Drivers Count via EnumDeviceDrivers
    telemetry.loaded_driver_count = count_loaded_kernel_drivers();

    // 4. Kernel Crash / WHEA / Unexpected Shutdown Event Log Forensics (30 days)
    if !ctx.is_cancelled() {
        let mut events = Vec::new();

        // WHEA-Logger hardware errors
        let q_whea = format!(
            "*[System[Provider[@Name='Microsoft-Windows-WHEA-Logger'] and TimeCreated[timediff(@SystemTime) <= {THIRTY_DAYS_MS}]]]"
        );
        match query_event_log_xmls("System", &q_whea, 20) {
            Ok(xmls) => {
                telemetry.whea_error_count_30d = xmls.len() as u32;
                for xml in xmls.iter().take(4) {
                    events.push(parse_kernel_event(
                        xml,
                        "WHEA-Logger",
                        "Hardware error event",
                    ));
                }
            }
            Err(_) => notes.push("Could not read System Event Log for WHEA records.".to_string()),
        }

        // Kernel-Power Event 41 (Unexpected Shutdown / Reboot without clean shutdown)
        let q_kp41 = format!(
            "*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41 and TimeCreated[timediff(@SystemTime) <= {THIRTY_DAYS_MS}]]]"
        );
        if let Ok(xmls) = query_event_log_xmls("System", &q_kp41, 20) {
            telemetry.unexpected_shutdown_count_30d = xmls.len() as u32;
            for xml in xmls.iter().take(4) {
                events.push(parse_kernel_event(
                    xml,
                    "Kernel-Power",
                    "Unexpected shutdown or reboot (Event 41)",
                ));
            }
        }

        // BugCheck Event 1001 (BSOD)
        let q_bsod = format!(
            "*[System[(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] or Provider[@Name='BugCheck']) and EventID=1001 and TimeCreated[timediff(@SystemTime) <= {THIRTY_DAYS_MS}]]]"
        );
        if let Ok(xmls) = query_event_log_xmls("System", &q_bsod, 20) {
            telemetry.bugcheck_count_30d = xmls.len() as u32;
            for xml in xmls.iter().take(4) {
                events.push(parse_kernel_event(
                    xml,
                    "BugCheck",
                    "System bugcheck / BSOD recorded (Event 1001)",
                ));
            }
        }

        events.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
        events.truncate(10);
        telemetry.recent_kernel_events = events;
    }

    // 5. Recent Minidump & LiveKernelReports file counts (30 days)
    telemetry.minidump_count_30d = count_recent_dumps(Path::new(r"C:\Windows\Minidump"));
    telemetry.live_kernel_report_count_30d =
        count_recent_dumps(Path::new(r"C:\Windows\LiveKernelReports"));

    let elapsed = start.elapsed().as_millis() as u64;
    if notes.is_empty() {
        ProbeOutcome::ok(telemetry, elapsed, PrivilegeLevel::Standard)
    } else {
        ProbeOutcome::partial(
            telemetry,
            elapsed,
            PrivilegeLevel::Standard,
            notes.join(" "),
        )
    }
}

fn collect_pdh_dpc_interrupt(out: &mut KernelTelemetry) {
    let Ok(mut q) = PdhQuery::open() else {
        return;
    };
    let c_dpc = q.add_english_counter(r"\Processor(_Total)\% DPC Time").ok();
    let c_isr = q
        .add_english_counter(r"\Processor(_Total)\% Interrupt Time")
        .ok();
    let c_rate = q
        .add_english_counter(r"\Processor(_Total)\DPCs Queued/sec")
        .ok();

    if q.collect().is_err() {
        return;
    }
    std::thread::sleep(Duration::from_millis(400));
    if q.collect().is_err() {
        return;
    }

    out.dpc_time_pct = c_dpc
        .and_then(|c| q.read_f64(c))
        .map(|v| v.clamp(0.0, 100.0));
    out.interrupt_time_pct = c_isr
        .and_then(|c| q.read_f64(c))
        .map(|v| v.clamp(0.0, 100.0));
    out.dpcs_queued_per_sec = c_rate.and_then(|c| q.read_f64(c)).map(|v| v.max(0.0));
}

/// Safely queries current global system timer resolution (read-only) via `ntdll.dll`.
fn query_system_timer_resolution_ms() -> Option<(f64, f64, f64)> {
    type NtQueryTimerResolutionFn = unsafe extern "system" fn(*mut u32, *mut u32, *mut u32) -> i32;

    let ntdll = to_wide("ntdll.dll");
    let module = unsafe { GetModuleHandleW(PCWSTR(ntdll.as_ptr())) }.ok()?;
    let proc = unsafe { GetProcAddress(module, s!("NtQueryTimerResolution")) }?;
    let func: NtQueryTimerResolutionFn = unsafe { std::mem::transmute(proc) };

    let mut min_res = 0u32;
    let mut max_res = 0u32;
    let mut cur_res = 0u32;
    let status = unsafe { func(&mut min_res, &mut max_res, &mut cur_res) };
    if status == 0 && cur_res > 0 {
        // Values are in 100-nanosecond intervals: 10,000 ticks = 1.0 ms.
        Some((
            min_res as f64 / 10_000.0,
            max_res as f64 / 10_000.0,
            cur_res as f64 / 10_000.0,
        ))
    } else {
        None
    }
}

fn count_loaded_kernel_drivers() -> usize {
    let mut needed = 0u32;
    let _ = unsafe { EnumDeviceDrivers(std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return 0;
    }
    let ptr_size = std::mem::size_of::<*mut std::ffi::c_void>();
    (needed as usize) / ptr_size
}

fn parse_kernel_event(
    xml: &str,
    fallback_provider: &str,
    fallback_summary: &str,
) -> KernelCrashEvent {
    let provider = extract_xml_attr(xml, "Name").unwrap_or_else(|| fallback_provider.to_string());
    let event_id = extract_xml_tag_text(xml, "EventID")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let timestamp = extract_xml_time_created(xml);
    KernelCrashEvent {
        provider,
        event_id,
        timestamp,
        summary: fallback_summary.to_string(),
    }
}

fn count_recent_dumps(dir: &Path) -> u32 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut count = 0u32;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            count = count.saturating_add(count_recent_dumps(&path));
            continue;
        }
        let is_dmp = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("dmp"))
            .unwrap_or(false);
        if !is_dmp {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && let Ok(modified) = meta.modified()
            && let Ok(age) = now.duration_since(modified)
            && age.as_secs() <= THIRTY_DAYS_SECS
        {
            count += 1;
        }
    }
    count
}

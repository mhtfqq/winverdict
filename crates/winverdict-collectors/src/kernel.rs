use crate::win32::{
    PdhQuery, extract_xml_attr, extract_xml_data_by_name, extract_xml_data_u64,
    extract_xml_event_id, extract_xml_positional_data, extract_xml_tag_text,
    extract_xml_time_created, query_event_log_xmls, to_wide, windows_dir,
};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::ProcessStatus::EnumDeviceDrivers;
use windows::core::{PCWSTR, s};
use winverdict_core::{
    BugCheck, CollectionContext, KernelCrashEvent, KernelTelemetry, PrivilegeLevel, ProbeOutcome,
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
        match query_event_log_xmls("System", &q_whea, 200) {
            Ok(xmls) => {
                let mut shown = 0;
                for xml in &xmls {
                    // Critical (1) and Error (2) are uncorrected, Warning (3) was repaired by the
                    // hardware, and Information (4) only reports that WHEA started.
                    let summary = match event_level(xml) {
                        1 | 2 => {
                            telemetry.whea_error_count_30d += 1;
                            "Uncorrected hardware error"
                        }
                        3 => {
                            telemetry.whea_corrected_count_30d += 1;
                            "Hardware error corrected automatically"
                        }
                        _ => continue,
                    };
                    if shown < 4 {
                        events.push(parse_kernel_event(xml, "WHEA-Logger", summary));
                        shown += 1;
                    }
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
                let mut event = parse_kernel_event(
                    xml,
                    "Kernel-Power",
                    "Unexpected shutdown or reboot (Event 41), no crash code recorded",
                );
                event.bug_check = power_loss_bug_check(xml);
                if let Some(bug_check) = &event.bug_check {
                    event.summary = format!("Unexpected reboot after bug check {bug_check}");
                }
                events.push(event);
            }
        }

        // BugCheck Event 1001 (BSOD)
        let q_bsod = format!(
            "*[System[(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] or Provider[@Name='BugCheck']) and EventID=1001 and TimeCreated[timediff(@SystemTime) <= {THIRTY_DAYS_MS}]]]"
        );
        if let Ok(xmls) = query_event_log_xmls("System", &q_bsod, 20) {
            telemetry.bugcheck_count_30d = xmls.len() as u32;
            for xml in xmls.iter().take(4) {
                let mut event = parse_kernel_event(
                    xml,
                    "BugCheck",
                    "System bugcheck / BSOD recorded (Event 1001)",
                );
                event.bug_check = extract_xml_positional_data(xml)
                    .iter()
                    .find_map(|text| parse_bug_check(text));
                if let Some(bug_check) = &event.bug_check {
                    event.summary = format!("Windows crashed with bug check {bug_check}");
                }
                events.push(event);
            }
        }

        events.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
        events.truncate(10);
        telemetry.recent_kernel_events = events;
    }

    // 5. Recent Minidump & LiveKernelReports file counts (30 days)
    let windows = windows_dir();
    telemetry.minidump_count_30d = count_recent_dumps(&windows.join("Minidump"), 0);
    telemetry.live_kernel_report_count_30d =
        count_recent_dumps(&windows.join("LiveKernelReports"), 0);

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
    let event_id = extract_xml_event_id(xml).unwrap_or(0);
    let timestamp = extract_xml_time_created(xml);
    KernelCrashEvent {
        provider,
        event_id,
        timestamp,
        summary: fallback_summary.to_string(),
        bug_check: None,
    }
}

/// Parses `0x00000113 (0x19, 0x2, 0x10de, 0x1c8d)`, the first value of event 1001.
fn parse_bug_check(text: &str) -> Option<BugCheck> {
    let hex = |text: &str| u64::from_str_radix(text.trim().strip_prefix("0x")?, 16).ok();
    let (code, parameters) = text.split_once('(')?;
    Some(BugCheck {
        code: u32::try_from(hex(code)?).ok()?,
        parameters: parameters
            .trim_end()
            .strip_suffix(')')?
            .split(',')
            .map(hex)
            .collect::<Option<_>>()?,
    })
}

/// Event 41 stores the code as a decimal number, or 0 if Windows did not crash.
fn power_loss_bug_check(xml: &str) -> Option<BugCheck> {
    let code = u32::try_from(extract_xml_data_u64(xml, "BugcheckCode")?).ok()?;
    let parameters = (1..=4).map_while(|n| {
        let text = extract_xml_data_by_name(xml, &format!("BugcheckParameter{n}"))?;
        u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
    });
    (code != 0).then(|| BugCheck {
        code,
        parameters: parameters.collect(),
    })
}

fn event_level(xml: &str) -> u32 {
    extract_xml_tag_text(xml, "Level")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn count_recent_dumps(dir: &Path, depth: u32) -> u32 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut count = 0u32;
    for entry in entries.flatten() {
        let path = entry.path();
        // `file_type` does not follow links, so a junction cannot cause endless recursion.
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            if depth < 4 {
                count = count.saturating_add(count_recent_dumps(&path, depth + 1));
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_codes_are_read_from_both_events() {
        let text = "0x00000113 (0x0000000000000019, 0x0000000000000002, 0x00000000000010de, 0x0000000000001c8d)";
        let bug_check = parse_bug_check(text).unwrap();
        assert_eq!(bug_check.parameters, [0x19, 2, 0x10de, 0x1c8d]);
        assert_eq!(bug_check.to_string(), "0x113 VIDEO_DXGKRNL_FATAL_ERROR");

        let xml = "<EventData><Data Name='BugcheckCode'>275</Data><Data Name='BugcheckParameter1'>0x19</Data><Data Name='BugcheckParameter2'>0x2</Data><Data Name='BugcheckParameter3'>0x10de</Data><Data Name='BugcheckParameter4'>0x1c8d</Data></EventData>";
        assert_eq!(power_loss_bug_check(xml), Some(bug_check));
        assert_eq!(power_loss_bug_check(&xml.replace("275", "0")), None);
        for damaged in [
            "",
            "0x113",
            "0x113 (",
            "0x113 (0x1, z)",
            "0xfffffffff (0x1)",
            r"C:\a (1).dmp",
        ] {
            assert_eq!(parse_bug_check(damaged), None);
        }
    }
}

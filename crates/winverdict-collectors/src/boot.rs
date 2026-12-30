use crate::win32::{
    OwnedEvtHandle, OwnedScHandle, enum_reg_string_values, from_pwstr, read_reg_binary, to_wide,
};
use chrono::{DateTime, Utc};
use std::path::PathBuf;
use std::time::Instant;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
    CoUninitialize,
};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml,
};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows::Win32::System::Services::{
    ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
    QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_AUTO_START, SERVICE_QUERY_CONFIG, SERVICE_RUNNING, SERVICE_STATE_ALL, SERVICE_WIN32,
};
use windows::Win32::System::TaskScheduler::{
    IExecAction, ITaskFolder, ITaskService, TASK_ACTION_EXEC, TASK_ACTION_TYPE, TASK_TRIGGER_BOOT,
    TASK_TRIGGER_LOGON, TASK_TRIGGER_TYPE2, TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{
    FOLDERID_CommonStartup, FOLDERID_Startup, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::{BSTR, Interface, PCWSTR};
use winverdict_core::{
    BootDegradationEvent, BootTelemetry, CollectionContext, PrivilegeLevel, ProbeOutcome,
    ScheduledTaskEntry, ServiceEntry, StartupItem, StartupSource,
};

pub fn collect(ctx: &CollectionContext) -> ProbeOutcome<BootTelemetry> {
    let start = Instant::now();
    let mut telemetry = BootTelemetry::default();
    let mut notes = Vec::new();

    // 1. Diagnostics-Performance Event Log (Event ID 100 & 101)
    match query_boot_events() {
        Ok((total, main, post, ts, degradations)) => {
            telemetry.last_boot_total_ms = total;
            telemetry.main_path_boot_ms = main;
            telemetry.post_boot_ms = post;
            telemetry.last_boot_time = ts;
            telemetry.boot_degradations = degradations;
        }
        Err(msg) => notes.push(msg),
    }

    if ctx.is_cancelled() {
        return ProbeOutcome::failed(start.elapsed().as_millis() as u64, "Scan cancelled.");
    }

    // 2. Registry Run & Startup Folders
    telemetry.startup_items = collect_startup_items();

    // 3. Third-Party Auto-Start Services
    telemetry.third_party_auto_services = collect_third_party_auto_services();

    // 4. Third-Party Scheduled Tasks (Logon / Boot / Frequent Repeating)
    match collect_scheduled_tasks() {
        Ok(tasks) => telemetry.scheduled_tasks = tasks,
        Err(msg) => notes.push(msg),
    }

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

type BootEventsResult = (
    Option<u64>,
    Option<u64>,
    Option<u64>,
    Option<DateTime<Utc>>,
    Vec<BootDegradationEvent>,
);

fn query_boot_events() -> Result<BootEventsResult, String> {
    let channel = to_wide("Microsoft-Windows-Diagnostics-Performance/Operational");

    // Query latest Event ID 100 (Boot Performance Summary)
    let q100 = to_wide("*[System[(EventID=100)]]");
    let mut last_total = None;
    let mut last_main = None;
    let mut last_post = None;
    let mut last_time = None;

    let h100 = unsafe {
        EvtQuery(
            None,
            PCWSTR(channel.as_ptr()),
            PCWSTR(q100.as_ptr()),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    };

    match h100 {
        Ok(handle) => {
            let _guard = OwnedEvtHandle(handle);
            let mut events = [0isize; 1];
            let mut returned = 0u32;
            let ok = unsafe { EvtNext(handle, &mut events, 2000, 0, &mut returned) };
            if ok.is_ok() && returned > 0 {
                let ev = OwnedEvtHandle(EVT_HANDLE(events[0]));
                if let Some(xml) = render_event_xml(ev.0) {
                    last_total = extract_xml_data_u64(&xml, "BootTime");
                    last_main = extract_xml_data_u64(&xml, "MainPathBootTime");
                    last_post = extract_xml_data_u64(&xml, "BootPostBootTime");
                    last_time = extract_xml_time_created(&xml);
                }
            }
        }
        Err(_) => {
            return Err(
                "Could not query Diagnostics-Performance Event Log (run as Administrator if restricted)."
                    .to_string(),
            );
        }
    }

    // Query up to 15 most recent Event ID 101 records (App Boot Degradation)
    let q101 = to_wide("*[System[(EventID=101)]]");
    let mut degradations = Vec::new();
    if let Ok(handle) = unsafe {
        EvtQuery(
            None,
            PCWSTR(channel.as_ptr()),
            PCWSTR(q101.as_ptr()),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    } {
        let _guard = OwnedEvtHandle(handle);
        let mut events = [0isize; 15];
        let mut returned = 0u32;
        if unsafe { EvtNext(handle, &mut events, 2000, 0, &mut returned) }.is_ok() {
            for &raw in &events[..returned as usize] {
                let ev = OwnedEvtHandle(EVT_HANDLE(raw));
                if let Some(xml) = render_event_xml(ev.0) {
                    let name = extract_xml_data_str(&xml, "FriendlyName")
                        .or_else(|| extract_xml_data_str(&xml, "Name"))
                        .unwrap_or_else(|| "Unknown Application".to_string());
                    let path = extract_xml_data_str(&xml, "FilePath");
                    let total_time_ms = extract_xml_data_u64(&xml, "TotalTime").unwrap_or(0);
                    let degradation_ms = extract_xml_data_u64(&xml, "DegradationTime").unwrap_or(0);
                    let timestamp = extract_xml_time_created(&xml);
                    if degradation_ms > 0 {
                        degradations.push(BootDegradationEvent {
                            name,
                            path,
                            total_time_ms,
                            degradation_ms,
                            timestamp,
                        });
                    }
                }
            }
        }
    }

    degradations.sort_by_key(|a| std::cmp::Reverse(a.degradation_ms));
    Ok((last_total, last_main, last_post, last_time, degradations))
}

fn render_event_xml(event: EVT_HANDLE) -> Option<String> {
    let mut used = 0u32;
    let mut prop_count = 0u32;
    let _ = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            0,
            None,
            &mut used,
            &mut prop_count,
        )
    };
    if used == 0 {
        return None;
    }
    let mut buf = vec![0u16; (used as usize).div_ceil(2)];
    let ok = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr() as *mut _),
            &mut used,
            &mut prop_count,
        )
    };
    if ok.is_ok() {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..len]))
    } else {
        None
    }
}

fn extract_xml_data_str(xml: &str, name: &str) -> Option<String> {
    let needle = format!("Name='{name}'>");
    let needle_dq = format!("Name=\"{name}\">");
    let start_idx = xml
        .find(&needle)
        .map(|i| i + needle.len())
        .or_else(|| xml.find(&needle_dq).map(|i| i + needle_dq.len()))?;
    let rest = &xml[start_idx..];
    let end_idx = rest.find("</Data>")?;
    let val = rest[..end_idx].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_xml_data_u64(xml: &str, name: &str) -> Option<u64> {
    extract_xml_data_str(xml, name)?.parse::<u64>().ok()
}

fn extract_xml_time_created(xml: &str) -> Option<DateTime<Utc>> {
    let needle = "SystemTime='";
    let needle_dq = "SystemTime=\"";
    let (start_idx, quote) = if let Some(i) = xml.find(needle) {
        (i + needle.len(), '\'')
    } else {
        let i = xml.find(needle_dq)?;
        (i + needle_dq.len(), '"')
    };
    let rest = &xml[start_idx..];
    let end_idx = rest.find(quote)?;
    DateTime::parse_from_rfc3339(&rest[..end_idx])
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn is_startup_approved(
    root: windows::Win32::System::Registry::HKEY,
    approved_subkey: &str,
    name: &str,
) -> bool {
    match read_reg_binary(root, approved_subkey, name) {
        // Windows stores a 12-byte StartupApproved flag: first byte 0x02 or 0x06 means enabled.
        Some(bytes) if !bytes.is_empty() => bytes[0] == 0x02 || bytes[0] == 0x06,
        _ => true,
    }
}

fn collect_startup_items() -> Vec<StartupItem> {
    let mut items = Vec::new();

    let reg_sources = [
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            StartupSource::HkcuRun,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            StartupSource::HklmRun,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            StartupSource::HklmWow64Run,
        ),
    ];

    for (root, subkey, approved, source) in reg_sources {
        for (name, command) in enum_reg_string_values(root, subkey) {
            let enabled = is_startup_approved(root, approved, &name);
            items.push(StartupItem {
                name,
                command,
                source: source.clone(),
                enabled,
            });
        }
    }

    // Known Startup Folders
    for (folder_id, root, approved, source) in [
        (
            FOLDERID_Startup,
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            StartupSource::UserStartupFolder,
        ),
        (
            FOLDERID_CommonStartup,
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            StartupSource::CommonStartupFolder,
        ),
    ] {
        if let Some(dir) = get_known_folder(&folder_id)
            && let Ok(entries) = std::fs::read_dir(&dir)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let enabled = is_startup_approved(root, approved, &fname);
                items.push(StartupItem {
                    name: fname,
                    command: path.to_string_lossy().to_string(),
                    source: source.clone(),
                    enabled,
                });
            }
        }
    }

    items
}

fn get_known_folder(folder_id: &windows::core::GUID) -> Option<PathBuf> {
    unsafe {
        let raw = SHGetKnownFolderPath(folder_id, KF_FLAG_DEFAULT, None).ok()?;
        let s = from_pwstr(raw);
        CoTaskMemFree(Some(raw.0 as *const _));
        if s.is_empty() {
            None
        } else {
            Some(PathBuf::from(s))
        }
    }
}

fn collect_third_party_auto_services() -> Vec<ServiceEntry> {
    let mut results = Vec::new();
    let Ok(scm) =
        (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) })
    else {
        return results;
    };
    let _scm_guard = OwnedScHandle(scm);

    let mut bytes_needed = 0u32;
    let mut count = 0u32;
    let mut resume = 0u32;

    let _ = unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            None,
            &mut bytes_needed,
            &mut count,
            Some(&mut resume),
            PCWSTR::null(),
        )
    };
    if bytes_needed == 0 {
        return results;
    }

    let mut buf = vec![0u8; bytes_needed as usize];
    let ok = unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            Some(&mut buf),
            &mut bytes_needed,
            &mut count,
            Some(&mut resume),
            PCWSTR::null(),
        )
    };
    if ok.is_err() {
        return results;
    }

    let entries = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
            count as usize,
        )
    };

    for svc in entries {
        let svc_name = unsafe { from_pwstr(svc.lpServiceName) };
        let disp_name = unsafe { from_pwstr(svc.lpDisplayName) };
        let running = svc.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING;

        let Ok(hsvc) =
            (unsafe { OpenServiceW(scm, PCWSTR(svc.lpServiceName.0), SERVICE_QUERY_CONFIG) })
        else {
            continue;
        };
        let _svc_guard = OwnedScHandle(hsvc);

        let mut cfg_needed = 0u32;
        let _ = unsafe { QueryServiceConfigW(hsvc, None, 0, &mut cfg_needed) };
        if cfg_needed == 0 {
            continue;
        }
        let mut cfg_buf = vec![0u8; cfg_needed as usize];
        let cfg_ptr = cfg_buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
        if unsafe { QueryServiceConfigW(hsvc, Some(cfg_ptr), cfg_needed, &mut cfg_needed) }.is_err()
        {
            continue;
        }
        let cfg = unsafe { &*cfg_ptr };
        if cfg.dwStartType != SERVICE_AUTO_START {
            continue;
        }

        let bin_path = unsafe { from_pwstr(cfg.lpBinaryPathName) };
        let lower = bin_path.to_ascii_lowercase();
        // Exclude built-in Windows System32 / SysWOW64 / WindowsApps services
        let is_windows_core = lower.contains(r"\windows\system32\")
            || lower.contains(r"\windows\syswow64\")
            || lower.contains(r"%systemroot%\system32\")
            || lower.contains(r"c:\windows\servicing\")
            || lower.contains(r"programdata\microsoft\windows defender\");

        if !is_windows_core && !bin_path.is_empty() {
            results.push(ServiceEntry {
                service_name: svc_name,
                display_name: disp_name,
                binary_path: bin_path,
                running,
            });
        }
    }

    results.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    results
}

fn collect_scheduled_tasks() -> Result<Vec<ScheduledTaskEntry>, String> {
    struct ComGuard;
    impl Drop for ComGuard {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }

    let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let _com_guard = if hr.is_ok() { Some(ComGuard) } else { None };

    let service: ITaskService = unsafe {
        CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
            .map_err(|_| "Could not initialize Windows Task Scheduler COM service.".to_string())?
    };

    unsafe {
        service
            .Connect(
                &VARIANT::default(),
                &VARIANT::default(),
                &VARIANT::default(),
                &VARIANT::default(),
            )
            .map_err(|_| "Failed to connect to Windows Task Scheduler.".to_string())?;
    }

    let root = unsafe {
        service
            .GetFolder(&BSTR::from(r"\"))
            .map_err(|_| "Failed to open root Task Scheduler folder.".to_string())?
    };

    let mut tasks = Vec::new();
    walk_task_folder(&root, &mut tasks);
    Ok(tasks)
}

fn walk_task_folder(folder: &ITaskFolder, out: &mut Vec<ScheduledTaskEntry>) {
    let folder_path = unsafe {
        folder
            .Path()
            .map(|b| b.display().to_string())
            .unwrap_or_default()
    };
    // Skip Microsoft's built-in Windows OS task subtree to isolate third-party persistence.
    if folder_path.eq_ignore_ascii_case(r"\Microsoft\Windows")
        || folder_path
            .to_ascii_lowercase()
            .starts_with(r"\microsoft\windows\")
    {
        return;
    }

    if let Ok(collection) = unsafe { folder.GetTasks(0) } {
        let count = unsafe { collection.Count().unwrap_or(0) };
        for i in 1..=count {
            let Ok(task) = (unsafe { collection.get_Item(&VARIANT::from(i)) }) else {
                continue;
            };
            let enabled = unsafe { task.Enabled().map(|b| b.as_bool()).unwrap_or(false) };
            let name = unsafe {
                task.Name()
                    .map(|b| b.display().to_string())
                    .unwrap_or_default()
            };
            let path = unsafe {
                task.Path()
                    .map(|b| b.display().to_string())
                    .unwrap_or_default()
            };

            let Ok(def) = (unsafe { task.Definition() }) else {
                continue;
            };

            let mut triggers_desc = Vec::new();
            let mut min_repeat: Option<u32> = None;
            let mut interesting = false;

            if let Ok(triggers) = unsafe { def.Triggers() } {
                let mut tcount = 0i32;
                let _ = unsafe { triggers.Count(&mut tcount) };
                for ti in 1..=tcount {
                    let Ok(tr) = (unsafe { triggers.get_Item(ti) }) else {
                        continue;
                    };
                    let mut ttype = TASK_TRIGGER_TYPE2::default();
                    if unsafe { tr.Type(&mut ttype) }.is_ok() {
                        if ttype == TASK_TRIGGER_LOGON {
                            triggers_desc.push("At Logon".to_string());
                            interesting = true;
                        } else if ttype == TASK_TRIGGER_BOOT {
                            triggers_desc.push("At Boot".to_string());
                            interesting = true;
                        }
                    }
                    if let Ok(rep) = unsafe { tr.Repetition() } {
                        let mut interval_bstr = BSTR::new();
                        if unsafe { rep.Interval(&mut interval_bstr) }.is_ok() {
                            let s = interval_bstr.display().to_string();
                            if let Some(mins) = parse_iso8601_minutes(&s) {
                                interesting = true;
                                triggers_desc.push(format!("Repeats every {mins}m"));
                                min_repeat = Some(min_repeat.map_or(mins, |m| m.min(mins)));
                            }
                        }
                    }
                }
            }

            if !interesting {
                continue;
            }

            let mut cmd = String::new();
            if let Ok(actions) = unsafe { def.Actions() } {
                let mut acount = 0i32;
                let _ = unsafe { actions.Count(&mut acount) };
                for ai in 1..=acount {
                    if let Ok(act) = unsafe { actions.get_Item(ai) } {
                        let mut atype = TASK_ACTION_TYPE::default();
                        if unsafe { act.Type(&mut atype) }.is_ok()
                            && atype == TASK_ACTION_EXEC
                            && let Ok(exec) = act.cast::<IExecAction>()
                        {
                            let mut p_bstr = BSTR::new();
                            let mut a_bstr = BSTR::new();
                            let _ = unsafe { exec.Path(&mut p_bstr) };
                            let _ = unsafe { exec.Arguments(&mut a_bstr) };
                            let p = p_bstr.display().to_string();
                            let a = a_bstr.display().to_string();
                            cmd = if a.is_empty() { p } else { format!("{p} {a}") };
                            break;
                        }
                    }
                }
            }

            out.push(ScheduledTaskEntry {
                name,
                path,
                trigger_summary: triggers_desc.join(", "),
                repeat_interval_minutes: min_repeat,
                command: cmd,
                enabled,
            });
        }
    }

    if let Ok(subfolders) = unsafe { folder.GetFolders(0) } {
        let count = unsafe { subfolders.Count().unwrap_or(0) };
        for i in 1..=count {
            if let Ok(sub) = unsafe { subfolders.get_Item(&VARIANT::from(i)) } {
                walk_task_folder(&sub, out);
            }
        }
    }
}

/// Parses Windows Task Scheduler ISO-8601 durations like `PT5M`, `PT15M`, `PT1H`.
fn parse_iso8601_minutes(iso: &str) -> Option<u32> {
    let s = iso.trim();
    if !s.starts_with("PT") {
        return None;
    }
    let body = &s[2..];
    let mut total_mins = 0u32;
    let mut num_buf = String::new();
    for ch in body.chars() {
        if ch.is_ascii_digit() {
            num_buf.push(ch);
        } else {
            let val: u32 = num_buf.parse().ok()?;
            num_buf.clear();
            match ch {
                'H' => total_mins = total_mins.saturating_add(val.saturating_mul(60)),
                'M' => total_mins = total_mins.saturating_add(val),
                'S' => {
                    if val >= 30 {
                        total_mins = total_mins.saturating_add(1);
                    }
                }
                _ => return None,
            }
        }
    }
    if total_mins > 0 {
        Some(total_mins)
    } else {
        None
    }
}

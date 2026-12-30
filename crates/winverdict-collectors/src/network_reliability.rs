use crate::win32::{
    PdhQuery, extract_xml_positional_data, extract_xml_tag_text, extract_xml_time_created,
    from_wide_slice, query_event_log_xmls,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::AF_INET;
use winverdict_core::{
    AppReliabilityCluster, CollectionContext, NetworkAdapterInfo, NetworkReliabilityTelemetry,
    PrivilegeLevel, ProbeOutcome, ProcessTelemetry,
};

const FOURTEEN_DAYS_MS: u64 = 14 * 24 * 3600 * 1000;
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_IEEE80211: u32 = 71;

pub fn collect(
    ctx: &CollectionContext,
    process_telemetry: Option<&ProcessTelemetry>,
) -> ProbeOutcome<NetworkReliabilityTelemetry> {
    let start = Instant::now();
    let mut telemetry = NetworkReliabilityTelemetry {
        adapters: collect_network_adapters(),
        active_tcp_connections: count_active_tcp_connections(),
        ..Default::default()
    };

    // 3. Live Aggregate Network Throughput via PDH
    if !ctx.is_cancelled() {
        telemetry.network_bytes_per_sec = sample_network_throughput();
    }

    // 4. 14-day Storage Controller / Disk I/O Errors (Events 7, 51, 55, 153)
    if !ctx.is_cancelled() {
        let q_disk = format!(
            "*[System[(Provider[@Name='disk'] or Provider[@Name='Ntfs'] or Provider[@Name='storahci'] or Provider[@Name='stornvme']) and (EventID=7 or EventID=51 or EventID=55 or EventID=153) and TimeCreated[timediff(@SystemTime) <= {FOURTEEN_DAYS_MS}]]]"
        );
        if let Ok(xmls) = query_event_log_xmls("System", &q_disk, 50) {
            telemetry.disk_error_events_14d = xmls.len() as u32;
        }
    }

    // 5. 14-day Application Crash & Hang Storms (Application Events 1000 & 1002)
    if !ctx.is_cancelled() {
        telemetry.app_reliability_clusters = collect_app_reliability_clusters();
    }

    // 6. Windows Defender (MsMpEng.exe) & WSL2 (vmmem / .wslconfig) Subsystem Audit
    if let Some(procs) = process_telemetry {
        if let Some(def) = procs
            .processes
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case("MsMpEng.exe"))
        {
            telemetry.defender_cpu_pct = Some(def.cpu_pct);
            telemetry.defender_io_bytes_per_sec =
                Some(def.io_read_bytes_per_sec + def.io_write_bytes_per_sec);
        }

        let wsl_bytes: u64 = procs
            .processes
            .iter()
            .filter(|p| {
                p.name.eq_ignore_ascii_case("vmmem")
                    || p.name.eq_ignore_ascii_case("vmmem.exe")
                    || p.name.eq_ignore_ascii_case("vmmemWSL")
                    || p.name.eq_ignore_ascii_case("vmmemWSL.exe")
            })
            .map(|p| p.private_bytes.max(p.working_set_bytes))
            .sum();
        if wsl_bytes > 0 {
            telemetry.wsl_memory_bytes = Some(wsl_bytes);
        }
    }

    inspect_wslconfig(&mut telemetry);

    ProbeOutcome::ok(
        telemetry,
        start.elapsed().as_millis() as u64,
        PrivilegeLevel::Standard,
    )
}

fn collect_network_adapters() -> Vec<NetworkAdapterInfo> {
    struct OwnedMibTable(*mut MIB_IF_TABLE2);
    impl Drop for OwnedMibTable {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { FreeMibTable(self.0 as *const _) };
            }
        }
    }

    let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIfTable2(&mut table_ptr) }.is_err() || table_ptr.is_null() {
        return Vec::new();
    }
    let _guard = OwnedMibTable(table_ptr);

    let count = unsafe { (*table_ptr).NumEntries as usize };
    let rows = unsafe {
        std::slice::from_raw_parts((*table_ptr).Table.as_ptr() as *const MIB_IF_ROW2, count)
    };

    let mut adapters = Vec::new();
    for row in rows {
        let is_eth = row.Type == IF_TYPE_ETHERNET_CSMACD;
        let is_wifi = row.Type == IF_TYPE_IEEE80211;
        if !is_eth && !is_wifi {
            continue;
        }
        // Only inspect physical hardware interfaces that are operational
        let is_hw = (row.InterfaceAndOperStatusFlags._bitfield & 0x01) != 0;
        let is_up = row.OperStatus == IfOperStatusUp;
        if !is_hw || !is_up {
            continue;
        }

        let alias = from_wide_slice(&row.Alias);
        let description = from_wide_slice(&row.Description);
        let lower_desc = description.to_ascii_lowercase();
        if lower_desc.contains("virtual")
            || lower_desc.contains("hyper-v")
            || lower_desc.contains("loopback")
            || lower_desc.contains("vpn")
            || lower_desc.contains("wintun")
        {
            continue;
        }

        let link_speed_mbps = if row.TransmitLinkSpeed == u64::MAX {
            0
        } else {
            row.TransmitLinkSpeed / 1_000_000
        };

        adapters.push(NetworkAdapterInfo {
            alias,
            description,
            is_up,
            is_wireless: is_wifi,
            link_speed_mbps,
            in_errors: row.InErrors,
            in_discards: row.InDiscards,
            out_errors: row.OutErrors,
            out_discards: row.OutDiscards,
        });
    }

    adapters
}

fn count_active_tcp_connections() -> usize {
    let mut size = 0u32;
    let _ = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if size < std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() as u32 {
        return 0;
    }

    let mut buf = vec![0u8; size as usize];
    let ret = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if ret == 0 {
        let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
        table.dwNumEntries as usize
    } else {
        0
    }
}

fn sample_network_throughput() -> Option<f64> {
    let mut q = PdhQuery::open().ok()?;
    let c = q
        .add_english_counter(r"\Network Interface(*)\Bytes Total/sec")
        .ok()?;
    q.collect().ok()?;
    std::thread::sleep(Duration::from_millis(350));
    q.collect().ok()?;
    q.read_f64(c).map(|v| v.max(0.0))
}

fn collect_app_reliability_clusters() -> Vec<AppReliabilityCluster> {
    let xpath = format!(
        "*[System[(Provider[@Name='Application Error'] and EventID=1000 or Provider[@Name='Application Hang'] and EventID=1002) and TimeCreated[timediff(@SystemTime) <= {FOURTEEN_DAYS_MS}]]]"
    );
    let Ok(xmls) = query_event_log_xmls("Application", &xpath, 80) else {
        return Vec::new();
    };

    let mut map: BTreeMap<String, AppReliabilityCluster> = BTreeMap::new();
    for xml in &xmls {
        let event_id = extract_xml_tag_text(xml, "EventID")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let data = extract_xml_positional_data(xml);
        let app_name = data
            .first()
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Unknown Application".to_string());
        let ts = extract_xml_time_created(xml);

        let entry = map
            .entry(app_name.clone())
            .or_insert_with(|| AppReliabilityCluster {
                app_name,
                crash_count_14d: 0,
                hang_count_14d: 0,
                latest_timestamp: ts,
            });

        if event_id == 1000 {
            entry.crash_count_14d += 1;
        } else if event_id == 1002 {
            entry.hang_count_14d += 1;
        }
        if ts > entry.latest_timestamp {
            entry.latest_timestamp = ts;
        }
    }

    let mut clusters: Vec<AppReliabilityCluster> = map.into_values().collect();
    clusters.sort_by_key(|c| std::cmp::Reverse(c.crash_count_14d + c.hang_count_14d));
    clusters.truncate(12);
    clusters
}

fn inspect_wslconfig(out: &mut NetworkReliabilityTelemetry) {
    let Ok(profile) = std::env::var("USERPROFILE") else {
        return;
    };
    let path = PathBuf::from(profile).join(".wslconfig");
    let Ok(content) = std::fs::read_to_string(&path) else {
        return;
    };
    out.wslconfig_exists = true;
    parse_wslconfig_str(&content, out);
}

/// Pure `.wslconfig` parser separated for deterministic unit testing.
pub fn parse_wslconfig_str(content: &str, out: &mut NetworkReliabilityTelemetry) {
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "memory" && !val.is_empty() {
            out.wslconfig_memory_cap = Some(val);
        } else if key == "automemoryreclaim" && !val.is_empty() {
            out.wslconfig_auto_reclaim = Some(val);
        }
    }
}

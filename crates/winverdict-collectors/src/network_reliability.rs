use crate::win32::{
    AlignedBuf, extract_xml_data_by_name, extract_xml_event_id, extract_xml_positional_data,
    extract_xml_time_created, from_wide_slice, query_event_log_xmls,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    MIB_TCP_STATE_ESTAB, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NdisPhysicalMediumBluetooth};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use winverdict_core::{
    AppReliabilityCluster, CollectionContext, NetworkAdapterInfo, NetworkReliabilityTelemetry,
    PrivilegeLevel, ProbeOutcome, ProcessTelemetry,
};

const FOURTEEN_DAYS_MS: u64 = 14 * 24 * 3600 * 1000;
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_IEEE80211: u32 = 71;
/// Bits of `MIB_IF_ROW2::InterfaceAndOperStatusFlags`.
const IF_FLAG_HARDWARE: u8 = 0x01;
const IF_FLAG_FILTER: u8 = 0x02;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

struct InterfaceSample {
    index: u32,
    octets: u64,
    info: NetworkAdapterInfo,
}

pub fn collect(
    ctx: &CollectionContext,
    process_telemetry: Option<&ProcessTelemetry>,
) -> ProbeOutcome<NetworkReliabilityTelemetry> {
    let start = Instant::now();
    let first = sample_interfaces();
    let first_at = Instant::now();
    let mut telemetry = NetworkReliabilityTelemetry {
        active_tcp_connections: count_active_tcp_connections(),
        ..Default::default()
    };

    // 4. 14-day Storage Controller / Disk I/O Errors (Events 7, 51, 55, 153)
    if !ctx.is_cancelled() {
        let q_disk = format!(
            "*[System[(Provider[@Name='disk'] or Provider[@Name='Ntfs'] or Provider[@Name='Microsoft-Windows-Ntfs'] or Provider[@Name='storahci'] or Provider[@Name='stornvme']) and (EventID=7 or EventID=51 or EventID=55 or EventID=153) and TimeCreated[timediff(@SystemTime) <= {FOURTEEN_DAYS_MS}]]]"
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

    // 7. Physical adapters and their aggregate throughput since the start of this probe
    if !ctx.is_cancelled() {
        std::thread::sleep(Duration::from_millis(500).saturating_sub(first_at.elapsed()));
    }
    let last = sample_interfaces();
    telemetry.network_bytes_per_sec = throughput(&first, &last, first_at.elapsed().as_secs_f64());
    telemetry.adapters = last.into_iter().map(|i| i.info).collect();

    ProbeOutcome::ok(
        telemetry,
        start.elapsed().as_millis() as u64,
        PrivilegeLevel::Standard,
    )
}

fn sample_interfaces() -> Vec<InterfaceSample> {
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

    let rows = unsafe {
        std::slice::from_raw_parts(
            (*table_ptr).Table.as_ptr(),
            (*table_ptr).NumEntries as usize,
        )
    };
    rows.iter().filter_map(physical_interface).collect()
}

/// Keeps operational Ethernet and Wi-Fi hardware and drops filter, virtual and Bluetooth
/// interfaces.
fn physical_interface(row: &MIB_IF_ROW2) -> Option<InterfaceSample> {
    let is_wireless = row.Type == IF_TYPE_IEEE80211;
    let flags = row.InterfaceAndOperStatusFlags._bitfield;
    let is_hardware = flags & IF_FLAG_HARDWARE != 0 && flags & IF_FLAG_FILTER == 0;
    if (!is_wireless && row.Type != IF_TYPE_ETHERNET_CSMACD)
        || !is_hardware
        || row.OperStatus != IfOperStatusUp
        || row.PhysicalMediumType == NdisPhysicalMediumBluetooth
    {
        return None;
    }

    let description = from_wide_slice(&row.Description);
    let lower = description.to_ascii_lowercase();
    if ["virtual", "hyper-v", "loopback", "vpn", "wintun"]
        .iter()
        .any(|word| lower.contains(word))
    {
        return None;
    }

    Some(InterfaceSample {
        index: row.InterfaceIndex,
        octets: row.InOctets.saturating_add(row.OutOctets),
        info: NetworkAdapterInfo {
            alias: from_wide_slice(&row.Alias),
            description,
            is_up: true,
            is_wireless,
            link_speed_mbps: match row.TransmitLinkSpeed {
                u64::MAX => 0,
                bits => bits / 1_000_000,
            },
            in_errors: row.InErrors,
            in_discards: row.InDiscards,
            out_errors: row.OutErrors,
            out_discards: row.OutDiscards,
            in_packets: Some(row.InUcastPkts.saturating_add(row.InNUcastPkts)),
            out_packets: Some(row.OutUcastPkts.saturating_add(row.OutNUcastPkts)),
        },
    })
}

/// Bytes per second across all physical adapters between two samples.
fn throughput(before: &[InterfaceSample], after: &[InterfaceSample], secs: f64) -> Option<f64> {
    if after.is_empty() || secs <= 0.0 {
        return None;
    }
    let bytes: u64 = after
        .iter()
        .filter_map(|a| {
            let b = before.iter().find(|b| b.index == a.index)?;
            Some(a.octets.saturating_sub(b.octets))
        })
        .sum();
    Some(bytes as f64 / secs)
}

/// Fetches the raw TCP owner table of one address family.
fn query_tcp_table(family: u32) -> Option<AlignedBuf> {
    let mut size = 32 * 1024u32;
    for _ in 0..4 {
        let mut buf = AlignedBuf::new(size as usize);
        let status = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr()),
                &mut size,
                false,
                family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        match status {
            0 => return Some(buf),
            // The table can grow between two calls, so ask for more than was reported.
            ERROR_INSUFFICIENT_BUFFER => size += 8 * 1024,
            _ => return None,
        }
    }
    None
}

/// Counts established IPv4 and IPv6 connections; listeners and closing sockets are not active.
fn count_active_tcp_connections() -> usize {
    let established = MIB_TCP_STATE_ESTAB.0 as u32;
    let mut count = 0;
    if let Some(buf) = query_tcp_table(AF_INET.0.into()) {
        let rows = unsafe {
            let table = buf.as_ptr::<MIB_TCPTABLE_OWNER_PID>();
            std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize)
        };
        count += rows.iter().filter(|r| r.dwState == established).count();
    }
    if let Some(buf) = query_tcp_table(AF_INET6.0.into()) {
        let rows = unsafe {
            let table = buf.as_ptr::<MIB_TCP6TABLE_OWNER_PID>();
            std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize)
        };
        count += rows.iter().filter(|r| r.dwState == established).count();
    }
    count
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
        let event_id = extract_xml_event_id(xml).unwrap_or(0);
        // Windows 11 names the field; older providers only write positional values.
        let app_name = extract_xml_data_by_name(xml, "AppName")
            .or_else(|| extract_xml_positional_data(xml).into_iter().next())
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

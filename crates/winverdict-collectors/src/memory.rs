use crate::win32::PdhQuery;
use std::time::{Duration, Instant};
use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
use windows::Win32::System::SystemInformation::{
    FIRMWARE_TABLE_PROVIDER, GetSystemFirmwareTable, GlobalMemoryStatusEx, MEMORYSTATUSEX,
};
use winverdict_core::{
    CollectionContext, MemoryDimmInfo, MemoryTelemetry, PrivilegeLevel, ProbeOutcome,
    ProcessResourceOutlier, ProcessTelemetry,
};

pub fn quick_memory_load_pct() -> f64 {
    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    if unsafe { GlobalMemoryStatusEx(&mut mem) }.is_ok() {
        mem.dwMemoryLoad as f64
    } else {
        0.0
    }
}

pub fn collect(
    ctx: &CollectionContext,
    process_telemetry: Option<&ProcessTelemetry>,
) -> ProbeOutcome<MemoryTelemetry> {
    let start = Instant::now();
    let mut telemetry = MemoryTelemetry::default();

    // 1. GlobalMemoryStatusEx
    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    if unsafe { GlobalMemoryStatusEx(&mut mem) }.is_ok() {
        telemetry.total_physical_bytes = mem.ullTotalPhys;
        telemetry.available_physical_bytes = mem.ullAvailPhys;
        telemetry.memory_load_pct = mem.dwMemoryLoad;
    }

    // 2. GetPerformanceInfo (Commit Charge + Kernel Paged / Non-Paged Pools)
    let mut perf = PERFORMANCE_INFORMATION {
        cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    if unsafe { GetPerformanceInfo(&mut perf, perf.cb) }.is_ok() {
        let page_size = perf.PageSize as u64;
        telemetry.commit_total_bytes = (perf.CommitTotal as u64).saturating_mul(page_size);
        telemetry.commit_limit_bytes = (perf.CommitLimit as u64).saturating_mul(page_size);
        telemetry.kernel_paged_bytes = (perf.KernelPaged as u64).saturating_mul(page_size);
        telemetry.kernel_nonpaged_bytes = (perf.KernelNonpaged as u64).saturating_mul(page_size);
        telemetry.system_handle_count = perf.HandleCount;
        telemetry.system_process_count = perf.ProcessCount;
    }

    // 3. PDH Hard Page Faults & Modified Page List
    if !ctx.is_cancelled() {
        collect_pdh_memory(&mut telemetry);
    }

    // 4. Native SMBIOS Type 17 (Memory Device) parser via GetSystemFirmwareTable('RSMB')
    let (total_slots, dimms) = parse_smbios_memory_devices();
    telemetry.total_dimm_slots = total_slots;
    telemetry.smbios_dimms = dimms;

    // 5. Populate Handle / GDI / USER object outliers from live process scan
    if let Some(procs) = process_telemetry {
        let mut outliers: Vec<ProcessResourceOutlier> = procs
            .processes
            .iter()
            .filter(|p| p.handle_count > 5_000 || p.gdi_objects > 1_500 || p.user_objects > 1_500)
            .map(|p| ProcessResourceOutlier {
                pid: p.pid,
                name: p.name.clone(),
                path: p.path.clone(),
                handle_count: p.handle_count,
                gdi_objects: p.gdi_objects,
                user_objects: p.user_objects,
            })
            .collect();
        outliers.sort_by(|a, b| {
            b.handle_count
                .cmp(&a.handle_count)
                .then_with(|| b.gdi_objects.cmp(&a.gdi_objects))
        });
        outliers.truncate(10);
        telemetry.handle_outliers = outliers;
    }

    ProbeOutcome::ok(
        telemetry,
        start.elapsed().as_millis() as u64,
        PrivilegeLevel::Standard,
    )
}

fn collect_pdh_memory(out: &mut MemoryTelemetry) {
    let Ok(mut q) = PdhQuery::open() else {
        return;
    };
    let c_reads = q.add_english_counter(r"\Memory\Page Reads/sec").ok();
    let c_input = q.add_english_counter(r"\Memory\Pages Input/sec").ok();
    let c_mod = q
        .add_english_counter(r"\Memory\Modified Page List Bytes")
        .ok();

    if q.collect().is_err() {
        return;
    }
    std::thread::sleep(Duration::from_millis(400));
    if q.collect().is_err() {
        return;
    }

    out.page_reads_per_sec = c_reads.and_then(|c| q.read_f64(c));
    out.pages_input_per_sec = c_input.and_then(|c| q.read_f64(c));
    out.modified_page_list_bytes = c_mod.and_then(|c| q.read_f64(c)).map(|v| v.max(0.0) as u64);
}

/// Clean-room SMBIOS Type 17 (Memory Device) parser directly over Win32 `GetSystemFirmwareTable`.
fn parse_smbios_memory_devices() -> (Option<usize>, Vec<MemoryDimmInfo>) {
    // 'RSMB' big-endian signature = 0x52534D42
    let provider = FIRMWARE_TABLE_PROVIDER(u32::from_be_bytes(*b"RSMB"));
    let size = unsafe { GetSystemFirmwareTable(provider, 0, None) };
    if size <= 8 {
        return (None, Vec::new());
    }

    let mut raw = vec![0u8; size as usize];
    let written = unsafe { GetSystemFirmwareTable(provider, 0, Some(&mut raw)) };
    if written <= 8 {
        return (None, Vec::new());
    }

    parse_smbios_table_bytes(&raw[..written as usize])
}

/// Pure parser separated so it can be unit-tested cleanly on raw SMBIOS byte fixtures.
pub fn parse_smbios_table_bytes(raw: &[u8]) -> (Option<usize>, Vec<MemoryDimmInfo>) {
    if raw.len() < 8 {
        return (None, Vec::new());
    }
    let table_len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let table = &raw[8..raw.len().min(8 + table_len)];

    let mut offset = 0usize;
    let mut total_slots = 0usize;
    let mut dimms = Vec::new();

    while offset + 4 <= table.len() {
        let struct_type = table[offset];
        let struct_len = table[offset + 1] as usize;
        if struct_len < 4 || offset + struct_len > table.len() {
            break;
        }

        let formatted = &table[offset..offset + struct_len];
        // Walk double-NUL terminated string section immediately following formatted section.
        let str_start = offset + struct_len;
        let mut cursor = str_start;
        let mut strings: Vec<&str> = Vec::new();

        if cursor + 1 < table.len() && table[cursor] == 0 && table[cursor + 1] == 0 {
            cursor += 2;
        } else {
            while cursor < table.len() {
                if table[cursor] == 0 {
                    cursor += 1;
                    break;
                }
                let start = cursor;
                while cursor < table.len() && table[cursor] != 0 {
                    cursor += 1;
                }
                if let Ok(s) = std::str::from_utf8(&table[start..cursor]) {
                    strings.push(s.trim());
                } else {
                    strings.push("");
                }
                if cursor < table.len() {
                    cursor += 1; // skip NUL terminator
                }
            }
        }

        // Type 17 = Memory Device (DMTF SMBIOS Specification)
        if struct_type == 17 && struct_len >= 0x15 {
            total_slots += 1;
            let raw_size = u16::from_le_bytes([formatted[0x0C], formatted[0x0D]]);
            let size_mb: u64 = if raw_size == 0 || raw_size == 0xFFFF {
                0
            } else if raw_size == 0x7FFF && struct_len >= 0x20 {
                // Extended size in MB (bits 0..30)
                (u32::from_le_bytes([
                    formatted[0x1C],
                    formatted[0x1D],
                    formatted[0x1E],
                    formatted[0x1F],
                ]) & 0x7FFF_FFFF) as u64
            } else if (raw_size & 0x8000) != 0 {
                // Bit 15 set => value is in KB
                ((raw_size & 0x7FFF) as u64) / 1024
            } else {
                raw_size as u64
            };

            if size_mb > 0 {
                let get_str = |idx_byte: u8| -> String {
                    if idx_byte == 0 {
                        String::new()
                    } else {
                        strings
                            .get((idx_byte - 1) as usize)
                            .copied()
                            .unwrap_or("")
                            .to_string()
                    }
                };

                let device_locator = get_str(formatted[0x10]);
                let bank_locator = get_str(formatted[0x11]);
                let mem_type_code = formatted[0x12];
                let memory_type = decode_memory_type(mem_type_code).to_string();

                let mut rated_speed = if struct_len >= 0x17 {
                    let v = u16::from_le_bytes([formatted[0x15], formatted[0x16]]) as u32;
                    if v > 0 && v != 0xFFFF { Some(v) } else { None }
                } else {
                    None
                };

                let manufacturer = if struct_len >= 0x18 {
                    get_str(formatted[0x17])
                } else {
                    String::new()
                };

                let mut configured_speed = if struct_len >= 0x22 {
                    let v = u16::from_le_bytes([formatted[0x20], formatted[0x21]]) as u32;
                    if v > 0 && v != 0xFFFF { Some(v) } else { None }
                } else {
                    None
                };

                // SMBIOS 3.2+ extended speed fields for > 65535 MT/s (rare, safe check)
                if struct_len >= 0x5C {
                    if rated_speed == Some(0xFFFF) {
                        let ext = u32::from_le_bytes([
                            formatted[0x54],
                            formatted[0x55],
                            formatted[0x56],
                            formatted[0x57],
                        ]);
                        if ext > 0 {
                            rated_speed = Some(ext);
                        }
                    }
                    if configured_speed == Some(0xFFFF) {
                        let ext = u32::from_le_bytes([
                            formatted[0x58],
                            formatted[0x59],
                            formatted[0x5A],
                            formatted[0x5B],
                        ]);
                        if ext > 0 {
                            configured_speed = Some(ext);
                        }
                    }
                }

                dimms.push(MemoryDimmInfo {
                    device_locator: if device_locator.is_empty() {
                        format!("DIMM #{total_slots}")
                    } else {
                        device_locator
                    },
                    bank_locator,
                    size_mb,
                    rated_speed_mts: rated_speed,
                    configured_speed_mts: configured_speed,
                    memory_type,
                    manufacturer,
                });
            }
        }

        // End-of-table marker (Type 127)
        if struct_type == 127 {
            break;
        }
        offset = cursor;
    }

    (
        if total_slots > 0 {
            Some(total_slots)
        } else {
            None
        },
        dimms,
    )
}

fn decode_memory_type(code: u8) -> &'static str {
    match code {
        0x18 => "DDR3",
        0x1A => "DDR4",
        0x1B => "LPDDR",
        0x1C => "LPDDR2",
        0x1D => "LPDDR3",
        0x1E => "LPDDR4",
        0x22 => "DDR5",
        0x23 => "LPDDR5",
        _ => "RAM",
    }
}

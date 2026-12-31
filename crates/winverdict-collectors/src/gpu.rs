use crate::win32::{PdhQuery, from_wide_slice, query_event_log_xmls, read_reg_dword, to_wide};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE, IDXGIFactory1,
};
use windows::Win32::Graphics::Gdi::{
    DEVMODEW, DISPLAY_DEVICE_ATTACHED_TO_DESKTOP, DISPLAY_DEVICE_PRIMARY_DEVICE, DISPLAY_DEVICEW,
    ENUM_CURRENT_SETTINGS, EnumDisplayDevicesW, EnumDisplaySettingsW,
};
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::core::PCWSTR;
use winverdict_core::{
    CollectionContext, DisplayModeInfo, GpuAdapterInfo, GpuTelemetry, PrivilegeLevel, ProbeOutcome,
    ProcessTelemetry,
};

const THIRTY_DAYS_MS: u64 = 30 * 24 * 3600 * 1000;

pub fn collect(
    ctx: &CollectionContext,
    process_telemetry: Option<&ProcessTelemetry>,
) -> ProbeOutcome<GpuTelemetry> {
    let start = Instant::now();
    let mut telemetry = GpuTelemetry {
        adapters: collect_dxgi_adapters(),
        displays: collect_display_modes(),
        hags_enabled: read_reg_dword(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
            "HwSchMode",
        )
        .map(|v| v == 2),
        ..Default::default()
    };

    // 4. Display Driver TDR Resets (Event ID 4101 in last 30 days)
    if !ctx.is_cancelled() {
        let q_tdr = format!(
            "*[System[Provider[@Name='Display'] and EventID=4101 and TimeCreated[timediff(@SystemTime) <= {THIRTY_DAYS_MS}]]]"
        );
        if let Ok(xmls) = query_event_log_xmls("System", &q_tdr, 30) {
            telemetry.tdr_reset_count_30d = xmls.len() as u32;
        }
    }

    // 5. Desktop Window Manager (dwm.exe) footprint from Process Telemetry
    if let Some(procs) = process_telemetry
        && let Some(dwm) = procs
            .processes
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case("dwm.exe"))
    {
        telemetry.dwm_private_bytes = Some(dwm.private_bytes);
        telemetry.dwm_working_set_bytes = Some(dwm.working_set_bytes);
    }

    ProbeOutcome::ok(
        telemetry,
        start.elapsed().as_millis() as u64,
        PrivilegeLevel::Standard,
    )
}

/// System-wide video memory usage of one adapter in bytes.
#[derive(Clone, Copy, Default)]
struct AdapterUsage {
    dedicated: u64,
    shared: u64,
}

/// Reads `\GPU Adapter Memory(*)`, keyed by the lower-case `luid_0x..._0x...` instance prefix.
///
/// DXGI's `QueryVideoMemoryInfo` only reports the calling process, so it cannot be used to judge
/// how full the GPU is.
fn query_adapter_usage() -> BTreeMap<String, AdapterUsage> {
    let mut usage: BTreeMap<String, AdapterUsage> = BTreeMap::new();
    let Ok(mut q) = PdhQuery::open() else {
        return usage;
    };
    let dedicated = q.add_english_counter(r"\GPU Adapter Memory(*)\Dedicated Usage");
    let shared = q.add_english_counter(r"\GPU Adapter Memory(*)\Shared Usage");
    if q.collect().is_err() {
        return usage;
    }
    if let Ok(counter) = dedicated {
        for (instance, bytes) in q.read_array(counter) {
            usage.entry(luid_prefix(&instance)).or_default().dedicated += bytes.max(0.0) as u64;
        }
    }
    if let Ok(counter) = shared {
        for (instance, bytes) in q.read_array(counter) {
            usage.entry(luid_prefix(&instance)).or_default().shared += bytes.max(0.0) as u64;
        }
    }
    usage
}

/// `luid_0x00000000_0x0000D5B3_phys_0` -> `luid_0x00000000_0x0000d5b3`
fn luid_prefix(instance: &str) -> String {
    let lower = instance.to_ascii_lowercase();
    match lower.find("_phys_") {
        Some(end) => lower[..end].to_string(),
        None => lower,
    }
}

fn collect_dxgi_adapters() -> Vec<GpuAdapterInfo> {
    let mut adapters = Vec::new();
    let Ok(factory) = (unsafe { CreateDXGIFactory1::<IDXGIFactory1>() }) else {
        return adapters;
    };
    let usage = query_adapter_usage();
    let mut seen = BTreeSet::new();

    let mut idx = 0u32;
    while let Ok(adapter) = unsafe { factory.EnumAdapters1(idx) } {
        idx += 1;
        let Ok(desc) = (unsafe { adapter.GetDesc1() }) else {
            continue;
        };
        // Skip Microsoft Basic Render Driver (software fallback)
        if (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0 {
            continue;
        }
        let luid = format!(
            "luid_0x{:08x}_0x{:08x}",
            desc.AdapterLuid.HighPart, desc.AdapterLuid.LowPart
        );
        if !seen.insert(luid.clone()) {
            continue;
        }

        let current = usage.get(&luid).copied().unwrap_or_default();
        let info = GpuAdapterInfo {
            name: from_wide_slice(&desc.Description),
            vendor_id: desc.VendorId,
            device_id: desc.DeviceId,
            dedicated_vram_bytes: desc.DedicatedVideoMemory as u64,
            shared_system_memory_bytes: desc.SharedSystemMemory as u64,
            local_usage_bytes: current.dedicated,
            local_budget_bytes: desc.DedicatedVideoMemory as u64,
            non_local_usage_bytes: current.shared,
            non_local_budget_bytes: desc.SharedSystemMemory as u64,
        };
        // Virtual (indirect) displays clone the GPU they render on under a second LUID that never
        // has memory of its own.
        let idle_clone = !usage.contains_key(&luid)
            && adapters.iter().any(|a: &GpuAdapterInfo| {
                a.name == info.name && a.dedicated_vram_bytes == info.dedicated_vram_bytes
            });
        if !idle_clone {
            adapters.push(info);
        }
    }

    adapters
}

fn collect_display_modes() -> Vec<DisplayModeInfo> {
    let mut displays = Vec::new();
    let mut dev_idx = 0u32;

    loop {
        let mut dd = DISPLAY_DEVICEW {
            cb: std::mem::size_of::<DISPLAY_DEVICEW>() as u32,
            ..Default::default()
        };
        let ok = unsafe { EnumDisplayDevicesW(PCWSTR::null(), dev_idx, &mut dd, 0) };
        if !ok.as_bool() {
            break;
        }
        dev_idx += 1;

        if (dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP).0 == 0 {
            continue;
        }

        let device_name = from_wide_slice(&dd.DeviceName);
        let is_primary = (dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE).0 != 0;
        let dev_wide = to_wide(&device_name);

        // Query monitor friendly description
        let mut mon = DISPLAY_DEVICEW {
            cb: std::mem::size_of::<DISPLAY_DEVICEW>() as u32,
            ..Default::default()
        };
        let monitor_name = if unsafe {
            EnumDisplayDevicesW(PCWSTR(dev_wide.as_ptr()), 0, &mut mon, 0)
        }
        .as_bool()
        {
            let m = from_wide_slice(&mon.DeviceString);
            if m.is_empty() {
                from_wide_slice(&dd.DeviceString)
            } else {
                m
            }
        } else {
            from_wide_slice(&dd.DeviceString)
        };

        // Current active display settings
        let mut cur_mode = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        if !unsafe {
            EnumDisplaySettingsW(
                PCWSTR(dev_wide.as_ptr()),
                ENUM_CURRENT_SETTINGS,
                &mut cur_mode,
            )
        }
        .as_bool()
        {
            continue;
        }

        let cur_w = cur_mode.dmPelsWidth;
        let cur_h = cur_mode.dmPelsHeight;
        let cur_hz = cur_mode.dmDisplayFrequency;
        let mut max_hz = cur_hz;

        // Enumerate all modes supported at the EXACT current resolution
        let mut mode_num = 0u32;
        loop {
            let mut mode = DEVMODEW {
                dmSize: std::mem::size_of::<DEVMODEW>() as u16,
                ..Default::default()
            };
            let more = unsafe {
                EnumDisplaySettingsW(
                    PCWSTR(dev_wide.as_ptr()),
                    windows::Win32::Graphics::Gdi::ENUM_DISPLAY_SETTINGS_MODE(mode_num),
                    &mut mode,
                )
            };
            if !more.as_bool() {
                break;
            }
            mode_num += 1;

            if mode.dmPelsWidth == cur_w
                && mode.dmPelsHeight == cur_h
                && mode.dmDisplayFrequency > max_hz
                && mode.dmDisplayFrequency <= 1000
            {
                max_hz = mode.dmDisplayFrequency;
            }
        }

        displays.push(DisplayModeInfo {
            device_name,
            monitor_name,
            is_primary,
            width: cur_w,
            height: cur_h,
            current_refresh_hz: cur_hz,
            max_supported_refresh_hz: max_hz,
        });
    }

    displays
}

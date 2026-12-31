use crate::win32::{
    AlignedBuf, OwnedHandle, extract_xml_data_by_name, from_wide_slice, query_event_log_xmls,
};
use std::time::Instant;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces,
    SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Power::{
    BATTERY_CHARGING, BATTERY_DISCHARGING, BATTERY_INFORMATION, BATTERY_QUERY_INFORMATION,
    BATTERY_STATUS, BATTERY_WAIT_STATUS, BatteryDeviceName, BatteryInformation,
    GetSystemPowerStatus, IOCTL_BATTERY_QUERY_INFORMATION, IOCTL_BATTERY_QUERY_STATUS,
    IOCTL_BATTERY_QUERY_TAG, PowerGetActiveScheme, PowerReadFriendlyName, SYSTEM_POWER_STATUS,
};
use windows::core::{GUID, PCWSTR};
use winverdict_core::{CollectionContext, PowerTelemetry, PrivilegeLevel, ProbeOutcome};

/// Standard Microsoft `GUID_DEVICE_BATTERY` (`{72631e54-78a4-11d0-bcf7-00aa00b7b32a}`).
const GUID_DEVICE_BATTERY: GUID = GUID::from_u128(0x72631e54_78a4_11d0_bcf7_00aa00b7b32a);
/// Batclass.h capability and sentinel values.
const BATTERY_SYSTEM_BATTERY: u32 = 0x8000_0000;
const BATTERY_CAPACITY_RELATIVE: u32 = 0x4000_0000;
const BATTERY_UNKNOWN_CAPACITY: u32 = 0xFFFF_FFFF;
const MAX_BATTERIES: u32 = 8;
const SEVEN_DAYS_MS: u64 = 7 * 24 * 3600 * 1000;

struct OwnedDevInfo(HDEVINFO);
impl Drop for OwnedDevInfo {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }
}

pub fn collect(ctx: &CollectionContext) -> ProbeOutcome<PowerTelemetry> {
    let start = Instant::now();
    let mut telemetry = PowerTelemetry::default();

    // 1. Active Windows Power Plan (GUID + Friendly Name)
    if let Some((guid_str, name)) = query_active_power_scheme() {
        telemetry.active_scheme_guid = guid_str;
        telemetry.active_scheme_name = name;
    } else {
        telemetry.active_scheme_name = "Unknown Power Scheme".to_string();
    }

    // 2. AC/DC State & Basic Battery Presence via GetSystemPowerStatus
    let mut sps = SYSTEM_POWER_STATUS::default();
    if unsafe { GetSystemPowerStatus(&mut sps) }.is_ok() {
        telemetry.on_ac_power = match sps.ACLineStatus {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
        // BatteryFlag 128 (0x80) = No system battery
        let no_battery = (sps.BatteryFlag & 128) != 0 || sps.BatteryFlag == 255;
        telemetry.battery_present = !no_battery;
        if !no_battery && sps.BatteryLifePercent <= 100 {
            telemetry.battery_percent = Some(sps.BatteryLifePercent);
        }
    }

    // 3. Detailed Battery Hardware Health & Live Discharge Rate via IOCTL_BATTERY_*
    if telemetry.battery_present {
        query_battery_hardware(&mut telemetry);
    }

    // 4. Modern Standby (S0ix) 7-day Event Log Forensics (Events 506 / 507 & Wake Sources)
    if !ctx.is_cancelled() {
        let q506 = format!(
            "*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=506 and TimeCreated[timediff(@SystemTime) <= {SEVEN_DAYS_MS}]]]"
        );
        if let Ok(xmls) = query_event_log_xmls("System", &q506, 500) {
            telemetry.modern_standby_entries_7d = xmls.len() as u32;
        }

        let q507 = format!(
            "*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=507 and TimeCreated[timediff(@SystemTime) <= {SEVEN_DAYS_MS}]]]"
        );
        if let Ok(xmls) = query_event_log_xmls("System", &q507, 500) {
            telemetry.modern_standby_exits_7d = xmls.len() as u32;
        }

        let q_wake = format!(
            "*[System[Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1 and TimeCreated[timediff(@SystemTime) <= {SEVEN_DAYS_MS}]]]"
        );
        if let Ok(xmls) = query_event_log_xmls("System", &q_wake, 12) {
            let mut sources = Vec::new();
            for xml in &xmls {
                if let Some(src) = extract_xml_data_by_name(xml, "WakeSourceText")
                    && !src.eq_ignore_ascii_case("Unknown")
                    && !sources.contains(&src)
                {
                    sources.push(src);
                }
            }
            sources.truncate(6);
            telemetry.recent_wake_sources = sources;
        }
    }

    ProbeOutcome::ok(
        telemetry,
        start.elapsed().as_millis() as u64,
        PrivilegeLevel::Standard,
    )
}

fn query_active_power_scheme() -> Option<(String, String)> {
    let mut guid_ptr: *mut GUID = std::ptr::null_mut();
    let status = unsafe { PowerGetActiveScheme(None, &mut guid_ptr) };
    if status.0 != 0 || guid_ptr.is_null() {
        return None;
    }

    let guid = unsafe { *guid_ptr };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(guid_ptr as *mut _)));
    }

    let guid_str = format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    );

    let mut size = 0u32;
    let _ = unsafe { PowerReadFriendlyName(None, Some(&guid), None, None, None, &mut size) };
    let name = if size > 0 {
        let mut buf = vec![0u8; size as usize];
        let ok = unsafe {
            PowerReadFriendlyName(
                None,
                Some(&guid),
                None,
                None,
                Some(buf.as_mut_ptr()),
                &mut size,
            )
        };
        if ok.0 == 0 {
            let wide: Vec<u16> = buf[..size as usize]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            from_wide_slice(&wide)
        } else {
            guid_str.clone()
        }
    } else {
        guid_str.clone()
    };

    Some((guid_str, name))
}

/// Readings of one battery pack.
#[derive(Debug, Default, Clone, PartialEq)]
struct BatteryPack {
    name: Option<String>,
    /// Capacities in mWh; `None` if the firmware only reports relative units.
    designed_mwh: Option<u32>,
    full_mwh: Option<u32>,
    /// Full charge to design capacity in percent; meaningful for relative units too.
    health_pct: Option<f64>,
    cycles: Option<u32>,
    charging: bool,
    discharge_mw: Option<u32>,
}

/// Merges all system batteries, since several business laptops carry two packs.
fn merge_batteries(packs: &[BatteryPack], out: &mut PowerTelemetry) {
    let sum = |get: fn(&BatteryPack) -> Option<u32>| -> Option<u32> {
        packs
            .iter()
            .filter_map(get)
            .reduce(|a, b| a.saturating_add(b))
    };
    let names: Vec<&str> = packs.iter().filter_map(|p| p.name.as_deref()).collect();
    out.battery_name = (!names.is_empty()).then(|| names.join(" + "));
    out.designed_capacity_mwh = sum(|p| p.designed_mwh);
    out.full_charged_capacity_mwh = sum(|p| p.full_mwh);
    out.discharge_rate_mw = sum(|p| p.discharge_mw);
    out.cycle_count = packs.iter().filter_map(|p| p.cycles).max();
    // The weakest pack limits the runtime, and averaging would hide a worn one.
    out.health_pct = packs
        .iter()
        .filter_map(|p| p.health_pct)
        .min_by(f64::total_cmp);
    out.is_charging = packs.iter().any(|p| p.charging);
}

fn query_battery_hardware(out: &mut PowerTelemetry) {
    let Ok(hdev) = (unsafe {
        SetupDiGetClassDevsW(
            Some(&GUID_DEVICE_BATTERY),
            PCWSTR::null(),
            None,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    }) else {
        return;
    };
    let dev_guard = OwnedDevInfo(hdev);

    let mut packs = Vec::new();
    for index in 0..MAX_BATTERIES {
        let mut did = SP_DEVICE_INTERFACE_DATA {
            cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };
        if unsafe {
            SetupDiEnumDeviceInterfaces(dev_guard.0, None, &GUID_DEVICE_BATTERY, index, &mut did)
        }
        .is_err()
        {
            break;
        }
        if let Some(path) = query_interface_path(dev_guard.0, &did)
            && let Some(pack) = query_battery_pack(&path)
        {
            packs.push(pack);
        }
    }
    merge_batteries(&packs, out);
}

fn query_interface_path(hdev: HDEVINFO, did: &SP_DEVICE_INTERFACE_DATA) -> Option<Vec<u16>> {
    let mut required = 0u32;
    let _ =
        unsafe { SetupDiGetDeviceInterfaceDetailW(hdev, did, None, 0, Some(&mut required), None) };
    if required < std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32 {
        return None;
    }

    let mut buf = AlignedBuf::new(required as usize);
    let detail = buf.as_mut_ptr::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
    unsafe {
        (*detail).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
        SetupDiGetDeviceInterfaceDetailW(hdev, did, Some(detail), required, None, None)
    }
    .ok()?;

    // The NUL-terminated DevicePath follows the 4-byte cbSize header.
    let wide: Vec<u16> = buf.bytes()[4..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&c| c != 0)
        .chain([0])
        .collect();
    (wide.len() > 1).then_some(wide)
}

/// Sends a buffered IOCTL with plain-data input and output. Returns the bytes written.
fn battery_ioctl<I, O>(handle: HANDLE, code: u32, input: &I, output: &mut O) -> Option<u32> {
    let mut returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            code,
            Some((input as *const I).cast()),
            std::mem::size_of::<I>() as u32,
            Some((output as *mut O).cast()),
            std::mem::size_of::<O>() as u32,
            Some(&mut returned),
            None,
        )
    }
    .ok()?;
    Some(returned)
}

fn query_battery_pack(device_path: &[u16]) -> Option<BatteryPack> {
    let handle = unsafe {
        CreateFileW(
            PCWSTR(device_path.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .ok()?;
    let guard = OwnedHandle(handle);

    let mut tag = 0u32;
    battery_ioctl(guard.0, IOCTL_BATTERY_QUERY_TAG, &0u32, &mut tag)?;
    if tag == 0 {
        return None;
    }

    let mut query = BATTERY_QUERY_INFORMATION {
        BatteryTag: tag,
        InformationLevel: BatteryInformation,
        AtRate: 0,
    };
    let mut info = BATTERY_INFORMATION::default();
    battery_ioctl(guard.0, IOCTL_BATTERY_QUERY_INFORMATION, &query, &mut info)?;
    // Skip UPS units and peripheral batteries, which do not power the system.
    if info.Capabilities & BATTERY_SYSTEM_BATTERY == 0 {
        return None;
    }
    let relative = info.Capabilities & BATTERY_CAPACITY_RELATIVE != 0;
    let known =
        |capacity: u32| (capacity > 0 && capacity != BATTERY_UNKNOWN_CAPACITY).then_some(capacity);
    let designed = known(info.DesignedCapacity);
    let full = known(info.FullChargedCapacity);

    let mut pack = BatteryPack {
        designed_mwh: designed.filter(|_| !relative),
        full_mwh: full.filter(|_| !relative),
        health_pct: designed
            .zip(full)
            .map(|(d, f)| (f as f64 / d as f64 * 100.0).clamp(0.0, 100.0)),
        cycles: (info.CycleCount > 0).then_some(info.CycleCount),
        ..Default::default()
    };

    query.InformationLevel = BatteryDeviceName;
    let mut name = [0u16; 128];
    if battery_ioctl(guard.0, IOCTL_BATTERY_QUERY_INFORMATION, &query, &mut name).is_some() {
        pack.name = Some(from_wide_slice(&name).trim().to_string()).filter(|n| !n.is_empty());
    }

    let wait = BATTERY_WAIT_STATUS {
        BatteryTag: tag,
        ..Default::default()
    };
    let mut status = BATTERY_STATUS::default();
    if battery_ioctl(guard.0, IOCTL_BATTERY_QUERY_STATUS, &wait, &mut status).is_some() {
        pack.charging = status.PowerState & BATTERY_CHARGING != 0;
        // BATTERY_UNKNOWN_RATE is 0x80000000. Relative packs report the rate in mA, not mW.
        if status.PowerState & BATTERY_DISCHARGING != 0
            && status.Rate != i32::MIN
            && status.Rate != 0
            && !relative
        {
            pack.discharge_mw = Some(status.Rate.unsigned_abs());
        }
    }
    Some(pack)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_two_packs_and_reports_the_weakest() {
        let packs = [
            BatteryPack {
                name: Some("INT".into()),
                designed_mwh: Some(24_000),
                full_mwh: Some(12_000),
                health_pct: Some(50.0),
                cycles: Some(400),
                charging: false,
                discharge_mw: Some(5_000),
            },
            BatteryPack {
                name: Some("EXT".into()),
                designed_mwh: Some(48_000),
                full_mwh: Some(48_000),
                health_pct: Some(100.0),
                cycles: Some(20),
                charging: true,
                discharge_mw: None,
            },
        ];
        let mut out = PowerTelemetry::default();
        merge_batteries(&packs, &mut out);
        assert_eq!(out.battery_name.as_deref(), Some("INT + EXT"));
        assert_eq!(out.designed_capacity_mwh, Some(72_000));
        assert_eq!(out.health_pct, Some(50.0));
        assert_eq!(out.cycle_count, Some(400));
        assert_eq!(out.discharge_rate_mw, Some(5_000));
        assert!(out.is_charging);

        let mut none = PowerTelemetry::default();
        merge_batteries(&[], &mut none);
        assert_eq!(none.health_pct, None);
    }
}

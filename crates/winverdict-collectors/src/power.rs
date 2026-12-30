use crate::win32::{
    OwnedHandle, extract_xml_data_by_name, from_wide_slice, query_event_log_xmls, to_wide,
};
use std::time::Instant;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces,
    SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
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
        if let Ok(xmls) = query_event_log_xmls("System", &q506, 100) {
            telemetry.modern_standby_entries_7d = xmls.len() as u32;
        }

        let q507 = format!(
            "*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=507 and TimeCreated[timediff(@SystemTime) <= {SEVEN_DAYS_MS}]]]"
        );
        if let Ok(xmls) = query_event_log_xmls("System", &q507, 100) {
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
    let _dev_guard = OwnedDevInfo(hdev);

    let mut did = SP_DEVICE_INTERFACE_DATA {
        cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
        ..Default::default()
    };

    if unsafe { SetupDiEnumDeviceInterfaces(hdev, None, &GUID_DEVICE_BATTERY, 0, &mut did) }
        .is_err()
    {
        return;
    }

    let mut required = 0u32;
    let _ =
        unsafe { SetupDiGetDeviceInterfaceDetailW(hdev, &did, None, 0, Some(&mut required), None) };
    if required < std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32 {
        return;
    }

    let mut detail_buf = vec![0u8; required as usize];
    let detail_ptr = detail_buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
    unsafe {
        (*detail_ptr).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
    }
    if unsafe {
        SetupDiGetDeviceInterfaceDetailW(hdev, &did, Some(detail_ptr), required, None, None)
    }
    .is_err()
    {
        return;
    }

    // Read NUL-terminated DevicePath UTF-16 string right after the 4-byte cbSize header
    let path_bytes = &detail_buf[4..];
    let path_wide: Vec<u16> = path_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let dev_path = from_wide_slice(&path_wide);
    if dev_path.is_empty() {
        return;
    }

    let wide_path = to_wide(&dev_path);
    let Ok(handle) = (unsafe {
        CreateFileW(
            PCWSTR(wide_path.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }) else {
        return;
    };
    let _hguard = OwnedHandle(handle);

    let wait_timeout = 0u32;
    let mut tag = 0u32;
    let mut returned = 0u32;
    if unsafe {
        DeviceIoControl(
            handle,
            IOCTL_BATTERY_QUERY_TAG,
            Some((&wait_timeout as *const u32) as *const _),
            std::mem::size_of::<u32>() as u32,
            Some((&mut tag as *mut u32) as *mut _),
            std::mem::size_of::<u32>() as u32,
            Some(&mut returned),
            None,
        )
    }
    .is_err()
        || tag == 0
    {
        return;
    }

    // Battery Information (Designed Capacity, Full Charged Capacity, Cycle Count)
    let bqi = BATTERY_QUERY_INFORMATION {
        BatteryTag: tag,
        InformationLevel: BatteryInformation,
        AtRate: 0,
    };
    let mut bi = BATTERY_INFORMATION::default();
    if unsafe {
        DeviceIoControl(
            handle,
            IOCTL_BATTERY_QUERY_INFORMATION,
            Some((&bqi as *const BATTERY_QUERY_INFORMATION) as *const _),
            std::mem::size_of::<BATTERY_QUERY_INFORMATION>() as u32,
            Some((&mut bi as *mut BATTERY_INFORMATION) as *mut _),
            std::mem::size_of::<BATTERY_INFORMATION>() as u32,
            Some(&mut returned),
            None,
        )
    }
    .is_ok()
    {
        if bi.DesignedCapacity > 0 {
            out.designed_capacity_mwh = Some(bi.DesignedCapacity);
        }
        if bi.FullChargedCapacity > 0 {
            out.full_charged_capacity_mwh = Some(bi.FullChargedCapacity);
        }
        if bi.CycleCount > 0 {
            out.cycle_count = Some(bi.CycleCount);
        }
        if bi.DesignedCapacity > 0 && bi.FullChargedCapacity > 0 {
            out.health_pct = Some(
                ((bi.FullChargedCapacity as f64 / bi.DesignedCapacity as f64) * 100.0)
                    .clamp(0.0, 120.0),
            );
        }
    }

    // Friendly Battery Device Name
    let bqi_name = BATTERY_QUERY_INFORMATION {
        BatteryTag: tag,
        InformationLevel: BatteryDeviceName,
        AtRate: 0,
    };
    let mut name_buf = [0u16; 128];
    if unsafe {
        DeviceIoControl(
            handle,
            IOCTL_BATTERY_QUERY_INFORMATION,
            Some((&bqi_name as *const BATTERY_QUERY_INFORMATION) as *const _),
            std::mem::size_of::<BATTERY_QUERY_INFORMATION>() as u32,
            Some(name_buf.as_mut_ptr() as *mut _),
            (name_buf.len() * 2) as u32,
            Some(&mut returned),
            None,
        )
    }
    .is_ok()
    {
        let n = from_wide_slice(&name_buf);
        if !n.is_empty() {
            out.battery_name = Some(n);
        }
    }

    // Live Battery Status (Charging / Discharging rate in mW)
    let bws = BATTERY_WAIT_STATUS {
        BatteryTag: tag,
        Timeout: 0,
        PowerState: 0,
        LowCapacity: 0,
        HighCapacity: 0,
    };
    let mut bs = BATTERY_STATUS::default();
    if unsafe {
        DeviceIoControl(
            handle,
            IOCTL_BATTERY_QUERY_STATUS,
            Some((&bws as *const BATTERY_WAIT_STATUS) as *const _),
            std::mem::size_of::<BATTERY_WAIT_STATUS>() as u32,
            Some((&mut bs as *mut BATTERY_STATUS) as *mut _),
            std::mem::size_of::<BATTERY_STATUS>() as u32,
            Some(&mut returned),
            None,
        )
    }
    .is_ok()
    {
        out.is_charging = (bs.PowerState & BATTERY_CHARGING) != 0;
        let discharging = (bs.PowerState & BATTERY_DISCHARGING) != 0;
        // BATTERY_UNKNOWN_RATE = 0x80000000 (-2147483648 as i32)
        if discharging && bs.Rate != i32::MIN && bs.Rate != 0 {
            out.discharge_rate_mw = Some(bs.Rate.unsigned_abs());
        }
    }
}

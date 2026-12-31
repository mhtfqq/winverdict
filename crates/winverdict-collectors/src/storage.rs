use crate::win32::{
    AlignedBuf, OwnedHandle, PdhQuery, from_wide_slice, read_reg_dword, to_wide, windows_dir,
};
use rayon::prelude::*;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
    GetVolumeInformationW, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    DEVICE_SEEK_PENALTY_DESCRIPTOR, DEVICE_TRIM_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY,
    PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    STORAGE_TEMPERATURE_DATA_DESCRIPTOR, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty,
    StorageDeviceTemperatureProperty, StorageDeviceTrimProperty, VOLUME_DISK_EXTENTS,
};
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::Win32::UI::Shell::{SHQUERYRBINFO, SHQueryRecycleBinW};
use windows::core::PCWSTR;
use winverdict_core::paths::user_temp_dir;
use winverdict_core::{
    CollectionContext, PhysicalDriveInfo, PrivilegeLevel, ProbeOutcome, ReclaimableBucket,
    StorageTelemetry, VolumeInfo,
};

const DRIVE_FIXED_TYPE: u32 = 3;
/// WinIoCtl.h: `CTL_CODE(IOCTL_VOLUME_BASE ('V' = 0x56), 0, METHOD_BUFFERED, FILE_ANY_ACCESS)`
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const FSCTL_QUERY_PERSISTENT_VOLUME_STATE: u32 = 0x0009_023C;
const PERSISTENT_VOLUME_STATE_DEV_VOLUME: u32 = 0x0000_2000;
const MAX_PHYSICAL_DRIVES: u32 = 32;

pub fn collect(ctx: &CollectionContext) -> ProbeOutcome<StorageTelemetry> {
    let start = Instant::now();
    let mut telemetry = StorageTelemetry::default();
    let mut notes = Vec::new();

    let sys_drive = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".to_string())
        .to_ascii_uppercase();

    // 1. Fixed Logical Volumes
    telemetry.volumes = collect_fixed_volumes(&sys_drive);

    // 2. Global NTFS TRIM setting (DisableDeleteNotify)
    telemetry.trim_global_disabled = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\FileSystem",
        "DisableDeleteNotification",
    )
    .map(|v| v != 0);

    // 3. Map OS Volume -> Physical Drive Number & Query Storage Properties via IOCTL
    let os_drive_index = resolve_volume_physical_drive(&sys_drive);
    let (mut drives, ioctl_needs_admin) = collect_physical_drives(os_drive_index);
    if ioctl_needs_admin && !ctx.elevated {
        notes.push(
            "Raw physical drive SMART/temperature IOCTLs require Administrator mode for full hardware depth."
                .to_string(),
        );
    }

    // 4. PDH PhysicalDisk Latency & Queue Depth
    if !ctx.is_cancelled() {
        attach_pdh_disk_latency(&mut drives);
    }
    telemetry.physical_drives = drives;

    // 5. Parallel Reclaimable Cache & Temp Forensics
    if !ctx.is_cancelled() {
        telemetry.reclaimable_buckets = collect_reclaimable_buckets(ctx);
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

fn collect_fixed_volumes(sys_drive: &str) -> Vec<VolumeInfo> {
    let mut volumes = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for bit in 0..26u32 {
        if (mask & (1 << bit)) == 0 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        let root = format!("{letter}:\\");
        let wide_root = to_wide(&root);
        let dtype = unsafe { GetDriveTypeW(PCWSTR(wide_root.as_ptr())) };
        if dtype != DRIVE_FIXED_TYPE {
            continue;
        }

        let mut free_avail = 0u64;
        let mut total = 0u64;
        let mut total_free = 0u64;
        let _ = unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(wide_root.as_ptr()),
                Some(&mut free_avail),
                Some(&mut total),
                Some(&mut total_free),
            )
        };

        let mut label_buf = [0u16; 256];
        let mut fs_buf = [0u16; 64];
        let _ = unsafe {
            GetVolumeInformationW(
                PCWSTR(wide_root.as_ptr()),
                Some(&mut label_buf),
                None,
                None,
                None,
                Some(&mut fs_buf),
            )
        };

        let label = from_wide_slice(&label_buf);
        let filesystem = from_wide_slice(&fs_buf);
        let is_os_volume = root.to_ascii_uppercase().starts_with(sys_drive);
        let is_dev_drive = filesystem.eq_ignore_ascii_case("ReFS") && query_is_dev_drive(&root);

        volumes.push(VolumeInfo {
            mount_point: root,
            label,
            filesystem,
            total_bytes: total,
            free_bytes: free_avail,
            is_os_volume,
            is_dev_drive,
        });
    }
    volumes
}

fn resolve_volume_physical_drive(sys_drive: &str) -> Option<u32> {
    let trimmed = sys_drive.trim_end_matches('\\');
    let dev_path = to_wide(&format!(r"\\.\{trimmed}"));
    let handle = unsafe {
        CreateFileW(
            PCWSTR(dev_path.as_ptr()),
            0, // Metadata-only query, works without elevation on many setups
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .ok()?;
    let _guard = OwnedHandle(handle);

    // Spanned or striped volumes report one extent per disk.
    let mut buf = AlignedBuf::new(std::mem::size_of::<VOLUME_DISK_EXTENTS>() + 32 * 24);
    let mut returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            None,
            0,
            Some(buf.as_mut_ptr()),
            buf.len() as u32,
            Some(&mut returned),
            None,
        )
    }
    .ok()?;
    let extents = unsafe { &*buf.as_ptr::<VOLUME_DISK_EXTENTS>() };
    (extents.NumberOfDiskExtents > 0).then(|| extents.Extents[0].DiskNumber)
}

/// Whether a ReFS volume was formatted as a Windows 11 Dev Drive.
fn query_is_dev_drive(root: &str) -> bool {
    let wide = to_wide(root);
    let Ok(handle) = (unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }) else {
        return false;
    };
    let _guard = OwnedHandle(handle);

    // FILE_FS_PERSISTENT_VOLUME_INFORMATION { VolumeFlags, FlagMask, Version, Reserved }
    let mut info = [0u32, PERSISTENT_VOLUME_STATE_DEV_VOLUME, 1, 0];
    let size = std::mem::size_of_val(&info) as u32;
    let input = info;
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_QUERY_PERSISTENT_VOLUME_STATE,
            Some(input.as_ptr().cast()),
            size,
            Some(info.as_mut_ptr().cast()),
            size,
            Some(&mut returned),
            None,
        )
    };
    ok.is_ok() && info[0] & PERSISTENT_VOLUME_STATE_DEV_VOLUME != 0
}

fn collect_physical_drives(os_drive_index: Option<u32>) -> (Vec<PhysicalDriveInfo>, bool) {
    let mut drives = Vec::new();
    let mut any_access_denied = false;

    for idx in 0..MAX_PHYSICAL_DRIVES {
        let path = to_wide(&format!(r"\\.\PhysicalDrive{idx}"));
        let handle = match unsafe {
            CreateFileW(
                PCWSTR(path.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        } {
            Ok(h) => h,
            Err(e) => {
                // ERROR_ACCESS_DENIED (5) indicates drive exists but requires elevation
                if (e.code().0 as u32 & 0xFFFF) == 5 {
                    any_access_denied = true;
                }
                continue;
            }
        };
        let _guard = OwnedHandle(handle);

        let (model, bus_type) = query_device_descriptor(handle);
        let incurs_seek_penalty = query_seek_penalty(handle);
        let trim_supported = query_trim_descriptor(handle);
        let (temperature_celsius, temperature_needs_admin) = match query_drive_temperature(handle) {
            TemperatureReading::Celsius(t) => (Some(t), false),
            TemperatureReading::NeedsAdmin => (None, true),
            TemperatureReading::Unsupported => (None, false),
        };
        any_access_denied |= temperature_needs_admin;

        drives.push(PhysicalDriveInfo {
            drive_index: idx,
            model,
            bus_type,
            is_os_drive: os_drive_index.map(|o| o == idx).unwrap_or(idx == 0),
            incurs_seek_penalty,
            trim_supported,
            temperature_celsius,
            temperature_needs_admin,
            avg_read_latency_ms: None,
            avg_write_latency_ms: None,
            avg_queue_length: None,
            disk_time_pct: None,
        });
    }

    (drives, any_access_denied)
}

/// Opens each physical drive for metadata only and returns the highest temperature reading.
pub fn hottest_drive_celsius() -> Option<i32> {
    (0..MAX_PHYSICAL_DRIVES)
        .filter_map(|idx| {
            let path = to_wide(&format!(r"\\.\PhysicalDrive{idx}"));
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(path.as_ptr()),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            }
            .ok()?;
            let guard = OwnedHandle(handle);
            match query_drive_temperature(guard.0) {
                TemperatureReading::Celsius(t) => Some(t),
                _ => None,
            }
        })
        .max()
}

fn query_device_descriptor(handle: windows::Win32::Foundation::HANDLE) -> (String, String) {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut buf = AlignedBuf::new(1024);
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&query as *const STORAGE_PROPERTY_QUERY) as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(buf.as_mut_ptr()),
            buf.len() as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_err() || (returned as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return ("Unknown Drive".to_string(), "Unknown".to_string());
    }

    let desc = unsafe { &*buf.as_ptr::<STORAGE_DEVICE_DESCRIPTOR>() };
    let out = buf.bytes();
    let read_cstr = |offset: u32| -> String {
        let off = offset as usize;
        if off == 0 || off >= returned as usize {
            return String::new();
        }
        let slice = &out[off..returned as usize];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..end]).trim().to_string()
    };

    let vendor = read_cstr(desc.VendorIdOffset);
    let product = read_cstr(desc.ProductIdOffset);
    let model = match (vendor.is_empty(), product.is_empty()) {
        (false, false) => format!("{vendor} {product}"),
        (true, false) => product,
        (false, true) => vendor,
        (true, true) => "Physical Storage Device".to_string(),
    };

    let bus = match desc.BusType.0 {
        17 => "NVMe",
        11 => "SATA",
        7 => "USB",
        8 => "RAID",
        10 => "SAS",
        12 => "SD",
        14 => "Virtual",
        15 => "File-Backed Virtual",
        _ => "Other",
    }
    .to_string();

    (model, bus)
}

fn query_seek_penalty(handle: windows::Win32::Foundation::HANDLE) -> Option<bool> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut desc = DEVICE_SEEK_PENALTY_DESCRIPTOR::default();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&query as *const STORAGE_PROPERTY_QUERY) as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some((&mut desc as *mut DEVICE_SEEK_PENALTY_DESCRIPTOR) as *mut _),
            std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_ok() {
        Some(desc.IncursSeekPenalty != 0)
    } else {
        None
    }
}

fn query_trim_descriptor(handle: windows::Win32::Foundation::HANDLE) -> Option<bool> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceTrimProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut desc = DEVICE_TRIM_DESCRIPTOR::default();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&query as *const STORAGE_PROPERTY_QUERY) as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some((&mut desc as *mut DEVICE_TRIM_DESCRIPTOR) as *mut _),
            std::mem::size_of::<DEVICE_TRIM_DESCRIPTOR>() as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_ok() {
        Some(desc.TrimEnabled != 0)
    } else {
        None
    }
}

enum TemperatureReading {
    Celsius(i32),
    NeedsAdmin,
    Unsupported,
}

fn query_drive_temperature(handle: windows::Win32::Foundation::HANDLE) -> TemperatureReading {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceTemperatureProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut buf = AlignedBuf::new(1024);
    let mut returned = 0u32;
    let result = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&query as *const STORAGE_PROPERTY_QUERY) as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(buf.as_mut_ptr()),
            buf.len() as u32,
            Some(&mut returned),
            None,
        )
    };
    if let Err(e) = result {
        return if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
            TemperatureReading::NeedsAdmin
        } else {
            TemperatureReading::Unsupported
        };
    }
    if (returned as usize) < std::mem::size_of::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>() {
        return TemperatureReading::Unsupported;
    }

    let desc = unsafe { &*buf.as_ptr::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>() };
    let temp = desc.TemperatureInfo[0].Temperature as i32;
    if desc.InfoCount > 0 && temp != 0 && (-20..=150).contains(&temp) {
        TemperatureReading::Celsius(temp)
    } else {
        TemperatureReading::Unsupported
    }
}

/// `"1 C: D:"` -> `1`; `_Total` has no leading disk number.
fn disk_number(instance: &str) -> Option<u32> {
    instance.split_whitespace().next()?.parse().ok()
}

/// Attaches per-disk latency, queue length and active time to the matching drives.
fn attach_pdh_disk_latency(drives: &mut [PhysicalDriveInfo]) {
    let Ok(mut q) = PdhQuery::open() else {
        return;
    };
    let c_read = q.add_english_counter(r"\PhysicalDisk(*)\Avg. Disk sec/Read");
    let c_write = q.add_english_counter(r"\PhysicalDisk(*)\Avg. Disk sec/Write");
    let c_queue = q.add_english_counter(r"\PhysicalDisk(*)\Avg. Disk Queue Length");
    let c_time = q.add_english_counter(r"\PhysicalDisk(*)\% Disk Time");

    if q.collect().is_err() {
        return;
    }
    std::thread::sleep(Duration::from_millis(700));
    if q.collect().is_err() {
        return;
    }

    type Setter = fn(&mut PhysicalDriveInfo, f64);
    let targets: [(_, Setter); 4] = [
        (c_read, |d, v| d.avg_read_latency_ms = Some(v * 1000.0)),
        (c_write, |d, v| d.avg_write_latency_ms = Some(v * 1000.0)),
        (c_queue, |d, v| d.avg_queue_length = Some(v)),
        (c_time, |d, v| d.disk_time_pct = Some(v.min(100.0))),
    ];
    for (counter, set) in targets {
        let Ok(counter) = counter else {
            continue;
        };
        for (instance, value) in q.read_array(counter) {
            if let Some(drive) =
                disk_number(&instance).and_then(|n| drives.iter_mut().find(|d| d.drive_index == n))
            {
                set(drive, value.max(0.0));
            }
        }
    }
}

fn collect_reclaimable_buckets(ctx: &CollectionContext) -> Vec<ReclaimableBucket> {
    let mut targets: Vec<(&'static str, PathBuf, bool)> = Vec::new();

    let windows = windows_dir();
    if let Some(temp) = user_temp_dir(&windows) {
        targets.push(("User Temporary Files", temp, true));
    }
    targets.push(("Windows Temp", windows.join("Temp"), true));
    targets.push((
        "Windows Update Download Cache",
        windows.join(r"SoftwareDistribution\Download"),
        true,
    ));
    targets.push(("Kernel Minidumps", windows.join("Minidump"), true));

    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let la = PathBuf::from(&local_app);
        targets.push(("Application Crash Dumps", la.join("CrashDumps"), true));
        targets.push(("DirectX Shader Cache", la.join("D3DSCache"), true));
        targets.push(("NVIDIA DX Shader Cache", la.join(r"NVIDIA\DXCache"), true));
        targets.push(("AMD DX Shader Cache", la.join(r"AMD\DxCache"), true));

        if !ctx.quick_mode {
            targets.push(("npm Cache", la.join("npm-cache"), true));
            targets.push(("pip Cache", la.join(r"pip\Cache"), true));
        }
    }

    if !ctx.quick_mode
        && let Ok(profile) = std::env::var("USERPROFILE")
    {
        let p = PathBuf::from(&profile);
        targets.push((
            "Cargo Registry Cache",
            p.join(r".cargo\registry\cache"),
            true,
        ));
        targets.push(("NuGet Package Folder", p.join(r".nuget\packages"), false));
    }

    let mut buckets: Vec<ReclaimableBucket> = targets
        .into_par_iter()
        .filter_map(|(category, path, safe)| {
            if ctx.is_cancelled() || !path.exists() {
                return None;
            }
            let (total_bytes, file_count, oldest_days) = scan_dir_stats(&path, ctx, 0);
            if total_bytes == 0 && file_count == 0 {
                return None;
            }
            Some(ReclaimableBucket {
                category: category.to_string(),
                path: path.to_string_lossy().to_string(),
                total_bytes,
                file_count,
                oldest_file_days: oldest_days,
                safe_to_clean: safe,
            })
        })
        .collect();

    // Query Recycle Bin across all fixed drives via Win32 SHQueryRecycleBinW
    let mut rb = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    if unsafe { SHQueryRecycleBinW(PCWSTR::null(), &mut rb) }.is_ok() && rb.i64Size > 0 {
        buckets.push(ReclaimableBucket {
            category: "Recycle Bin".to_string(),
            path: "Windows Recycle Bin".to_string(),
            total_bytes: rb.i64Size as u64,
            file_count: rb.i64NumItems.max(0) as u64,
            oldest_file_days: None,
            safe_to_clean: true,
        });
    }

    buckets.sort_by_key(|a| std::cmp::Reverse(a.total_bytes));
    buckets
}

fn scan_dir_stats(path: &Path, ctx: &CollectionContext, depth: usize) -> (u64, u64, Option<u64>) {
    if depth > 12 || ctx.is_cancelled() {
        return (0, 0, None);
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return (0, 0, None);
    };

    let now = SystemTime::now();
    let mut total_bytes = 0u64;
    let mut file_count = 0u64;
    let mut oldest_secs = 0u64;

    for entry in entries.flatten() {
        if ctx.is_cancelled() {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_file() {
            if let Ok(meta) = entry.metadata() {
                total_bytes = total_bytes.saturating_add(meta.len());
                file_count += 1;
                if let Ok(modified) = meta.modified()
                    && let Ok(age) = now.duration_since(modified)
                {
                    oldest_secs = oldest_secs.max(age.as_secs());
                }
            }
        } else if ft.is_dir() {
            let (b, c, old) = scan_dir_stats(&entry.path(), ctx, depth + 1);
            total_bytes = total_bytes.saturating_add(b);
            file_count = file_count.saturating_add(c);
            if let Some(days) = old {
                oldest_secs = oldest_secs.max(days.saturating_mul(86_400));
            }
        }
    }

    let oldest_days = if oldest_secs > 0 {
        Some(oldest_secs / 86_400)
    } else {
        None
    };
    (total_bytes, file_count, oldest_days)
}

use crate::win32::{OwnedHandle, PdhQuery, from_wide_slice, read_reg_dword, to_wide};
use rayon::prelude::*;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDiskFreeSpaceExW,
    GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW, OPEN_EXISTING,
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
use winverdict_core::{
    CollectionContext, PhysicalDriveInfo, PrivilegeLevel, ProbeOutcome, ReclaimableBucket,
    StorageTelemetry, VolumeInfo,
};

const DRIVE_FIXED_TYPE: u32 = 3;
/// WinIoCtl.h: `CTL_CODE(IOCTL_VOLUME_BASE ('V' = 0x56), 0, METHOD_BUFFERED, FILE_ANY_ACCESS)`
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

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
        "NtfsDisableDeleteNotify",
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
        let is_dev_drive = filesystem.eq_ignore_ascii_case("ReFS");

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

    let mut extents = VOLUME_DISK_EXTENTS::default();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            None,
            0,
            Some((&mut extents as *mut VOLUME_DISK_EXTENTS) as *mut _),
            std::mem::size_of::<VOLUME_DISK_EXTENTS>() as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_ok() && extents.NumberOfDiskExtents > 0 {
        Some(extents.Extents[0].DiskNumber)
    } else {
        None
    }
}

fn collect_physical_drives(os_drive_index: Option<u32>) -> (Vec<PhysicalDriveInfo>, bool) {
    let mut drives = Vec::new();
    let mut any_access_denied = false;

    for idx in 0..8u32 {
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
        let temperature_celsius = query_drive_temperature(handle);

        if temperature_celsius.is_none() {
            any_access_denied = true;
        }

        drives.push(PhysicalDriveInfo {
            drive_index: idx,
            model,
            bus_type,
            is_os_drive: os_drive_index.map(|o| o == idx).unwrap_or(idx == 0),
            incurs_seek_penalty,
            trim_supported,
            temperature_celsius,
            avg_read_latency_ms: None,
            avg_write_latency_ms: None,
            avg_queue_length: None,
            disk_time_pct: None,
        });
    }

    (drives, any_access_denied)
}

fn query_device_descriptor(handle: windows::Win32::Foundation::HANDLE) -> (String, String) {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out = vec![0u8; 1024];
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&query as *const STORAGE_PROPERTY_QUERY) as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(out.as_mut_ptr() as *mut _),
            out.len() as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_err() || (returned as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return ("Unknown Drive".to_string(), "Unknown".to_string());
    }

    let desc = unsafe { &*(out.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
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

fn query_drive_temperature(handle: windows::Win32::Foundation::HANDLE) -> Option<i32> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceTemperatureProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut buf = vec![0u8; 512];
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&query as *const STORAGE_PROPERTY_QUERY) as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(buf.as_mut_ptr() as *mut _),
            buf.len() as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_err()
        || (returned as usize) < std::mem::size_of::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>()
    {
        return None;
    }

    let desc = unsafe { &*(buf.as_ptr() as *const STORAGE_TEMPERATURE_DATA_DESCRIPTOR) };
    if desc.InfoCount > 0 {
        let temp = desc.TemperatureInfo[0].Temperature as i32;
        if (-20..=150).contains(&temp) && temp != 0 {
            return Some(temp);
        }
    }
    None
}

fn attach_pdh_disk_latency(drives: &mut Vec<PhysicalDriveInfo>) {
    let Ok(mut q) = PdhQuery::open() else {
        return;
    };
    let c_read = q
        .add_english_counter(r"\PhysicalDisk(_Total)\Avg. Disk sec/Read")
        .ok();
    let c_write = q
        .add_english_counter(r"\PhysicalDisk(_Total)\Avg. Disk sec/Write")
        .ok();
    let c_queue = q
        .add_english_counter(r"\PhysicalDisk(_Total)\Current Disk Queue Length")
        .ok();
    let c_time = q
        .add_english_counter(r"\PhysicalDisk(_Total)\% Disk Time")
        .ok();

    if q.collect().is_err() {
        return;
    }
    std::thread::sleep(Duration::from_millis(450));
    if q.collect().is_err() {
        return;
    }

    let read_ms = c_read
        .and_then(|c| q.read_f64(c))
        .map(|v| (v * 1000.0).max(0.0));
    let write_ms = c_write
        .and_then(|c| q.read_f64(c))
        .map(|v| (v * 1000.0).max(0.0));
    let queue = c_queue.and_then(|c| q.read_f64(c)).map(|v| v.max(0.0));
    let time_pct = c_time
        .and_then(|c| q.read_f64(c))
        .map(|v| v.clamp(0.0, 100.0));

    if drives.is_empty() {
        drives.push(PhysicalDriveInfo {
            drive_index: 0,
            model: "System Storage (_Total)".to_string(),
            bus_type: "Unknown".to_string(),
            is_os_drive: true,
            incurs_seek_penalty: None,
            trim_supported: None,
            temperature_celsius: None,
            avg_read_latency_ms: read_ms,
            avg_write_latency_ms: write_ms,
            avg_queue_length: queue,
            disk_time_pct: time_pct,
        });
    } else {
        let idx = drives.iter().position(|d| d.is_os_drive).unwrap_or(0);
        let os_drv = &mut drives[idx];
        os_drv.avg_read_latency_ms = read_ms;
        os_drv.avg_write_latency_ms = write_ms;
        os_drv.avg_queue_length = queue;
        os_drv.disk_time_pct = time_pct;
    }
}

fn collect_reclaimable_buckets(ctx: &CollectionContext) -> Vec<ReclaimableBucket> {
    let mut targets: Vec<(&'static str, PathBuf, bool)> = Vec::new();

    if let Ok(temp) = std::env::var("TEMP") {
        targets.push(("User Temporary Files", PathBuf::from(temp), true));
    }
    targets.push(("Windows Temp", PathBuf::from(r"C:\Windows\Temp"), true));
    targets.push((
        "Windows Update Download Cache",
        PathBuf::from(r"C:\Windows\SoftwareDistribution\Download"),
        true,
    ));
    targets.push((
        "Kernel Minidumps",
        PathBuf::from(r"C:\Windows\Minidump"),
        true,
    ));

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
        targets.push(("NuGet HTTP Cache", p.join(r".nuget\packages"), false));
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

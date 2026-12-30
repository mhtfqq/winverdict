/// Creates a native Windows System Restore Point via `srclient.dll!SRSetRestorePointW`.
/// Requires Administrator elevation and System Protection enabled on the OS volume.
#[cfg(windows)]
pub fn create_system_restore_point(description: &str) -> Result<String, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows::core::{PCWSTR, s};

    // Official Microsoft SRRestorePtApi.h packed struct layout (pack(1))
    const BEGIN_SYSTEM_CHANGE: u32 = 100;
    const MODIFY_SETTINGS: u32 = 12;

    #[repr(C, packed)]
    struct RestorePointInfoW {
        dw_event_type: u32,
        dw_restore_pt_type: u32,
        ll_sequence_number: i64,
        sz_description: [u16; 256],
    }

    #[repr(C, packed)]
    #[derive(Default)]
    struct StateMgrStatus {
        n_status: u32,
        ll_sequence_number: i64,
    }

    type SrSetRestorePointWFn =
        unsafe extern "system" fn(*const RestorePointInfoW, *mut StateMgrStatus) -> i32;

    let dll_name: Vec<u16> = OsStr::new("srclient.dll")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let module = unsafe { LoadLibraryW(PCWSTR(dll_name.as_ptr())) }.map_err(|_| {
        "Could not load srclient.dll (System Restore client unavailable).".to_string()
    })?;

    struct LibGuard(windows::Win32::Foundation::HMODULE);
    impl Drop for LibGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
    let _guard = LibGuard(module);

    let proc = unsafe { GetProcAddress(module, s!("SRSetRestorePointW")) }
        .ok_or_else(|| "SRSetRestorePointW export not found in srclient.dll.".to_string())?;
    let func: SrSetRestorePointWFn = unsafe { std::mem::transmute(proc) };

    let mut desc_buf = [0u16; 256];
    for (i, unit) in OsStr::new(description).encode_wide().take(255).enumerate() {
        desc_buf[i] = unit;
    }

    let info = RestorePointInfoW {
        dw_event_type: BEGIN_SYSTEM_CHANGE,
        dw_restore_pt_type: MODIFY_SETTINGS,
        ll_sequence_number: 0,
        sz_description: desc_buf,
    };
    let mut status = StateMgrStatus::default();
    let ok = unsafe { func(&info, &mut status) };

    let status_code = status.n_status;
    let seq = status.ll_sequence_number;

    if ok != 0 && status_code == 0 {
        Ok(format!(
            "Created Windows System Restore Point #{seq} (`{description}`)."
        ))
    } else if status_code == 5 {
        Err("Creating a Windows System Restore Point requires Administrator mode.".to_string())
    } else if status_code == 1058 {
        Err("Windows System Protection / Volume Shadow Copy service is currently disabled on this PC.".to_string())
    } else if status_code == 1359 {
        Err(
            "Windows throttles restore point creation to once every 24 hours by default."
                .to_string(),
        )
    } else {
        Err(format!(
            "Windows System Restore returned status code {status_code}."
        ))
    }
}

#[cfg(not(windows))]
pub fn create_system_restore_point(_description: &str) -> Result<String, String> {
    Err("Windows System Restore Points are only supported on Windows.".to_string())
}

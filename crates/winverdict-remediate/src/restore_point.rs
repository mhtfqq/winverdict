use crate::types::RemediationError;
use winverdict_core::Msg;

/// Creates a native Windows System Restore Point via `srclient.dll!SRSetRestorePointW`.
/// Returns its sequence number.
///
/// Requires Administrator elevation and System Protection enabled on the OS volume.
#[cfg(windows)]
pub fn create_system_restore_point(description: &str) -> Result<i64, RemediationError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows::core::{s, w};

    // Official Microsoft SRRestorePtApi.h packed struct layout (pack(1))
    const BEGIN_SYSTEM_CHANGE: u32 = 100;
    const END_SYSTEM_CHANGE: u32 = 101;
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

    // Restricting the search to System32 rules out a planted DLL next to the executable.
    let module = unsafe { LoadLibraryExW(w!("srclient.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .map_err(|e| RemediationError::with(Msg::ErrRestoreFailed, e))?;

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
        .ok_or_else(|| RemediationError::with(Msg::ErrRestoreFailed, "SRSetRestorePointW"))?;
    let func: SrSetRestorePointWFn = unsafe { std::mem::transmute(proc) };

    let mut desc_buf = [0u16; 256];
    for (i, unit) in OsStr::new(description).encode_wide().take(255).enumerate() {
        desc_buf[i] = unit;
    }

    let mut info = RestorePointInfoW {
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
        if seq <= 0 {
            return Err(RemediationError::new(Msg::ErrRestoreThrottled));
        }
        // Nothing is installed between begin and end; this only closes the change set.
        info.dw_event_type = END_SYSTEM_CHANGE;
        info.ll_sequence_number = seq;
        let mut end_status = StateMgrStatus::default();
        unsafe { func(&info, &mut end_status) };
        return Ok(seq);
    }
    Err(match status_code {
        5 => RemediationError::new(Msg::ErrRestoreNeedsAdmin),
        1058 => RemediationError::new(Msg::ErrRestoreDisabled),
        1359 => RemediationError::new(Msg::ErrRestoreThrottled),
        code => RemediationError::with(Msg::ErrRestoreFailed, code),
    })
}

#[cfg(not(windows))]
pub fn create_system_restore_point(_description: &str) -> Result<i64, RemediationError> {
    Err(RemediationError::new(Msg::ErrUnsupported))
}

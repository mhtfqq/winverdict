use crate::journal::new_entry_id;
use crate::types::{
    DryRunPreview, ExecutionOutcome, JournalEntry, RiskTier, RollbackPayload, SafeActionKind,
};
use chrono::Utc;

const HKCU_STARTUP_APPROVED_RUN: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

/// Builds the dry-run preview for toggling a current-user (`HKCU`) startup application
/// using Windows 11's native reversible `StartupApproved\Run` flag (identical to Task Manager).
pub fn preview_toggle_user_startup(name: &str, command: &str, enable: bool) -> DryRunPreview {
    let verb = if enable { "Enable" } else { "Disable" };
    DryRunPreview {
        action: SafeActionKind::ToggleUserStartup {
            name: name.to_string(),
            enable,
        },
        risk_tier: RiskTier::Safe,
        reversible: true,
        title: format!("{verb} Startup App: {name}"),
        summary: format!(
            "Updates Windows StartupApproved flag under HKCU\\{HKCU_STARTUP_APPROVED_RUN} to {verb} `{name}` at sign-in without deleting its Run entry."
        ),
        affected_items: vec![
            format!("Registry Key: HKCU\\{HKCU_STARTUP_APPROVED_RUN}"),
            format!("Value Name: {name}"),
            format!("Command (preserved): {command}"),
        ],
        estimated_reclaim_bytes: None,
        warnings: vec![],
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn read_hkcu_approved_bytes(name: &str) -> Option<Vec<u8>> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, REG_BINARY, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };
    use windows::core::PCWSTR;

    let sub = to_wide(HKCU_STARTUP_APPROVED_RUN);
    let mut hkey = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(sub.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    } != ERROR_SUCCESS
    {
        return None;
    }

    let val = to_wide(name);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut size),
        )
    };
    let res = if status == ERROR_SUCCESS && val_type == REG_BINARY && size > 0 {
        let mut buf = vec![0u8; size as usize];
        let st2 = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(val.as_ptr()),
                None,
                Some(&mut val_type),
                Some(buf.as_mut_ptr()),
                Some(&mut size),
            )
        };
        if st2 == ERROR_SUCCESS {
            buf.truncate(size as usize);
            Some(buf)
        } else {
            None
        }
    } else {
        None
    };

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    res
}

#[cfg(windows)]
fn write_hkcu_approved_bytes(name: &str, bytes: Option<&[u8]>) -> Result<(), String> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_BINARY, REG_OPTION_NON_VOLATILE, RegCloseKey,
        RegCreateKeyExW, RegDeleteValueW, RegSetValueExW,
    };
    use windows::core::PCWSTR;

    let sub = to_wide(HKCU_STARTUP_APPROVED_RUN);
    let mut hkey = HKEY::default();
    let st = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(sub.as_ptr()),
            Some(0),
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    };
    if st != ERROR_SUCCESS {
        return Err(format!(
            "Could not open HKCU StartupApproved key (code {}).",
            st.0
        ));
    }

    let val = to_wide(name);
    let result = match bytes {
        Some(data) => {
            let set_st = unsafe {
                RegSetValueExW(hkey, PCWSTR(val.as_ptr()), Some(0), REG_BINARY, Some(data))
            };
            if set_st == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(format!(
                    "Failed to write StartupApproved value (code {}).",
                    set_st.0
                ))
            }
        }
        None => {
            let del_st = unsafe { RegDeleteValueW(hkey, PCWSTR(val.as_ptr())) };
            // ERROR_FILE_NOT_FOUND (2) is fine if already absent
            if del_st == ERROR_SUCCESS || del_st.0 == 2 {
                Ok(())
            } else {
                Err(format!(
                    "Failed to remove StartupApproved value (code {}).",
                    del_st.0
                ))
            }
        }
    };

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    result
}

/// Applies the native Windows 11 `StartupApproved\Run` flag (12 bytes) and captures
/// exact prior bytes in the returned `JournalEntry` for lossless rollback.
#[cfg(windows)]
pub fn execute_toggle_user_startup(name: &str, enable: bool) -> Result<ExecutionOutcome, String> {
    let previous_bytes = read_hkcu_approved_bytes(name);

    // Windows 11 Task Manager format: 12-byte REG_BINARY where byte[0] = 0x02 (enabled) or 0x03 (disabled).
    let mut new_bytes = [0u8; 12];
    new_bytes[0] = if enable { 0x02 } else { 0x03 };
    write_hkcu_approved_bytes(name, Some(&new_bytes))?;

    let verb = if enable { "Enabled" } else { "Disabled" };
    let summary = format!("{verb} user startup entry `{name}` (100% reversible via Undo Journal).");
    let entry = JournalEntry {
        id: new_entry_id("startup"),
        timestamp: Utc::now(),
        title: format!("{verb} Startup App: {name}"),
        detail: summary.clone(),
        reversible: true,
        rolled_back: false,
        rolled_back_at: None,
        rollback_payload: RollbackPayload::UserStartupApproved {
            name: name.to_string(),
            previous_bytes,
        },
    };

    Ok(ExecutionOutcome {
        summary,
        bytes_reclaimed: 0,
        items_affected: 1,
        items_skipped: 0,
        journal_entry: entry,
    })
}

#[cfg(not(windows))]
pub fn execute_toggle_user_startup(_name: &str, _enable: bool) -> Result<ExecutionOutcome, String> {
    Err("StartupApproved toggling is only supported on Windows.".to_string())
}

#[cfg(windows)]
pub fn rollback_user_startup(name: &str, previous_bytes: Option<&[u8]>) -> Result<(), String> {
    write_hkcu_approved_bytes(name, previous_bytes)
}

#[cfg(not(windows))]
pub fn rollback_user_startup(_name: &str, _previous_bytes: Option<&[u8]>) -> Result<(), String> {
    Err("StartupApproved rollback is only supported on Windows.".to_string())
}

use chrono::{DateTime, Utc};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRender, EvtRenderEventXml,
};
use windows::Win32::System::Performance::{
    PDH_FMT_COUNTERVALUE, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY, PdhAddEnglishCounterW,
    PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterValue, PdhOpenQueryW,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
};
use windows::Win32::System::Services::{CloseServiceHandle, SC_HANDLE};
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, PWSTR};
use winverdict_core::SystemIdentity;

/// Converts a Rust string into a NUL-terminated UTF-16 buffer for Win32 `*W` APIs.
pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Converts a NUL-terminated UTF-16 slice into a Rust `String`.
pub fn from_wide_slice(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Converts a raw `PWSTR` pointer to a Rust `String`.
///
/// # Safety
/// Pointer must be valid and NUL-terminated, or null.
pub unsafe fn from_pwstr(ptr: PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.0.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr.0, len);
        String::from_utf16_lossy(slice)
    }
}

// ---------------------------------------------------------------------------
// RAII Win32 Handle Guards
// ---------------------------------------------------------------------------

pub struct OwnedHandle(pub HANDLE);

impl OwnedHandle {
    pub fn is_valid(&self) -> bool {
        !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE && !self.0.0.is_null()
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub struct OwnedScHandle(pub SC_HANDLE);

impl Drop for OwnedScHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

pub struct OwnedRegKey(pub HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

pub struct OwnedEvtHandle(pub EVT_HANDLE);

impl Drop for OwnedEvtHandle {
    fn drop(&mut self) {
        if self.0.0 != 0 {
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Safe Locale-Invariant PDH Query Wrapper
// ---------------------------------------------------------------------------

pub struct PdhQuery {
    handle: PDH_HQUERY,
}

impl PdhQuery {
    pub fn open() -> Result<Self, u32> {
        let mut handle = PDH_HQUERY::default();
        let status = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut handle) };
        if status == 0 {
            Ok(Self { handle })
        } else {
            Err(status)
        }
    }

    /// Always uses `PdhAddEnglishCounterW` so counter paths work identically on
    /// non-English Windows 11 locales.
    pub fn add_english_counter(&mut self, path: &str) -> Result<PDH_HCOUNTER, u32> {
        let wide = to_wide(path);
        let mut counter = PDH_HCOUNTER::default();
        let status =
            unsafe { PdhAddEnglishCounterW(self.handle, PCWSTR(wide.as_ptr()), 0, &mut counter) };
        if status == 0 {
            Ok(counter)
        } else {
            Err(status)
        }
    }

    pub fn collect(&mut self) -> Result<(), u32> {
        let status = unsafe { PdhCollectQueryData(self.handle) };
        if status == 0 { Ok(()) } else { Err(status) }
    }

    pub fn read_f64(&self, counter: PDH_HCOUNTER) -> Option<f64> {
        let mut value = PDH_FMT_COUNTERVALUE::default();
        let status =
            unsafe { PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, None, &mut value) };
        if status == 0 {
            let v = unsafe { value.Anonymous.doubleValue };
            if v.is_finite() {
                return Some(v);
            }
        }
        None
    }
}

impl Drop for PdhQuery {
    fn drop(&mut self) {
        if !self.handle.0.is_null() {
            unsafe {
                let _ = PdhCloseQuery(self.handle);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Safe Registry Helpers (Read-Only)
// ---------------------------------------------------------------------------

pub fn open_reg_key_readonly(root: HKEY, subkey: &str) -> Option<OwnedRegKey> {
    let wide = to_wide(subkey);
    let mut hkey = HKEY::default();
    let status =
        unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), Some(0), KEY_READ, &mut hkey) };
    if status == ERROR_SUCCESS {
        Some(OwnedRegKey(hkey))
    } else {
        None
    }
}

pub fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let key = open_reg_key_readonly(root, subkey)?;
    let val_wide = to_wide(value_name);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut size: u32 = 0;

    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(val_wide.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS || size == 0 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
        return None;
    }

    let mut buf = vec![0u16; (size as usize).div_ceil(2)];
    let mut actual_size = (buf.len() * 2) as u32;
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(val_wide.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut actual_size),
        )
    };
    if status == ERROR_SUCCESS {
        Some(from_wide_slice(&buf))
    } else {
        None
    }
}

pub fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let key = open_reg_key_readonly(root, subkey)?;
    let val_wide = to_wide(value_name);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut data: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;

    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(val_wide.as_ptr()),
            None,
            Some(&mut val_type),
            Some((&mut data as *mut u32) as *mut u8),
            Some(&mut size),
        )
    };
    if status == ERROR_SUCCESS && val_type == REG_DWORD {
        Some(data)
    } else {
        None
    }
}

pub fn read_reg_binary(root: HKEY, subkey: &str, value_name: &str) -> Option<Vec<u8>> {
    let key = open_reg_key_readonly(root, subkey)?;
    let val_wide = to_wide(value_name);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut size: u32 = 0;

    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(val_wide.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS || size == 0 || val_type != REG_BINARY {
        return None;
    }

    let mut buf = vec![0u8; size as usize];
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(val_wide.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
    };
    if status == ERROR_SUCCESS {
        buf.truncate(size as usize);
        Some(buf)
    } else {
        None
    }
}

/// Enumerates all `REG_SZ` and `REG_EXPAND_SZ` values inside a registry key.
pub fn enum_reg_string_values(root: HKEY, subkey: &str) -> Vec<(String, String)> {
    let Some(key) = open_reg_key_readonly(root, subkey) else {
        return Vec::new();
    };

    let mut results = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut name_buf = vec![0u16; 512];
        let mut name_len = name_buf.len() as u32;
        let mut val_type: u32 = 0;
        let mut data_buf = vec![0u8; 4096];
        let mut data_len = data_buf.len() as u32;

        let status = unsafe {
            RegEnumValueW(
                key.0,
                index,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut val_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if status != ERROR_SUCCESS {
            break;
        }
        index += 1;

        if val_type == REG_SZ.0 || val_type == REG_EXPAND_SZ.0 {
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let wide_len = (data_len as usize) / 2;
            let mut wide_data = Vec::with_capacity(wide_len);
            for chunk in data_buf[..wide_len * 2].as_chunks::<2>().0 {
                wide_data.push(u16::from_le_bytes([chunk[0], chunk[1]]));
            }
            let value = from_wide_slice(&wide_data);
            results.push((name, value));
        }
    }

    results
}

// ---------------------------------------------------------------------------
// Privilege, Elevation & System Identity
// ---------------------------------------------------------------------------

pub fn is_current_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let _guard = OwnedHandle(token);
        let mut elevation = TOKEN_ELEVATION::default();
        let mut return_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION) as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_len,
        );
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

pub fn relaunch_current_exe_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_str = exe.to_string_lossy().to_string();
    let verb = to_wide("runas");
    let file = to_wide(&exe_str);
    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res.0 as isize) > 32 {
        Ok(())
    } else {
        Err("Elevation request was declined or failed.".to_string())
    }
}

pub fn shell_open_uri(uri: &str) -> Result<(), String> {
    let verb = to_wide("open");
    let target = to_wide(uri);
    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!("Failed to open Windows Settings URI: {uri}"))
    }
}

pub fn collect_system_identity() -> SystemIdentity {
    let subkey = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let build_num = read_reg_string(HKEY_LOCAL_MACHINE, subkey, "CurrentBuildNumber")
        .unwrap_or_else(|| "Unknown".to_string());
    let ubr = read_reg_dword(HKEY_LOCAL_MACHINE, subkey, "UBR");
    let display_ver = read_reg_string(HKEY_LOCAL_MACHINE, subkey, "DisplayVersion");
    let product_raw = read_reg_string(HKEY_LOCAL_MACHINE, subkey, "ProductName")
        .unwrap_or_else(|| "Windows".to_string());

    // Windows 11 keeps "Windows 10" in ProductName for legacy compatibility;
    // builds >= 22000 are Windows 11.
    let build_int: u32 = build_num.parse().unwrap_or(0);
    let os_name = if build_int >= 22000 {
        product_raw.replace("Windows 10", "Windows 11")
    } else {
        product_raw
    };

    let os_build = match (display_ver, ubr) {
        (Some(dv), Some(u)) => format!("{dv} (Build {build_num}.{u})"),
        (None, Some(u)) => format!("Build {build_num}.{u}"),
        (Some(dv), None) => format!("{dv} (Build {build_num})"),
        (None, None) => format!("Build {build_num}"),
    };

    let computer_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Unknown".to_string());
    let username = std::env::var("USERNAME").unwrap_or_else(|_| "Unknown".to_string());
    let uptime_seconds = unsafe { GetTickCount64() } / 1000;

    SystemIdentity {
        computer_name,
        username,
        os_name,
        os_build,
        architecture: std::env::consts::ARCH.to_string(),
        uptime_seconds,
    }
}

// ---------------------------------------------------------------------------
// Shared Read-Only Windows Event Log Query & XML Helpers
// ---------------------------------------------------------------------------

/// Queries up to `max_events` recent XML event payloads from a Windows Event Log channel.
pub fn query_event_log_xmls(
    channel: &str,
    xpath: &str,
    max_events: usize,
) -> Result<Vec<String>, u32> {
    let ch_wide = to_wide(channel);
    let q_wide = to_wide(xpath);

    let handle = unsafe {
        EvtQuery(
            None,
            PCWSTR(ch_wide.as_ptr()),
            PCWSTR(q_wide.as_ptr()),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    }
    .map_err(|e| e.code().0 as u32)?;
    let _guard = OwnedEvtHandle(handle);

    let mut xmls = Vec::new();
    let batch_size = max_events.clamp(1, 32);
    let mut raw_events = vec![0isize; batch_size];

    while xmls.len() < max_events {
        let mut returned = 0u32;
        let remain = (max_events - xmls.len()).min(batch_size);
        let ok = unsafe { EvtNext(handle, &mut raw_events[..remain], 2000, 0, &mut returned) };
        if ok.is_err() || returned == 0 {
            break;
        }
        for &raw in &raw_events[..returned as usize] {
            let ev = OwnedEvtHandle(EVT_HANDLE(raw));
            if let Some(xml) = render_event_xml(ev.0) {
                xmls.push(xml);
            }
        }
    }

    Ok(xmls)
}

pub fn render_event_xml(event: EVT_HANDLE) -> Option<String> {
    let mut used = 0u32;
    let mut prop_count = 0u32;
    let _ = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            0,
            None,
            &mut used,
            &mut prop_count,
        )
    };
    if used == 0 {
        return None;
    }
    let mut buf = vec![0u16; (used as usize).div_ceil(2)];
    let ok = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr() as *mut _),
            &mut used,
            &mut prop_count,
        )
    };
    if ok.is_ok() {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..len]))
    } else {
        None
    }
}

pub fn extract_xml_attr(xml: &str, attr_name: &str) -> Option<String> {
    let sq = format!("{attr_name}='");
    let dq = format!("{attr_name}=\"");
    let (start_idx, quote) = if let Some(i) = xml.find(&sq) {
        (i + sq.len(), '\'')
    } else {
        let i = xml.find(&dq)?;
        (i + dq.len(), '"')
    };
    let rest = &xml[start_idx..];
    let end = rest.find(quote)?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

pub fn extract_xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

pub fn extract_xml_data_by_name(xml: &str, name: &str) -> Option<String> {
    let sq = format!("Name='{name}'>");
    let dq = format!("Name=\"{name}\">");
    let start = xml
        .find(&sq)
        .map(|i| i + sq.len())
        .or_else(|| xml.find(&dq).map(|i| i + dq.len()))?;
    let rest = &xml[start..];
    let end = rest.find("</Data>")?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

/// Extracts all `<Data>...</Data>` positional values inside `<EventData>`.
pub fn extract_xml_positional_data(xml: &str) -> Vec<String> {
    let mut vals = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<Data>") {
        let after = &rest[pos + 6..];
        let Some(end) = after.find("</Data>") else {
            break;
        };
        vals.push(after[..end].trim().to_string());
        rest = &after[end + 7..];
    }
    vals
}

pub fn extract_xml_time_created(xml: &str) -> Option<DateTime<Utc>> {
    let ts = extract_xml_attr(xml, "SystemTime")?;
    DateTime::parse_from_rfc3339(&ts)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

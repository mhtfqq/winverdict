mod event_log;
mod files;
mod journal;
mod listing;
mod nt;
pub mod tray;
mod version;
mod watch;

pub use event_log::*;
pub use files::{
    Sha256, file_identity, fixed_drives, is_on_local_drive, local_drives, show_in_explorer,
};
pub use journal::{ChangeJournal, JournalState};
pub use listing::{FolderItem, file_id, list_folder};
pub use nt::{SystemProcess, query_code_integrity, query_isolated_user_mode, system_processes};
pub use tray::{TrayConfig, TrayEvent, TrayIcon};
pub use version::file_company_name;
pub use watch::{Change, DirectoryWatcher};

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
use windows::Win32::System::EventLog::{EVT_HANDLE, EvtClose};
use windows::Win32::System::Performance::{
    PDH_FMT_COUNTERVALUE, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY,
    PDH_MORE_DATA, PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData,
    PdhGetFormattedCounterArrayW, PdhGetFormattedCounterValue, PdhOpenQueryW,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW,
    RegQueryValueExW,
};
use windows::Win32::System::Services::{CloseServiceHandle, SC_HANDLE};
use windows::Win32::System::SystemInformation::{GetSystemWindowsDirectoryW, GetTickCount64};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, PWSTR};
use winverdict_core::SystemIdentity;

const MAX_REG_VALUE_BYTES: usize = 1024 * 1024;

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

/// Zeroed heap buffer aligned for any Win32 structure.
///
/// A `Vec<u8>` only guarantees byte alignment, so casting it to a structure is undefined behavior.
pub struct AlignedBuf {
    words: Vec<u64>,
    len: usize,
}

impl AlignedBuf {
    pub fn new(len: usize) -> Self {
        Self {
            words: vec![0; len.div_ceil(8).max(1)],
            len,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_ptr<T>(&self) -> *const T {
        self.words.as_ptr().cast()
    }

    pub fn as_mut_ptr<T>(&mut self) -> *mut T {
        self.words.as_mut_ptr().cast()
    }

    pub fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast(), self.len) }
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.words.as_mut_ptr().cast(), self.len) }
    }
}

/// The real Windows directory, independent of the `SystemRoot` environment variable.
pub fn windows_dir() -> PathBuf {
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if len == 0 || len >= buf.len() {
        PathBuf::from(r"C:\Windows")
    } else {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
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

    /// Reads every instance of a wildcard counter as `(instance name, value)`.
    pub fn read_array(&self, counter: PDH_HCOUNTER) -> Vec<(String, f64)> {
        let mut size = 0u32;
        let mut count = 0u32;
        // Instances can appear between the sizing and the reading call, so retry a few times.
        for _ in 0..4 {
            let mut buf = AlignedBuf::new(size as usize);
            let items = buf.as_mut_ptr::<PDH_FMT_COUNTERVALUE_ITEM_W>();
            let status = unsafe {
                PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut size,
                    &mut count,
                    (size > 0).then_some(items),
                )
            };
            if status == PDH_MORE_DATA {
                continue;
            }
            if status != 0 || size == 0 {
                return Vec::new();
            }
            let items = unsafe {
                std::slice::from_raw_parts(
                    buf.as_ptr::<PDH_FMT_COUNTERVALUE_ITEM_W>(),
                    count as usize,
                )
            };
            return items
                .iter()
                .filter(|item| item.FmtValue.CStatus <= 1)
                .map(|item| unsafe {
                    (from_pwstr(item.szName), item.FmtValue.Anonymous.doubleValue)
                })
                .filter(|(_, value)| value.is_finite())
                .collect();
        }
        Vec::new()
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

/// Counts and maximum lengths reported by `RegQueryInfoKeyW`.
#[derive(Default)]
struct KeyInfo {
    max_subkey_chars: u32,
    max_value_name_chars: u32,
    max_value_bytes: u32,
}

fn query_key_info(key: &OwnedRegKey) -> KeyInfo {
    let mut info = KeyInfo::default();
    let _ = unsafe {
        RegQueryInfoKeyW(
            key.0,
            None,
            None,
            None,
            None,
            Some(&mut info.max_subkey_chars),
            None,
            None,
            Some(&mut info.max_value_name_chars),
            Some(&mut info.max_value_bytes),
            None,
            None,
        )
    };
    info
}

/// Enumerates all `REG_SZ` and `REG_EXPAND_SZ` values inside a registry key.
pub fn enum_reg_string_values(root: HKEY, subkey: &str) -> Vec<(String, String)> {
    let Some(key) = open_reg_key_readonly(root, subkey) else {
        return Vec::new();
    };
    let info = query_key_info(&key);
    let mut name_buf = vec![0u16; info.max_value_name_chars.max(255) as usize + 1];
    let mut data_buf = vec![0u8; info.max_value_bytes.max(4096) as usize + 2];

    let mut results = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut name_len = name_buf.len() as u32;
        let mut val_type: u32 = 0;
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
        if status == ERROR_MORE_DATA && data_buf.len() < MAX_REG_VALUE_BYTES {
            // A value grew after the sizes were queried. Retry it instead of losing the rest.
            data_buf.resize(data_buf.len() * 2, 0);
            name_buf.resize(name_buf.len() * 2, 0);
            continue;
        }
        index += 1;
        if status == ERROR_MORE_DATA {
            continue;
        }
        if status != ERROR_SUCCESS {
            break;
        }

        if val_type == REG_SZ.0 || val_type == REG_EXPAND_SZ.0 {
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let wide: Vec<u16> = data_buf[..data_len as usize]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            results.push((name, from_wide_slice(&wide)));
        }
    }

    results
}

/// Enumerates the names of all direct subkeys.
pub fn enum_reg_subkeys(root: HKEY, subkey: &str) -> Vec<String> {
    let Some(key) = open_reg_key_readonly(root, subkey) else {
        return Vec::new();
    };
    let mut buf = vec![0u16; query_key_info(&key).max_subkey_chars.max(255) as usize + 1];
    let mut names = Vec::new();
    for index in 0.. {
        let mut len = buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                key.0,
                index,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if status == ERROR_MORE_DATA {
            continue;
        }
        if status != ERROR_SUCCESS {
            break;
        }
        names.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    names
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

/// Closes the console window that Windows opened only for this process.
///
/// The manifest's `consoleAllocationPolicy` avoids that window on Windows 11 24H2 and later; this
/// covers older versions. A terminal shared with a shell is left alone.
pub fn release_own_console() {
    let mut pids = [0u32; 2];
    unsafe {
        if GetConsoleProcessList(&mut pids) == 1 {
            let _ = FreeConsole();
        }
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

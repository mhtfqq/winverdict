use crate::types::{DryRunPreview, RemediationError, SafeActionKind};
use winverdict_core::Msg;

/// `HKCU` subkeys used by the startup toggle.
#[derive(Debug, Clone)]
pub struct StartupKeys {
    pub run: String,
    pub approved: String,
}

impl Default for StartupKeys {
    fn default() -> Self {
        Self {
            run: r"Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            approved: r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
                .to_string(),
        }
    }
}

/// Builds the dry-run preview for toggling a current-user (`HKCU`) startup application
/// using Windows 11's native reversible `StartupApproved\Run` flag (identical to Task Manager).
pub(crate) fn preview(
    keys: &StartupKeys,
    name: &str,
    enable: bool,
) -> Result<DryRunPreview, RemediationError> {
    let command = read_run_command(keys, name)?
        .ok_or_else(|| RemediationError::with(Msg::ErrRunEntryMissing, name))?;
    let flag = if enable { "0x02" } else { "0x03" };
    Ok(DryRunPreview::new(
        SafeActionKind::ToggleUserStartup {
            name: name.to_string(),
            enable,
        },
        format!(r"HKCU\{}", keys.approved),
        vec![
            format!(r"HKCU\{}", keys.approved),
            format!("  \"{name}\" = REG_BINARY, first byte {flag}"),
            format!(r"HKCU\{}", keys.run),
            format!("  \"{name}\" = {command}"),
        ],
    ))
}

/// 12-byte Task Manager record: state flag, then the FILETIME at which the entry was disabled.
fn approved_record(enable: bool, now: chrono::DateTime<chrono::Utc>) -> [u8; 12] {
    /// Seconds between 1601-01-01 and 1970-01-01.
    const FILETIME_UNIX_OFFSET: i64 = 11_644_473_600;
    let mut record = [0u8; 12];
    if enable {
        record[0] = 0x02;
    } else {
        record[0] = 0x03;
        let filetime = (now.timestamp() + FILETIME_UNIX_OFFSET) * 10_000_000
            + i64::from(now.timestamp_subsec_nanos() / 100);
        record[4..].copy_from_slice(&filetime.to_le_bytes());
    }
    record
}

pub(crate) fn write_state(
    keys: &StartupKeys,
    name: &str,
    enable: bool,
) -> Result<(), RemediationError> {
    write_approved(
        keys,
        name,
        Some(&approved_record(enable, chrono::Utc::now())),
    )
}

#[cfg(windows)]
mod registry {
    use super::{Msg, RemediationError, StartupKeys};
    use windows::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY, REG_EXPAND_SZ,
        REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
        RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows::core::PCWSTR;

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn error(code: WIN32_ERROR) -> RemediationError {
        RemediationError::with(
            Msg::ErrRegistry,
            windows::core::Error::from(code.to_hresult()),
        )
    }

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }

    impl Key {
        fn open(path: &str, access: REG_SAM_FLAGS) -> Result<Option<Self>, RemediationError> {
            let path = to_wide(path);
            let mut key = HKEY::default();
            match unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(path.as_ptr()),
                    Some(0),
                    access,
                    &mut key,
                )
            } {
                ERROR_SUCCESS => Ok(Some(Self(key))),
                ERROR_FILE_NOT_FOUND => Ok(None),
                code => Err(error(code)),
            }
        }

        fn create(path: &str) -> Result<Self, RemediationError> {
            let path = to_wide(path);
            let mut key = HKEY::default();
            match unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(path.as_ptr()),
                    Some(0),
                    PCWSTR::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_SET_VALUE,
                    None,
                    &mut key,
                    None,
                )
            } {
                ERROR_SUCCESS => Ok(Self(key)),
                code => Err(error(code)),
            }
        }

        fn read(&self, name: &str) -> Result<Option<(REG_VALUE_TYPE, Vec<u8>)>, RemediationError> {
            let name = to_wide(name);
            let mut data = vec![0u8; 1024];
            for _ in 0..4 {
                let mut kind = REG_VALUE_TYPE::default();
                let mut size = data.len() as u32;
                match unsafe {
                    RegQueryValueExW(
                        self.0,
                        PCWSTR(name.as_ptr()),
                        None,
                        Some(&mut kind),
                        Some(data.as_mut_ptr()),
                        Some(&mut size),
                    )
                } {
                    ERROR_SUCCESS => {
                        data.truncate(size as usize);
                        return Ok(Some((kind, data)));
                    }
                    ERROR_FILE_NOT_FOUND => return Ok(None),
                    ERROR_MORE_DATA => data = vec![0u8; size as usize],
                    code => return Err(error(code)),
                }
            }
            Err(error(ERROR_MORE_DATA))
        }

        fn write(
            &self,
            name: &str,
            kind: REG_VALUE_TYPE,
            data: &[u8],
        ) -> Result<(), RemediationError> {
            let name = to_wide(name);
            match unsafe {
                RegSetValueExW(self.0, PCWSTR(name.as_ptr()), Some(0), kind, Some(data))
            } {
                ERROR_SUCCESS => Ok(()),
                code => Err(error(code)),
            }
        }

        fn delete(&self, name: &str) -> Result<(), RemediationError> {
            let name = to_wide(name);
            match unsafe { RegDeleteValueW(self.0, PCWSTR(name.as_ptr())) } {
                ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
                code => Err(error(code)),
            }
        }
    }

    pub fn read_run_command(
        keys: &StartupKeys,
        name: &str,
    ) -> Result<Option<String>, RemediationError> {
        let Some(key) = Key::open(&keys.run, KEY_QUERY_VALUE)? else {
            return Ok(None);
        };
        Ok(key
            .read(name)?
            .filter(|(kind, _)| *kind == REG_SZ || *kind == REG_EXPAND_SZ)
            .map(|(_, data)| {
                let (units, _) = data.as_chunks::<2>();
                let text: Vec<u16> = units.iter().map(|c| u16::from_le_bytes(*c)).collect();
                String::from_utf16_lossy(&text)
                    .trim_end_matches('\0')
                    .to_string()
            }))
    }

    /// Exact current record. Fails rather than reporting "absent" if the value cannot be read,
    /// because rollback would then delete it.
    pub fn read_approved(
        keys: &StartupKeys,
        name: &str,
    ) -> Result<Option<Vec<u8>>, RemediationError> {
        let Some(key) = Key::open(&keys.approved, KEY_QUERY_VALUE)? else {
            return Ok(None);
        };
        match key.read(name)? {
            None => Ok(None),
            Some((REG_BINARY, data)) => Ok(Some(data)),
            Some((kind, _)) => Err(RemediationError::with(
                Msg::ErrRegistry,
                format!("unexpected value type {}", kind.0),
            )),
        }
    }

    pub fn write_approved(
        keys: &StartupKeys,
        name: &str,
        bytes: Option<&[u8]>,
    ) -> Result<(), RemediationError> {
        let key = Key::create(&keys.approved)?;
        match bytes {
            Some(data) => key.write(name, REG_BINARY, data),
            None => key.delete(name),
        }
    }

    #[cfg(test)]
    pub fn write_run_command(keys: &StartupKeys, name: &str, command: &str) {
        let data: Vec<u8> = to_wide(command)
            .iter()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        Key::create(&keys.run)
            .and_then(|k| k.write(name, REG_SZ, &data))
            .unwrap();
    }

    #[cfg(test)]
    pub fn delete_tree(path: &str) {
        use windows::Win32::System::Registry::RegDeleteTreeW;
        let path = to_wide(path);
        let _ = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(path.as_ptr())) };
    }
}

#[cfg(not(windows))]
mod registry {
    use super::{Msg, RemediationError, StartupKeys};

    pub fn read_run_command(_: &StartupKeys, _: &str) -> Result<Option<String>, RemediationError> {
        Err(RemediationError::new(Msg::ErrUnsupported))
    }

    pub fn read_approved(_: &StartupKeys, _: &str) -> Result<Option<Vec<u8>>, RemediationError> {
        Err(RemediationError::new(Msg::ErrUnsupported))
    }

    pub fn write_approved(
        _: &StartupKeys,
        _: &str,
        _: Option<&[u8]>,
    ) -> Result<(), RemediationError> {
        Err(RemediationError::new(Msg::ErrUnsupported))
    }
}

use registry::read_run_command;
pub(crate) use registry::{read_approved, write_approved};

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::{Remediator, UndoJournal};

    /// Private registry subtree that is deleted when the test ends, also after a panic.
    struct TestKeys(String);

    impl TestKeys {
        fn new(name: &str) -> (Self, StartupKeys) {
            let base = format!(r"Software\WinVerdictTests\{name}-{}", std::process::id());
            let keys = StartupKeys {
                run: format!(r"{base}\Run"),
                approved: format!(r"{base}\Approved"),
            };
            (Self(base), keys)
        }
    }

    impl Drop for TestKeys {
        fn drop(&mut self) {
            registry::delete_tree(&self.0);
        }
    }

    #[test]
    fn toggle_and_rollback_restore_the_exact_previous_state() {
        let (_guard, keys) = TestKeys::new("toggle");
        let dir = std::env::temp_dir().join(format!("winverdict_startup_{}", std::process::id()));
        let mut journal = UndoJournal::load_or_new(dir.join("journal.json"));
        let remediator = Remediator {
            startup_keys: keys.clone(),
            wslconfig_path: None,
        };

        assert_eq!(
            remediator
                .preview_startup("App", false)
                .unwrap_err()
                .message(),
            Msg::ErrRunEntryMissing
        );
        registry::write_run_command(&keys, "App", r"C:\app.exe --tray");

        for previous in [None, Some(vec![0x06, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8])] {
            write_approved(&keys, "App", previous.as_deref()).unwrap();
            let preview = remediator.preview_startup("App", false).unwrap();
            assert!(preview.reversible);
            assert_eq!(read_approved(&keys, "App").unwrap(), previous);

            let entry = remediator.execute(&mut journal, &preview).unwrap();
            let state = read_approved(&keys, "App").unwrap().unwrap();
            assert_eq!((state.len(), state[0]), (12, 0x03));
            assert_ne!(state[4..], [0u8; 8]);

            let mut reloaded = UndoJournal::load_or_new(journal.path());
            remediator.rollback(&mut reloaded, &entry.id).unwrap();
            assert_eq!(read_approved(&keys, "App").unwrap(), previous);
            journal = reloaded;
        }
        assert_eq!(
            read_run_command(&keys, "App").unwrap().as_deref(),
            Some(r"C:\app.exe --tray")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nothing_changes_if_the_journal_cannot_be_written() {
        let (_guard, keys) = TestKeys::new("journal");
        registry::write_run_command(&keys, "App", "app.exe");
        let blocker =
            std::env::temp_dir().join(format!("winverdict_blocker_{}", std::process::id()));
        std::fs::write(&blocker, "a file, not a directory").unwrap();
        let mut journal = UndoJournal::load_or_new(blocker.join("journal.json"));
        let remediator = Remediator {
            startup_keys: keys.clone(),
            wslconfig_path: None,
        };

        let preview = remediator.preview_startup("App", false).unwrap();
        let error = remediator.execute(&mut journal, &preview).unwrap_err();
        assert_eq!(error.message(), Msg::ErrJournal);
        assert_eq!(read_approved(&keys, "App").unwrap(), None);
        assert!(journal.entries.is_empty());
        std::fs::remove_file(&blocker).unwrap();
    }

    #[test]
    fn disabled_record_carries_a_filetime() {
        let unix_epoch = chrono::DateTime::from_timestamp(0, 0).unwrap();
        let record = approved_record(false, unix_epoch);
        assert_eq!(record[4..], 116_444_736_000_000_000i64.to_le_bytes());
        assert_eq!(approved_record(true, unix_epoch)[1..], [0u8; 11]);
    }
}

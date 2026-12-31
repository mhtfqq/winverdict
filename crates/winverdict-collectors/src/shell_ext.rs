//! Read-only inventory of COM extensions that Windows Explorer loads for context menus and icon
//! overlays.

use crate::win32::{enum_reg_subkeys, file_company_name, read_reg_string, windows_dir};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use windows::Win32::System::Registry::{HKEY_CLASSES_ROOT, HKEY_LOCAL_MACHINE};
use winverdict_core::paths::{expand_env_refs, is_same_or_inside};
use winverdict_core::{ShellExtensionEntry, ShellExtensionKind};

const CONTEXT_MENU_SCOPES: [&str; 7] = [
    "*",
    "AllFilesystemObjects",
    "Directory",
    r"Directory\Background",
    "DesktopBackground",
    "Folder",
    "Drive",
];
const OVERLAY_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers";

pub fn collect() -> Vec<ShellExtensionEntry> {
    let windows = windows_dir();
    let mut entries = Vec::new();

    // One handler is usually registered for several scopes but loaded once, so merge by CLSID.
    let mut menus: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for scope in CONTEXT_MENU_SCOPES {
        let base = format!(r"{scope}\shellex\ContextMenuHandlers");
        for name in enum_reg_subkeys(HKEY_CLASSES_ROOT, &base) {
            let default = read_reg_string(HKEY_CLASSES_ROOT, &format!(r"{base}\{name}"), "");
            let Some(clsid) = handler_clsid(&name, default.as_deref()) else {
                continue;
            };
            let (_, scopes) = menus.entry(clsid).or_insert_with(|| (name, Vec::new()));
            scopes.push(scope.to_string());
        }
    }
    for (clsid, (name, scopes)) in menus {
        entries.push(describe(
            ShellExtensionKind::ContextMenu,
            name,
            clsid,
            scopes,
            &windows,
        ));
    }

    for name in enum_reg_subkeys(HKEY_LOCAL_MACHINE, OVERLAY_KEY) {
        let default = read_reg_string(HKEY_LOCAL_MACHINE, &format!(r"{OVERLAY_KEY}\{name}"), "");
        if let Some(clsid) = handler_clsid(&name, default.as_deref()) {
            entries.push(describe(
                ShellExtensionKind::IconOverlay,
                name,
                clsid,
                Vec::new(),
                &windows,
            ));
        }
    }

    entries.sort_by_key(|e| (!e.third_party, e.name.trim().to_ascii_lowercase()));
    entries
}

fn is_clsid(text: &str) -> bool {
    text.len() == 38 && text.starts_with('{') && text.ends_with('}')
}

/// The handler CLSID is the key's default value or, for some handlers, the key name itself.
fn handler_clsid(key_name: &str, default: Option<&str>) -> Option<String> {
    [default.unwrap_or(""), key_name]
        .into_iter()
        .map(str::trim)
        .find(|text| is_clsid(text))
        .map(str::to_ascii_uppercase)
}

fn describe(
    kind: ShellExtensionKind,
    key_name: String,
    clsid: String,
    scopes: Vec<String>,
    windows: &Path,
) -> ShellExtensionEntry {
    let friendly = read_reg_string(HKEY_CLASSES_ROOT, &format!(r"CLSID\{clsid}"), "")
        .filter(|s| !s.trim().is_empty());
    let name = match key_name.trim() {
        n if is_clsid(n) => friendly.unwrap_or_else(|| n.to_string()),
        n => n.to_string(),
    };
    let dll = read_reg_string(
        HKEY_CLASSES_ROOT,
        &format!(r"CLSID\{clsid}\InprocServer32"),
        "",
    )
    .and_then(|raw| resolve_dll_path(&raw, windows));

    // Never probe network paths: an unreachable server would stall the scan.
    let local = dll.as_deref().filter(|p| !p.starts_with(r"\\"));
    let dll_missing = local.is_some_and(|p| matches!(p.try_exists(), Ok(false)));
    let vendor = local.filter(|_| !dll_missing).and_then(file_company_name);
    let third_party = classify_third_party(dll.as_deref(), vendor.as_deref(), windows);

    ShellExtensionEntry {
        kind,
        name,
        clsid,
        scopes,
        dll_path: dll.map(|p| p.to_string_lossy().into_owned()),
        vendor,
        third_party,
        dll_missing,
    }
}

fn resolve_dll_path(raw: &str, windows: &Path) -> Option<PathBuf> {
    let expanded = expand_env_refs(raw.trim().trim_matches('"'), |n| std::env::var(n).ok());
    let path = PathBuf::from(expanded.trim());
    if path.as_os_str().is_empty() {
        None
    } else if path.is_absolute() {
        Some(path)
    } else {
        Some(windows.join("System32").join(path))
    }
}

/// The vendor decides if it is known, since drivers install their DLLs below the Windows folder.
fn classify_third_party(dll: Option<&Path>, vendor: Option<&str>, windows: &Path) -> bool {
    match (vendor, dll) {
        (Some(vendor), _) => !vendor.to_ascii_lowercase().contains("microsoft"),
        (None, Some(dll)) => !is_same_or_inside(dll, windows),
        (None, None) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLSID: &str = "{23170f69-40c1-278a-1000-000100020000}";

    #[test]
    fn finds_clsid_in_default_value_or_key_name() {
        let upper = CLSID.to_ascii_uppercase();
        assert_eq!(handler_clsid("7-Zip", Some(CLSID)), Some(upper.clone()));
        assert_eq!(handler_clsid(CLSID, None), Some(upper.clone()));
        assert_eq!(handler_clsid(CLSID, Some("Taskband Pin")), Some(upper));
        assert_eq!(handler_clsid("Broken", Some("not a clsid")), None);
    }

    #[test]
    fn resolves_and_classifies_dlls() {
        let win = Path::new(r"C:\Windows");
        assert_eq!(
            resolve_dll_path("shell32.dll", win),
            Some(PathBuf::from(r"C:\Windows\System32\shell32.dll"))
        );
        assert_eq!(
            resolve_dll_path("\"C:\\Program Files\\a b.dll\"", win),
            Some(PathBuf::from(r"C:\Program Files\a b.dll"))
        );
        assert_eq!(resolve_dll_path("  ", win), None);

        let driver = Path::new(r"C:\WINDOWS\System32\nvshext.dll");
        let app = Path::new(r"C:\Program Files\7-Zip\7-zip.dll");
        assert!(classify_third_party(
            Some(driver),
            Some("NVIDIA Corporation"),
            win
        ));
        assert!(!classify_third_party(Some(driver), None, win));
        assert!(!classify_third_party(
            Some(app),
            Some("Microsoft Corporation"),
            win
        ));
        assert!(classify_third_party(Some(app), None, win));
        assert!(!classify_third_party(None, None, win));
    }
}

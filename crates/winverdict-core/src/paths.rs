//! Pure path policy shared by the storage collector and the cleanup allowlist.

use std::path::{Component, Path, PathBuf};

fn normalized(path: &Path) -> Vec<String> {
    path.components()
        .filter(|c| !matches!(c, Component::RootDir | Component::CurDir))
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect()
}

/// Case-insensitive, component-wise `path.starts_with(base)`.
pub fn is_same_or_inside(path: &Path, base: &Path) -> bool {
    normalized(path).starts_with(&normalized(base))
}

/// Accepts a `%TEMP%` value only if it clearly names a dedicated temporary directory.
///
/// `TEMP` is an ordinary environment variable that anything running as the user can point at a
/// drive root or a profile folder, so it must not become a cleanup root unchecked.
pub fn is_dedicated_temp_dir(candidate: &Path, protected: &[PathBuf]) -> bool {
    if !candidate.is_absolute()
        || candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    let parts = normalized(candidate);
    // First part is the drive or share; at least one real directory must follow.
    if parts.len() < 2 || !parts[1..].iter().any(|p| p == "temp" || p == "tmp") {
        return false;
    }
    !protected.iter().any(|p| is_same_or_inside(p, candidate))
}

/// `%TEMP%` if it names a dedicated temporary directory other than the machine-wide one.
pub fn user_temp_dir(windows: &Path) -> Option<PathBuf> {
    let temp = PathBuf::from(std::env::var_os("TEMP")?);
    let mut protected = vec![windows.to_path_buf()];
    protected.extend(std::env::var_os("USERPROFILE").map(PathBuf::from));
    (is_dedicated_temp_dir(&temp, &protected) && !is_same_or_inside(&temp, &windows.join("Temp")))
        .then_some(temp)
}

/// Expands `%NAME%` references using `lookup`; unknown names are left untouched.
pub fn expand_env_refs(text: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 1..];
        match tail.find('%') {
            Some(end) if end > 0 => {
                match lookup(&tail[..end]) {
                    Some(value) => out.push_str(&value),
                    None => out.push_str(&rest[start..start + end + 2]),
                }
                rest = &tail[end + 1..];
            }
            _ => {
                out.push('%');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn temp_dir_policy_rejects_dangerous_roots() {
        let protected = [
            PathBuf::from(r"C:\Users\Alex"),
            PathBuf::from(r"C:\Windows"),
            PathBuf::from(r"C:\temp\project"),
        ];
        for ok in [
            r"C:\Users\Alex\AppData\Local\Temp",
            r"C:\Users\Alex\AppData\Local\TEMP\3",
            r"D:\tmp",
        ] {
            assert!(is_dedicated_temp_dir(Path::new(ok), &protected), "{ok}");
        }
        for bad in [
            r"C:\",
            r"C:\Users\Alex",
            r"C:\Users",
            r"C:\temp",
            r"Temp",
            r"C:\Users\Alex\Documents",
            r"C:\Temp\..\Users",
        ] {
            assert!(!is_dedicated_temp_dir(Path::new(bad), &protected), "{bad}");
        }
    }

    #[test]
    fn env_expansion_keeps_unknown_names() {
        let lookup = |n: &str| (n == "SystemRoot").then(|| r"C:\Windows".to_string());
        assert_eq!(
            expand_env_refs(r"%SystemRoot%\a.dll %X% 5%", lookup),
            r"C:\Windows\a.dll %X% 5%"
        );
    }
}

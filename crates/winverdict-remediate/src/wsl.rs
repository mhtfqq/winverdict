use crate::types::{DryRunPreview, RemediationError, SafeActionKind};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use winverdict_core::Msg;
use winverdict_core::fsutil::{atomic_write, read_to_string_limited};

const MAX_WSLCONFIG_BYTES: u64 = 1024 * 1024;

pub fn default_wslconfig_path() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| p.join(".wslconfig"))
}

/// Computes a conservative WSL2 RAM cap (~30% of host RAM, clamped to 4..=16 GB).
pub fn recommended_wsl_memory_gb(host_total_bytes: u64) -> u32 {
    let total_gb = (host_total_bytes / (1024 * 1024 * 1024)) as u32;
    if total_gb <= 8 {
        4
    } else {
        ((total_gb as f64 * 0.30).round() as u32).clamp(4, 16)
    }
}

/// Generates updated `.wslconfig` content while preserving unrelated user sections/lines.
pub fn render_updated_wslconfig(
    existing: Option<&str>,
    memory_gb: u32,
    auto_reclaim: &str,
) -> String {
    let Some(old) = existing else {
        return format!(
            "# Managed by WinVerdict Safe Remediator\n\
             [wsl2]\n\
             memory={memory_gb}GB\n\n\
             [experimental]\n\
             autoMemoryReclaim={auto_reclaim}\n"
        );
    };

    // Keep a byte order mark in front and the line ending style of the file.
    let (bom, old) = match old.strip_prefix('\u{feff}') {
        Some(rest) => ("\u{feff}", rest),
        None => ("", old),
    };
    let newline = if old.contains("\r\n") { "\r\n" } else { "\n" };

    let mut out_lines: Vec<String> = Vec::new();
    let mut section = String::new();
    let mut wrote_memory = false;
    let mut wrote_reclaim = false;

    for raw in old.lines() {
        let trimmed = raw.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            // Before leaving a section, inject missing managed keys
            if section == "wsl2" && !wrote_memory {
                out_lines.push(format!("memory={memory_gb}GB"));
                wrote_memory = true;
            } else if section == "experimental" && !wrote_reclaim {
                out_lines.push(format!("autoMemoryReclaim={auto_reclaim}"));
                wrote_reclaim = true;
            }
            section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            out_lines.push(raw.to_string());
            continue;
        }

        if let Some((k, _)) = trimmed.split_once('=') {
            let key_l = k.trim().to_ascii_lowercase();
            if section == "wsl2" && key_l == "memory" {
                out_lines.push(format!("memory={memory_gb}GB"));
                wrote_memory = true;
                continue;
            }
            if section == "experimental" && key_l == "automemoryreclaim" {
                out_lines.push(format!("autoMemoryReclaim={auto_reclaim}"));
                wrote_reclaim = true;
                continue;
            }
        }
        out_lines.push(raw.to_string());
    }

    if section == "wsl2" && !wrote_memory {
        out_lines.push(format!("memory={memory_gb}GB"));
        wrote_memory = true;
    } else if section == "experimental" && !wrote_reclaim {
        out_lines.push(format!("autoMemoryReclaim={auto_reclaim}"));
        wrote_reclaim = true;
    }

    if !wrote_memory {
        if !out_lines.is_empty() && !out_lines.last().is_some_and(|l| l.is_empty()) {
            out_lines.push(String::new());
        }
        out_lines.push("[wsl2]".to_string());
        out_lines.push(format!("memory={memory_gb}GB"));
    }
    if !wrote_reclaim {
        if !out_lines.is_empty() && !out_lines.last().is_some_and(|l| l.is_empty()) {
            out_lines.push(String::new());
        }
        out_lines.push("[experimental]".to_string());
        out_lines.push(format!("autoMemoryReclaim={auto_reclaim}"));
    }

    let mut joined = format!("{bom}{}", out_lines.join(newline));
    if !joined.ends_with('\n') {
        joined.push_str(newline);
    }
    joined
}

/// Current content, or `None` if the file does not exist. Any other problem is an error, so an
/// unreadable configuration is never replaced.
pub(crate) fn read_existing(path: &Path) -> Result<Option<String>, RemediationError> {
    match read_to_string_limited(path, MAX_WSLCONFIG_BYTES) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(RemediationError::with(Msg::ErrWslUnreadable, e)),
    }
}

pub(crate) fn preview(
    path: &Path,
    memory_gb: u32,
    auto_reclaim: &str,
) -> Result<DryRunPreview, RemediationError> {
    let existing = read_existing(path)?;
    let rendered = render_updated_wslconfig(existing.as_deref(), memory_gb, auto_reclaim);
    Ok(DryRunPreview::new(
        SafeActionKind::ConfigureWslConfig {
            memory_gb,
            auto_reclaim: auto_reclaim.to_string(),
        },
        path.display().to_string(),
        rendered.lines().map(str::to_string).collect(),
    ))
}

/// Writes the new content, or removes the file if there was none before.
pub(crate) fn write(path: &Path, content: Option<&str>) -> Result<(), RemediationError> {
    match content {
        Some(text) => atomic_write(path, text.as_bytes()),
        None => match std::fs::remove_file(path) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    }
    .map_err(|e| RemediationError::with(Msg::ErrWriteFile, e))
}

/// Keeps a copy of the current file next to it before a rollback, because it may contain edits
/// made after WinVerdict changed it.
pub(crate) fn back_up(path: &Path) -> Result<(), RemediationError> {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".winverdict.bak");
    match std::fs::copy(path, backup) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(RemediationError::with(Msg::ErrWriteFile, e))
        }
        _ => Ok(()),
    }
}

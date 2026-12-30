use crate::journal::new_entry_id;
use crate::types::{
    DryRunPreview, ExecutionOutcome, JournalEntry, RiskTier, RollbackPayload, SafeActionKind,
};
use chrono::Utc;
use std::path::{Path, PathBuf};

pub fn default_wslconfig_path() -> Result<PathBuf, String> {
    let profile = std::env::var("USERPROFILE")
        .map_err(|_| "Could not resolve %USERPROFILE% environment variable.".to_string())?;
    Ok(PathBuf::from(profile).join(".wslconfig"))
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

    let mut joined = out_lines.join("\n");
    if !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

pub fn preview_write_wslconfig(
    target_path: &Path,
    memory_gb: u32,
    auto_reclaim: &str,
) -> DryRunPreview {
    let existing = std::fs::read_to_string(target_path).ok();
    let rendered = render_updated_wslconfig(existing.as_deref(), memory_gb, auto_reclaim);

    let mut affected = vec![format!("Target File: {}", target_path.display())];
    for line in rendered.lines() {
        affected.push(format!("  {line}"));
    }

    DryRunPreview {
        action: SafeActionKind::ConfigureWslConfig {
            memory_gb,
            auto_reclaim: auto_reclaim.to_string(),
        },
        risk_tier: RiskTier::Safe,
        reversible: true,
        title: format!("Configure WSL2 Memory Cap ({memory_gb}GB + {auto_reclaim} reclaim)"),
        summary: format!(
            "Writes or updates `{}` to cap WSL2 VM RAM at {memory_gb}GB and enable `{auto_reclaim}` memory reclamation. Full prior contents are stored in the Undo Journal.",
            target_path.display()
        ),
        affected_items: affected,
        estimated_reclaim_bytes: None,
        warnings: vec!["Takes effect on next WSL2 restart (`wsl --shutdown`).".to_string()],
    }
}

pub fn execute_write_wslconfig(
    target_path: &Path,
    memory_gb: u32,
    auto_reclaim: &str,
) -> Result<ExecutionOutcome, String> {
    let previous_content = std::fs::read_to_string(target_path).ok();
    let updated = render_updated_wslconfig(previous_content.as_deref(), memory_gb, auto_reclaim);

    if let Some(parent) = target_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to prepare directory for .wslconfig: {e}"))?;
    }

    // Write a companion .bak copy if an original file existed
    if let Some(old) = &previous_content {
        let mut bak = target_path.as_os_str().to_os_string();
        bak.push(".winverdict.bak");
        let _ = std::fs::write(PathBuf::from(bak), old);
    }

    std::fs::write(target_path, &updated)
        .map_err(|e| format!("Failed to write {}: {e}", target_path.display()))?;

    let summary = format!(
        "Configured WSL2 memory={memory_gb}GB and autoMemoryReclaim={auto_reclaim} in `{}`.",
        target_path.display()
    );
    let entry = JournalEntry {
        id: new_entry_id("wslconfig"),
        timestamp: Utc::now(),
        title: format!("Configure .wslconfig ({memory_gb}GB)"),
        detail: summary.clone(),
        reversible: true,
        rolled_back: false,
        rolled_back_at: None,
        rollback_payload: RollbackPayload::WslConfigFile {
            path: target_path.to_string_lossy().to_string(),
            previous_content,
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

pub fn rollback_wslconfig(
    target_path: &Path,
    previous_content: Option<&str>,
) -> Result<(), String> {
    match previous_content {
        Some(old) => std::fs::write(target_path, old)
            .map_err(|e| format!("Failed to restore previous .wslconfig: {e}")),
        None => {
            if target_path.exists() {
                std::fs::remove_file(target_path)
                    .map_err(|e| format!("Failed to remove created .wslconfig: {e}"))?;
            }
            Ok(())
        }
    }
}

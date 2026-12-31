//! Links findings to Safe Remediator actions and runs those actions off the UI thread.

use std::path::Path;
use winverdict_core::space::FileStamp;
use winverdict_core::{AuditReport, Finding, FindingKey, StartupSource};
use winverdict_remediate::{
    DryRunPreview, JournalEntry, RemediationError, Remediator, UndoJournal,
    create_system_restore_point, is_path_in_safe_allowlist, preview_clean_bucket,
    preview_empty_recycle_bin, preview_recycle_files, recommended_wsl_memory_gb,
};

pub const RECYCLE_BIN: &str = "Recycle Bin";
pub const DEFAULT_WSL_RECLAIM: &str = "gradual";

/// An action that can be previewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixRequest {
    CleanBucket {
        category: String,
        path: String,
    },
    EmptyRecycleBin,
    Startup {
        name: String,
        enable: bool,
    },
    WslConfig {
        memory_gb: u32,
        reclaim: String,
    },
    RecycleFiles {
        files: Vec<FileStamp>,
        /// Complete groups of identical files that `files` belong to.
        duplicates: Vec<Vec<FileStamp>>,
    },
}

/// Whether the Safe Remediator has an action for this kind of problem at all.
///
/// `REL-003` also covers Defender scans, so the rule ID alone is not specific enough.
pub fn has_safe_fix(finding: &Finding) -> bool {
    matches!(
        FindingKey::from_key(&finding.variant),
        Some(FindingKey::Reclaimable | FindingKey::StartupFootprint | FindingKey::WslUncapped)
    )
}

/// Storage buckets the Safe Remediator accepts, in the order of the report (largest first).
pub fn cleanable_buckets(
    report: &AuditReport,
) -> impl Iterator<Item = &winverdict_core::ReclaimableBucket> {
    report
        .snapshot
        .storage
        .data
        .iter()
        .flat_map(|storage| &storage.reclaimable_buckets)
        .filter(|b| b.safe_to_clean && b.total_bytes > 0)
        .filter(|b| b.category == RECYCLE_BIN || is_path_in_safe_allowlist(Path::new(&b.path)))
}

pub fn bucket_request(bucket: &winverdict_core::ReclaimableBucket) -> FixRequest {
    if bucket.category == RECYCLE_BIN {
        FixRequest::EmptyRecycleBin
    } else {
        FixRequest::CleanBucket {
            category: bucket.category.clone(),
            path: bucket.path.clone(),
        }
    }
}

/// The most useful safe action for a finding, or `None` if nothing can be changed safely.
pub fn fix_for(report: &AuditReport, finding: &Finding) -> Option<FixRequest> {
    match FindingKey::from_key(&finding.variant)? {
        FindingKey::Reclaimable => cleanable_buckets(report)
            .max_by_key(|b| b.total_bytes)
            .map(bucket_request),
        FindingKey::StartupFootprint => {
            let boot = report.snapshot.boot.data.as_ref()?;
            let enabled = || {
                boot.startup_items
                    .iter()
                    .filter(|item| item.enabled && item.source == StartupSource::HkcuRun)
            };
            // Prefer an application that Windows itself blamed for a slow boot.
            let delay_ms = |command: &str| {
                let command = command.to_lowercase();
                boot.boot_degradations
                    .iter()
                    .filter(|event| command.contains(&event.name.to_lowercase()))
                    .map(|event| event.degradation_ms)
                    .max()
            };
            enabled()
                .filter_map(|item| Some((delay_ms(&item.command)?, item)))
                .max_by_key(|(ms, _)| *ms)
                .map(|(_, item)| item)
                .or_else(|| enabled().next())
                .map(|item| FixRequest::Startup {
                    name: item.name.clone(),
                    enable: false,
                })
        }
        FindingKey::WslUncapped => {
            let memory = report.snapshot.memory.data.as_ref()?;
            Some(FixRequest::WslConfig {
                memory_gb: recommended_wsl_memory_gb(memory.total_physical_bytes),
                reclaim: DEFAULT_WSL_RECLAIM.to_string(),
            })
        }
        _ => None,
    }
}

/// Work that may touch thousands of files or wait for Windows, so it never runs on the UI thread.
pub enum FixTask {
    Preview(FixRequest),
    Execute(DryRunPreview),
    Rollback { entry_id: String },
    RestorePoint,
}

pub enum FixOutcome {
    Previewed(Result<DryRunPreview, RemediationError>),
    Executed(Result<JournalEntry, RemediationError>),
    RolledBack(Result<(), RemediationError>),
    RestorePoint(Result<i64, RemediationError>),
}

impl FixTask {
    /// Runs the task. `journal` is updated in place.
    pub fn run(self, remediator: &Remediator, journal: &mut UndoJournal) -> FixOutcome {
        match self {
            FixTask::Preview(request) => FixOutcome::Previewed(match &request {
                FixRequest::CleanBucket { category, path } => {
                    preview_clean_bucket(category, Path::new(path))
                }
                FixRequest::EmptyRecycleBin => preview_empty_recycle_bin(),
                FixRequest::Startup { name, enable } => remediator.preview_startup(name, *enable),
                FixRequest::WslConfig { memory_gb, reclaim } => {
                    remediator.preview_wslconfig(*memory_gb, reclaim)
                }
                FixRequest::RecycleFiles { files, duplicates } => {
                    preview_recycle_files(files, duplicates)
                }
            }),
            FixTask::Execute(preview) => {
                FixOutcome::Executed(remediator.execute(journal, &preview))
            }
            FixTask::Rollback { entry_id } => {
                FixOutcome::RolledBack(remediator.rollback(journal, &entry_id))
            }
            FixTask::RestorePoint => {
                FixOutcome::RestorePoint(create_system_restore_point("WinVerdict checkpoint"))
            }
        }
    }
}

#[cfg(all(test, windows))]
pub(crate) mod tests {
    use super::*;
    use winverdict_core::*;
    use winverdict_remediate::SafeActionKind;

    pub(crate) fn report() -> AuditReport {
        let mut snapshot = TelemetrySnapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            captured_at: Default::default(),
            elevated: false,
            quick_mode: Some(true),
            system: Default::default(),
            boot: Default::default(),
            cpu: Default::default(),
            memory: Default::default(),
            process: Default::default(),
            storage: Default::default(),
            kernel: Default::default(),
            gpu: Default::default(),
            power: Default::default(),
            network_reliability: Default::default(),
        };
        let item = |name: &str, command: &str, source, enabled| StartupItem {
            name: name.to_string(),
            command: command.to_string(),
            source,
            enabled,
        };
        snapshot.boot.data = Some(BootTelemetry {
            startup_items: vec![
                item("Machine", "m.exe", StartupSource::HklmRun, true),
                item("Off", "off.exe", StartupSource::HkcuRun, false),
                item("First", r"C:\a\first.exe", StartupSource::HkcuRun, true),
                item(
                    "Slow",
                    r#""C:\a\Slow.exe" /tray"#,
                    StartupSource::HkcuRun,
                    true,
                ),
            ],
            ..Default::default()
        });
        snapshot.memory.data = Some(MemoryTelemetry {
            total_physical_bytes: 32 << 30,
            ..Default::default()
        });
        let bucket = |category: &str, path: &str, total_bytes, safe_to_clean| ReclaimableBucket {
            category: category.to_string(),
            path: path.to_string(),
            total_bytes,
            file_count: 1,
            oldest_file_days: None,
            safe_to_clean,
        };
        snapshot.storage.data = Some(StorageTelemetry {
            reclaimable_buckets: vec![
                bucket("NuGet Package Folder", r"C:\Users\x\.nuget", 900, false),
                bucket("User Temporary Files", r"C:\Users\x\Documents", 800, true),
                bucket(RECYCLE_BIN, "", 300, true),
            ],
            ..Default::default()
        });
        winverdict_engine::evaluate_snapshot(snapshot, "test")
    }

    fn finding(key: FindingKey) -> Finding {
        Finding::new(key, Domain::Boot, Severity::Advisory, 1, vec![], vec![])
    }

    #[test]
    fn storage_fix_never_targets_folders_outside_the_allowlist() {
        let fix = fix_for(&report(), &finding(FindingKey::Reclaimable));
        assert_eq!(fix, Some(FixRequest::EmptyRecycleBin));
    }

    #[test]
    fn startup_fix_only_disables_enabled_entries_of_the_current_user() {
        let mut report = report();
        let disable = |name: &str| {
            Some(FixRequest::Startup {
                name: name.to_string(),
                enable: false,
            })
        };
        assert_eq!(
            fix_for(&report, &finding(FindingKey::StartupFootprint)),
            disable("First")
        );

        let boot = report.snapshot.boot.data.as_mut().unwrap();
        boot.boot_degradations.push(BootDegradationEvent {
            name: "slow.exe".to_string(),
            path: None,
            total_time_ms: 9000,
            degradation_ms: 4000,
            timestamp: None,
        });
        assert_eq!(
            fix_for(&report, &finding(FindingKey::StartupFootprint)),
            disable("Slow")
        );

        let boot = report.snapshot.boot.data.as_mut().unwrap();
        boot.startup_items.truncate(2);
        assert_eq!(
            fix_for(&report, &finding(FindingKey::StartupFootprint)),
            None
        );
    }

    #[test]
    fn wsl_fix_is_previewed_without_writing_anything() {
        let dir = std::env::temp_dir().join(format!("winverdict_fix_{}", std::process::id()));
        let remediator = Remediator {
            wslconfig_path: Some(dir.join(".wslconfig")),
            ..Default::default()
        };
        let mut journal = UndoJournal::load_or_new(dir.join("journal.json"));
        let request = fix_for(&report(), &finding(FindingKey::WslUncapped)).unwrap();
        let outcome = FixTask::Preview(request).run(&remediator, &mut journal);
        let FixOutcome::Previewed(Ok(preview)) = outcome else {
            panic!("preview failed");
        };
        assert!(matches!(
            preview.action,
            SafeActionKind::ConfigureWslConfig { memory_gb: 10, .. }
        ));
        assert!(!dir.exists(), "a dry run must not write");
        assert!(journal.entries.is_empty());
    }

    #[test]
    fn rules_without_a_safe_action_offer_none() {
        let report = report();
        for key in FindingKey::ALL {
            let finding = finding(*key);
            assert_eq!(has_safe_fix(&finding), fix_for(&report, &finding).is_some());
        }
        assert!(!has_safe_fix(&finding(FindingKey::DefenderLoad)));
    }
}

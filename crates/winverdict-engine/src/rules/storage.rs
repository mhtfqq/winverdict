use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, Severity, TelemetrySnapshot, human_bytes,
};

pub struct OsDriveHddPenaltyRule;

impl DiagnosticRule for OsDriveHddPenaltyRule {
    fn rule_id(&self) -> &'static str {
        "STOR-001"
    }

    fn domain(&self) -> Domain {
        Domain::Storage
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(stor) = &snapshot.storage.data else {
            return vec![];
        };

        let os_hdd = stor
            .physical_drives
            .iter()
            .find(|d| d.is_os_drive && d.incurs_seek_penalty == Some(true));

        let Some(drive) = os_hdd else {
            return vec![];
        };

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Critical,
            title: "Windows 11 OS Drive Is a Rotational HDD".to_string(),
            summary: "Windows Storage Query (Seek Penalty) indicates the operating system volume resides on a mechanical hard drive. Random 4K I/O on Windows 11 severely bottlenecks boot times, updates, and app launches on HDDs.".to_string(),
            evidence: vec![
                EvidenceItem::kv("Physical Drive", format!("Drive #{} — {}", drive.drive_index, drive.model)),
                EvidenceItem::kv("Bus Type", &drive.bus_type),
                EvidenceItem::kv("Incurs Seek Penalty", "true (Mechanical HDD)"),
            ],
            recommendation: "Migrating Windows 11 to a SATA or NVMe SSD is the single highest-impact performance upgrade available for this system.".to_string(),
            settings_deeplink: Some("ms-settings:disksandvolumes".to_string()),
            score_impact: 35,
        }]
    }
}

pub struct LowVolumeFreeSpaceRule;

impl DiagnosticRule for LowVolumeFreeSpaceRule {
    fn rule_id(&self) -> &'static str {
        "STOR-002"
    }

    fn domain(&self) -> Domain {
        Domain::Storage
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(stor) = &snapshot.storage.data else {
            return vec![];
        };

        let mut findings = Vec::new();
        for vol in &stor.volumes {
            if vol.total_bytes == 0 {
                continue;
            }
            let free_pct = vol.free_pct();
            if free_pct >= 15.0 {
                continue;
            }

            let (severity, impact) = if free_pct < 8.0 || (vol.is_os_volume && free_pct < 10.0) {
                (Severity::Critical, 26)
            } else {
                (Severity::Warning, 14)
            };

            findings.push(Finding {
                rule_id: self.rule_id().to_string(),
                domain: self.domain(),
                severity,
                title: format!(
                    "Low Free Space on {} ({:.1}% Free)",
                    vol.mount_point, free_pct
                ),
                summary: "When SSDs drop below ~10-15% free capacity, dynamic SLC write caches shrink and garbage collection slows down sharply—degrading write throughput, pagefile growth, and Windows Update performance.".to_string(),
                evidence: vec![
                    EvidenceItem::metric("Free Capacity", free_pct, "%", Some(">= 15%")),
                    EvidenceItem::kv(
                        "Volume Space",
                        format!(
                            "{} free / {} total ({})",
                            human_bytes(vol.free_bytes),
                            human_bytes(vol.total_bytes),
                            vol.filesystem
                        ),
                    ),
                ],
                recommendation: "Free at least 15-20% capacity on this volume. Check the Storage Forensics tab for safe-to-clean temporary and cache directories, or enable Windows Storage Sense.".to_string(),
                settings_deeplink: Some("ms-settings:storagesense".to_string()),
                score_impact: impact,
            });
        }

        findings
    }
}

pub struct HighDiskLatencyRule;

impl DiagnosticRule for HighDiskLatencyRule {
    fn rule_id(&self) -> &'static str {
        "STOR-003"
    }

    fn domain(&self) -> Domain {
        Domain::Storage
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(stor) = &snapshot.storage.data else {
            return vec![];
        };

        let mut findings = Vec::new();
        for drive in &stor.physical_drives {
            let is_hdd = drive.incurs_seek_penalty == Some(true);
            let latency_limit_ms = if is_hdd { 35.0 } else { 15.0 };

            let read_ms = drive.avg_read_latency_ms.unwrap_or(0.0);
            let write_ms = drive.avg_write_latency_ms.unwrap_or(0.0);
            let max_lat = read_ms.max(write_ms);
            let queue = drive.avg_queue_length.unwrap_or(0.0);

            if max_lat <= latency_limit_ms && queue <= 2.0 {
                continue;
            }

            let severe = max_lat > latency_limit_ms * 2.5 || queue > 6.0;
            findings.push(Finding {
                rule_id: self.rule_id().to_string(),
                domain: self.domain(),
                severity: if severe { Severity::Critical } else { Severity::Warning },
                title: format!(
                    "Elevated Disk Latency on Drive #{} ({:.1} ms)",
                    drive.drive_index, max_lat
                ),
                summary: "Physical disk read/write latency or I/O queue depth exceeded healthy thresholds during sampling, which directly manifests as system freezes and sluggish app loading.".to_string(),
                evidence: vec![
                    EvidenceItem::metric("Avg Read Latency", read_ms, "ms", Some(format!("<= {latency_limit_ms:.0} ms"))),
                    EvidenceItem::metric("Avg Write Latency", write_ms, "ms", Some(format!("<= {latency_limit_ms:.0} ms"))),
                    EvidenceItem::metric("Avg Disk Queue Length", queue, "requests", Some("<= 2.0")),
                    EvidenceItem::kv("Drive", format!("Drive #{} ({})", drive.drive_index, drive.model)),
                ],
                recommendation: "Check the Live Process Profiler for heavy disk writers, verify SSD free space and firmware health, and ensure storage controller drivers are up to date.".to_string(),
                settings_deeplink: Some("ms-settings:disksandvolumes".to_string()),
                score_impact: if severe { 22 } else { 12 },
            });
        }

        findings
    }
}

pub struct TrimAndThermalRule;

impl DiagnosticRule for TrimAndThermalRule {
    fn rule_id(&self) -> &'static str {
        "STOR-004"
    }

    fn domain(&self) -> Domain {
        Domain::Storage
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(stor) = &snapshot.storage.data else {
            return vec![];
        };

        let mut findings = Vec::new();

        if stor.trim_global_disabled == Some(true) {
            findings.push(Finding {
                rule_id: self.rule_id().to_string(),
                domain: self.domain(),
                severity: Severity::Warning,
                title: "NTFS SSD TRIM (DisableDeleteNotify) Is Disabled".to_string(),
                summary: "Windows is configured not to send TRIM notifications to SSDs when files are deleted, which degrades write performance and accelerates NAND wear over time.".to_string(),
                evidence: vec![EvidenceItem::kv("DisableDeleteNotify", "1 (TRIM Disabled)")],
                recommendation: "Re-enable TRIM from an elevated terminal using: fsutil behavior set DisableDeleteNotify 0".to_string(),
                settings_deeplink: Some("ms-settings:disksandvolumes".to_string()),
                score_impact: 12,
            });
        }

        for drive in &stor.physical_drives {
            if let Some(temp) = drive.temperature_celsius
                && temp >= 70
            {
                let severe = temp >= 80;
                findings.push(Finding {
                        rule_id: self.rule_id().to_string(),
                        domain: self.domain(),
                        severity: if severe { Severity::Critical } else { Severity::Warning },
                        title: format!(
                            "High Storage Temperature on Drive #{} ({temp}°C)",
                            drive.drive_index
                        ),
                        summary: "NVMe controllers aggressively thermal-throttle sequential and random throughput once temperatures pass ~70°C.".to_string(),
                        evidence: vec![
                            EvidenceItem::metric("Drive Temperature", temp as f64, "°C", Some("< 70°C")),
                            EvidenceItem::kv("Drive Model", &drive.model),
                        ],
                        recommendation: "Verify M.2 heatsink contact, case airflow, or laptop bottom vents.".to_string(),
                        settings_deeplink: None,
                        score_impact: if severe { 20 } else { 10 },
                    });
            }
        }

        findings
    }
}

pub struct ReclaimableStorageHygieneRule;

impl DiagnosticRule for ReclaimableStorageHygieneRule {
    fn rule_id(&self) -> &'static str {
        "STOR-005"
    }

    fn domain(&self) -> Domain {
        Domain::Storage
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(stor) = &snapshot.storage.data else {
            return vec![];
        };

        let total_reclaimable: u64 = stor
            .reclaimable_buckets
            .iter()
            .filter(|b| b.safe_to_clean)
            .map(|b| b.total_bytes)
            .sum();

        const FIVE_GB: u64 = 5 * 1024 * 1024 * 1024;
        if total_reclaimable < FIVE_GB {
            return vec![];
        }

        let mut sorted: Vec<_> = stor
            .reclaimable_buckets
            .iter()
            .filter(|b| b.total_bytes > 0)
            .collect();
        sorted.sort_by_key(|a| std::cmp::Reverse(a.total_bytes));

        let evidence = sorted
            .iter()
            .take(6)
            .map(|b| {
                EvidenceItem::path(
                    &b.path,
                    Some(b.total_bytes),
                    format!("{} ({} files)", b.category, b.file_count),
                )
            })
            .collect();

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Advisory,
            title: format!(
                "{} of Safe-to-Clean Cache & Temporary Files Found",
                human_bytes(total_reclaimable)
            ),
            summary: "Accumulated temporary files, crash dumps, shader caches, or Recycle Bin items are occupying significant SSD space that could otherwise support healthy SLC caching.".to_string(),
            evidence,
            recommendation: "Review the Storage Forensics breakdown and clear unwanted caches via Windows Storage Sense or Disk Cleanup.".to_string(),
            settings_deeplink: Some("ms-settings:storagesense".to_string()),
            score_impact: 6,
        }]
    }
}

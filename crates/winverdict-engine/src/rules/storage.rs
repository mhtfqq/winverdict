use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, FindingKey, Severity, TelemetrySnapshot,
    human_bytes,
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

        vec![
            Finding::new(
                FindingKey::OsOnHdd,
                self.domain(),
                Severity::Critical,
                35,
                vec![],
                vec![
                    EvidenceItem::kv(
                        "Physical Drive",
                        format!("Drive #{} — {}", drive.drive_index, drive.model),
                    ),
                    EvidenceItem::kv("Bus Type", &drive.bus_type),
                    EvidenceItem::kv("Incurs Seek Penalty", "true (Mechanical HDD)"),
                ],
            )
            .with_deeplink("ms-settings:disksandvolumes"),
        ]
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
            // A percentage alone would flag multi-terabyte drives that still have ample room.
            const AMPLE_FREE_BYTES: u64 = 100 * 1024 * 1024 * 1024;
            if free_pct >= 15.0 || vol.free_bytes >= AMPLE_FREE_BYTES {
                continue;
            }

            let (severity, impact) = if free_pct < 8.0 || (vol.is_os_volume && free_pct < 10.0) {
                (Severity::Critical, 26)
            } else {
                (Severity::Warning, 14)
            };

            findings.push(
                Finding::new(
                    FindingKey::LowFreeSpace,
                    self.domain(),
                    severity,
                    impact,
                    vec![vol.mount_point.clone(), format!("{free_pct:.1}")],
                    vec![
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
                )
                .with_deeplink("ms-settings:storagesense")
                .with_instance(&vol.mount_point),
            );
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

            // SSDs serve many requests in parallel, so a queue without added latency is normal.
            let queue_problem = is_hdd && queue > 2.0;
            if max_lat <= latency_limit_ms && !queue_problem {
                continue;
            }

            let severe = max_lat > latency_limit_ms * 2.5 || (is_hdd && queue > 6.0);
            findings.push(
                Finding::new(
                    FindingKey::DiskLatency,
                    self.domain(),
                    if severe {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    if severe { 22 } else { 12 },
                    vec![drive.drive_index.to_string(), format!("{max_lat:.1}")],
                    vec![
                        EvidenceItem::metric(
                            "Avg Read Latency",
                            read_ms,
                            "ms",
                            Some(format!("<= {latency_limit_ms:.0} ms")),
                        ),
                        EvidenceItem::metric(
                            "Avg Write Latency",
                            write_ms,
                            "ms",
                            Some(format!("<= {latency_limit_ms:.0} ms")),
                        ),
                        EvidenceItem::metric(
                            "Avg Disk Queue Length",
                            queue,
                            "requests",
                            Some("<= 2.0"),
                        ),
                        EvidenceItem::kv(
                            "Drive",
                            format!("Drive #{} ({})", drive.drive_index, drive.model),
                        ),
                    ],
                )
                .with_deeplink("ms-settings:disksandvolumes")
                .with_instance(drive.drive_index.to_string()),
            );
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
            findings.push(
                Finding::new(
                    FindingKey::TrimDisabled,
                    self.domain(),
                    Severity::Warning,
                    12,
                    vec![],
                    vec![EvidenceItem::kv("DisableDeleteNotify", "1 (TRIM Disabled)")],
                )
                .with_deeplink("ms-settings:disksandvolumes"),
            );
        }

        for drive in &stor.physical_drives {
            if let Some(temp) = drive.temperature_celsius
                && temp >= 70
            {
                let severe = temp >= 80;
                findings.push(
                    Finding::new(
                        FindingKey::DriveHot,
                        self.domain(),
                        if severe {
                            Severity::Critical
                        } else {
                            Severity::Warning
                        },
                        if severe { 20 } else { 10 },
                        vec![drive.drive_index.to_string(), temp.to_string()],
                        vec![
                            EvidenceItem::metric(
                                "Drive Temperature",
                                temp as f64,
                                "°C",
                                Some("< 70°C"),
                            ),
                            EvidenceItem::kv("Drive Model", &drive.model),
                        ],
                    )
                    .with_instance(drive.drive_index.to_string()),
                );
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

        vec![
            Finding::new(
                FindingKey::Reclaimable,
                self.domain(),
                Severity::Advisory,
                6,
                vec![human_bytes(total_reclaimable)],
                evidence,
            )
            .with_deeplink("ms-settings:storagesense"),
        ]
    }
}

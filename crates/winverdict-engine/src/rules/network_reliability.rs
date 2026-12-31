use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, FindingKey, Severity, TelemetrySnapshot,
    human_bytes,
};

/// 0.1% of all packets.
const MAX_LOSS_RATIO: f64 = 0.001;

pub struct NetworkErrorsAndLinkSpeedRule;

impl DiagnosticRule for NetworkErrorsAndLinkSpeedRule {
    fn rule_id(&self) -> &'static str {
        "NET-001"
    }

    fn domain(&self) -> Domain {
        Domain::NetworkReliability
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(nr) = &snapshot.network_reliability.data else {
            return vec![];
        };

        let mut findings = Vec::new();
        for nic in &nr.adapters {
            let total_err = nic.in_errors.saturating_add(nic.out_errors);
            let total_disc = nic.in_discards.saturating_add(nic.out_discards);
            let slow_wired =
                !nic.is_wireless && nic.link_speed_mbps > 0 && nic.link_speed_mbps <= 100;

            // Counters run since boot, so on a busy link a few hundred are irrelevant. Judge the
            // share of all packets once enough of them were counted.
            let packets = nic.in_packets.zip(nic.out_packets).map(|(i, o)| i + o);
            let excessive = |count: u64, floor: u64| {
                count >= floor
                    && packets.is_none_or(|total| count as f64 >= total as f64 * MAX_LOSS_RATIO)
            };
            if !excessive(total_err, 50) && !excessive(total_disc, 500) && !slow_wired {
                continue;
            }

            let mut evidence = vec![
                EvidenceItem::kv("Adapter", format!("{} ({})", nic.alias, nic.description)),
                EvidenceItem::metric(
                    "Negotiated Link Speed",
                    nic.link_speed_mbps as f64,
                    "Mbps",
                    None::<&str>,
                ),
                EvidenceItem::kv(
                    "Packet Errors / Discards",
                    format!(
                        "Errors: {total_err} (in {}, out {}), Discards: {total_disc}",
                        nic.in_errors, nic.out_errors
                    ),
                ),
            ];
            if slow_wired {
                evidence.push(EvidenceItem::kv(
                    "Wired Link Warning",
                    "Ethernet negotiated at <= 100 Mbps (expected 1000 Mbps+ on modern Cat5e/Cat6)",
                ));
            }

            findings.push(
                Finding::new(
                    FindingKey::NetworkAnomaly,
                    self.domain(),
                    Severity::Warning,
                    10,
                    vec![nic.alias.clone()],
                    evidence,
                )
                .with_deeplink("ms-settings:network-status")
                .with_instance(&nic.alias),
            );
        }

        findings
    }
}

pub struct StorageControllerErrorStormRule;

impl DiagnosticRule for StorageControllerErrorStormRule {
    fn rule_id(&self) -> &'static str {
        "REL-001"
    }

    fn domain(&self) -> Domain {
        Domain::NetworkReliability
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(nr) = &snapshot.network_reliability.data else {
            return vec![];
        };
        if nr.disk_error_events_14d == 0 {
            return vec![];
        }

        let severe = nr.disk_error_events_14d >= 3;
        vec![
            Finding::new(
                FindingKey::DiskErrors,
                self.domain(),
                if severe {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                if severe { 30 } else { 15 },
                vec![nr.disk_error_events_14d.to_string()],
                vec![EvidenceItem::event_log(
                    "System",
                    153,
                    "disk / Ntfs / stornvme",
                    nr.disk_error_events_14d,
                    None,
                    "Combined Event IDs 7, 51, 55, 153 in last 14 days",
                )],
            )
            .with_deeplink("ms-settings:disksandvolumes"),
        ]
    }
}

pub struct ApplicationCrashStormRule;

impl DiagnosticRule for ApplicationCrashStormRule {
    fn rule_id(&self) -> &'static str {
        "REL-002"
    }

    fn domain(&self) -> Domain {
        Domain::NetworkReliability
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(nr) = &snapshot.network_reliability.data else {
            return vec![];
        };

        let storms: Vec<_> = nr
            .app_reliability_clusters
            .iter()
            .filter(|c| (c.crash_count_14d + c.hang_count_14d) >= 5)
            .collect();

        if storms.is_empty() {
            return vec![];
        }

        let evidence = storms
            .iter()
            .take(6)
            .map(|c| {
                EvidenceItem::event_log(
                    "Application",
                    if c.crash_count_14d >= c.hang_count_14d {
                        1000
                    } else {
                        1002
                    },
                    &c.app_name,
                    c.crash_count_14d + c.hang_count_14d,
                    c.latest_timestamp,
                    format!(
                        "{} crash(es), {} hang(s) in last 14 days",
                        c.crash_count_14d, c.hang_count_14d
                    ),
                )
            })
            .collect();

        vec![
            Finding::new(
                FindingKey::AppCrashes,
                self.domain(),
                Severity::Warning,
                12,
                vec![storms.len().to_string()],
                evidence,
            )
            .with_deeplink("ms-settings:appsfeatures"),
        ]
    }
}

pub struct WslAndDefenderPressureRule;

impl DiagnosticRule for WslAndDefenderPressureRule {
    fn rule_id(&self) -> &'static str {
        "REL-003"
    }

    fn domain(&self) -> Domain {
        Domain::NetworkReliability
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(nr) = &snapshot.network_reliability.data else {
            return vec![];
        };

        let mut findings = Vec::new();

        // Check unbounded WSL2 memory consumption
        if let Some(wsl_bytes) = nr.wsl_memory_bytes
            && let Some(mem) = &snapshot.memory.data
            && mem.total_physical_bytes > 0
        {
            let share_pct = (wsl_bytes as f64 / mem.total_physical_bytes as f64) * 100.0;
            if share_pct >= 30.0 && nr.wslconfig_memory_cap.is_none() {
                findings.push(Finding::new(
                    FindingKey::WslUncapped,
                    self.domain(),
                    Severity::Advisory,
                    6,
                    vec![human_bytes(wsl_bytes), format!("{share_pct:.1}")],
                    vec![
                        EvidenceItem::metric(
                            "WSL2 Memory Footprint",
                            share_pct,
                            "% of RAM",
                            Some("< 30% or capped in .wslconfig"),
                        ),
                        EvidenceItem::kv("WSL2 Memory", human_bytes(wsl_bytes)),
                        EvidenceItem::kv(
                            ".wslconfig Status",
                            if nr.wslconfig_exists {
                                "Present, but no `memory=` limit configured"
                            } else {
                                "Not found in %USERPROFILE%\\.wslconfig"
                            },
                        ),
                    ],
                ));
            }
        }

        // Check sustained Defender scan hotspot during audit
        let def_cpu = nr.defender_cpu_pct.unwrap_or(0.0);
        let def_io = nr.defender_io_bytes_per_sec.unwrap_or(0.0);
        const TWENTY_MB: f64 = 20.0 * 1024.0 * 1024.0;
        if def_cpu >= 12.0 || def_io >= TWENTY_MB {
            findings.push(
                Finding::new(
                    FindingKey::DefenderLoad,
                    self.domain(),
                    Severity::Advisory,
                    6,
                    vec![],
                    vec![
                        EvidenceItem::metric("MsMpEng.exe CPU", def_cpu, "%", Some("< 12%")),
                        EvidenceItem::kv(
                            "MsMpEng.exe Disk I/O",
                            format!("{}/s", human_bytes(def_io as u64)),
                        ),
                    ],
                )
                .with_deeplink("ms-settings:disksandvolumes"),
            );
        }

        findings
    }
}

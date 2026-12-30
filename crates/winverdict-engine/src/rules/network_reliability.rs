use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, Severity, TelemetrySnapshot, human_bytes,
};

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

            if total_err < 50 && total_disc < 500 && !slow_wired {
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

            findings.push(Finding {
                rule_id: self.rule_id().to_string(),
                domain: self.domain(),
                severity: Severity::Warning,
                title: format!("Network Interface Anomaly on {}", nic.alias),
                summary: "Elevated NIC packet errors/discards or a degraded wired link speed causes choppy web apps, slow file transfers, and high-latency stalls often mistaken for PC lag.".to_string(),
                evidence,
                recommendation: "Check Ethernet cable/port quality (Cat5e/Cat6 for 1 Gbps), update your NIC/Wi-Fi driver, and verify router/switch port negotiation.".to_string(),
                settings_deeplink: Some("ms-settings:network-status".to_string()),
                score_impact: 10,
            });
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
        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: if severe {
                Severity::Critical
            } else {
                Severity::Warning
            },
            title: format!(
                "{} Storage / NTFS I/O Error Event(s) Logged in Past 14 Days",
                nr.disk_error_events_14d
            ),
            summary: "Windows System Event Log recorded disk bad-block, paging, or NVMe/SATA I/O retry errors (Event IDs 7, 51, 55, or 153). Repeated storage controller retries cause multi-second freezes and are an early sign of drive or cable degradation.".to_string(),
            evidence: vec![EvidenceItem::event_log(
                "System",
                153,
                "disk / Ntfs / stornvme",
                nr.disk_error_events_14d,
                None,
                "Combined Event IDs 7, 51, 55, 153 in last 14 days",
            )],
            recommendation: "Back up critical files immediately, inspect full drive SMART health using your SSD vendor utility, and check SATA/M.2 seating and firmware updates.".to_string(),
            settings_deeplink: Some("ms-settings:disksandvolumes".to_string()),
            score_impact: if severe { 30 } else { 15 },
        }]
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

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Warning,
            title: format!(
                "Repeated Application Crash/Hang Storm Across {} App(s)",
                storms.len()
            ),
            summary: "Windows recorded five or more crashes or hangs for the same executable within 14 days. Background crash-restart loops continuously trigger Windows Error Reporting (WerFault.exe) and waste CPU/disk I/O.".to_string(),
            evidence,
            recommendation: "Update, repair, or disable the repeatedly crashing application(s) listed above, and inspect Event Viewer > Application for the faulting module DLL.".to_string(),
            settings_deeplink: Some("ms-settings:appsfeatures".to_string()),
            score_impact: 12,
        }]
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
                findings.push(Finding {
                    rule_id: self.rule_id().to_string(),
                    domain: self.domain(),
                    severity: Severity::Advisory,
                    title: format!(
                        "WSL2 (vmmem) Holding {} ({share_pct:.1}% of RAM) With No .wslconfig Cap",
                        human_bytes(wsl_bytes)
                    ),
                    summary: "WSL2 defaults to reserving up to 50% of host physical RAM and can retain cached Linux pages until explicitly capped or reclaimed.".to_string(),
                    evidence: vec![
                        EvidenceItem::metric("WSL2 Memory Footprint", share_pct, "% of RAM", Some("< 30% or capped in .wslconfig")),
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
                    recommendation: "Create %USERPROFILE%\\.wslconfig with `[wsl2]` -> `memory=8GB` (adjust to your RAM) and `[experimental]` -> `autoMemoryReclaim=gradual` to keep host Windows responsive.".to_string(),
                    settings_deeplink: None,
                    score_impact: 6,
                });
            }
        }

        // Check sustained Defender scan hotspot during audit
        let def_cpu = nr.defender_cpu_pct.unwrap_or(0.0);
        let def_io = nr.defender_io_bytes_per_sec.unwrap_or(0.0);
        const TWENTY_MB: f64 = 20.0 * 1024.0 * 1024.0;
        if def_cpu >= 12.0 || def_io >= TWENTY_MB {
            findings.push(Finding {
                rule_id: self.rule_id().to_string(),
                domain: self.domain(),
                severity: Severity::Advisory,
                title: "High Windows Defender (MsMpEng.exe) Scan Load During Audit".to_string(),
                summary: "Microsoft Defender Antivirus generated significant CPU or disk I/O during sampling. On developer machines, real-time scanning of build artifact folders (target/, node_modules/) heavily slows compilation.".to_string(),
                evidence: vec![
                    EvidenceItem::metric("MsMpEng.exe CPU", def_cpu, "%", Some("< 12%")),
                    EvidenceItem::kv(
                        "MsMpEng.exe Disk I/O",
                        format!("{}/s", human_bytes(def_io as u64)),
                    ),
                ],
                recommendation: "Keep Defender enabled for security. For heavy code repositories, use a Windows 11 ReFS Dev Drive (which enables Defender Performance Mode safely).".to_string(),
                settings_deeplink: Some("ms-settings:disksandvolumes".to_string()),
                score_impact: 6,
            });
        }

        findings
    }
}

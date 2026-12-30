use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, Severity, TelemetrySnapshot, human_bytes,
};

pub struct HardPageFaultThrashingRule;

impl DiagnosticRule for HardPageFaultThrashingRule {
    fn rule_id(&self) -> &'static str {
        "MEM-001"
    }

    fn domain(&self) -> Domain {
        Domain::Memory
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(mem) = &snapshot.memory.data else {
            return vec![];
        };
        let Some(page_reads) = mem.page_reads_per_sec else {
            return vec![];
        };

        let avail_pct = if mem.total_physical_bytes > 0 {
            (mem.available_physical_bytes as f64 / mem.total_physical_bytes as f64) * 100.0
        } else {
            100.0
        };

        // Only flag when real disk paging occurs alongside tight available memory.
        if page_reads <= 25.0 || avail_pct >= 18.0 {
            return vec![];
        }

        let (severity, impact) = if page_reads > 100.0 || avail_pct < 8.0 {
            (Severity::Critical, 30)
        } else {
            (Severity::Warning, 16)
        };

        let mut evidence = vec![
            EvidenceItem::metric(
                "Hard Page Faults (Page Reads/sec)",
                page_reads,
                "/s",
                Some("<= 25 /s"),
            ),
            EvidenceItem::metric("Available Physical RAM", avail_pct, "%", Some(">= 18%")),
            EvidenceItem::kv(
                "Physical RAM",
                format!(
                    "{} available / {} total",
                    human_bytes(mem.available_physical_bytes),
                    human_bytes(mem.total_physical_bytes)
                ),
            ),
        ];

        if let Some(pages_in) = mem.pages_input_per_sec {
            evidence.push(EvidenceItem::metric(
                "Pages Input/sec",
                pages_in,
                "/s",
                None::<&str>,
            ));
        }

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity,
            title: "Active Memory Thrashing (High Hard Page Faults)".to_string(),
            summary: "Windows is actively reading paged-out memory back from disk due to physical RAM exhaustion. Unlike harmless Standby RAM caching, sustained hard page faults directly stall foreground responsiveness.".to_string(),
            evidence,
            recommendation: "Close top private-memory consumers identified in the Live Process Profiler (such as idle browser tabs, Electron apps, or uncapped VMs/WSL2), or consider upgrading physical RAM.".to_string(),
            settings_deeplink: None,
            score_impact: impact,
        }]
    }
}

pub struct CommitChargePressureRule;

impl DiagnosticRule for CommitChargePressureRule {
    fn rule_id(&self) -> &'static str {
        "MEM-002"
    }

    fn domain(&self) -> Domain {
        Domain::Memory
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(mem) = &snapshot.memory.data else {
            return vec![];
        };
        if mem.commit_limit_bytes == 0 {
            return vec![];
        }

        let commit_pct = (mem.commit_total_bytes as f64 / mem.commit_limit_bytes as f64) * 100.0;
        if commit_pct <= 80.0 {
            return vec![];
        }

        let (severity, impact) = if commit_pct > 92.0 {
            (Severity::Critical, 26)
        } else {
            (Severity::Warning, 14)
        };

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity,
            title: format!("High Virtual Memory Commit Pressure ({commit_pct:.1}%)"),
            summary: "Total committed virtual memory is approaching the system commit limit (physical RAM + pagefile). Reaching 100% causes allocation failures, application crashes, and GPU driver errors.".to_string(),
            evidence: vec![
                EvidenceItem::metric("Commit Charge Ratio", commit_pct, "%", Some("<= 80%")),
                EvidenceItem::kv(
                    "Committed / Limit",
                    format!(
                        "{} / {}",
                        human_bytes(mem.commit_total_bytes),
                        human_bytes(mem.commit_limit_bytes)
                    ),
                ),
            ],
            recommendation: "Reduce heavy virtual-memory workloads and verify that Windows automatic pagefile management is enabled (never disable the pagefile on Windows 11).".to_string(),
            settings_deeplink: Some("ms-settings:about".to_string()),
            score_impact: impact,
        }]
    }
}

pub struct KernelNonPagedPoolLeakRule;

impl DiagnosticRule for KernelNonPagedPoolLeakRule {
    fn rule_id(&self) -> &'static str {
        "MEM-003"
    }

    fn domain(&self) -> Domain {
        Domain::Memory
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(mem) = &snapshot.memory.data else {
            return vec![];
        };
        if mem.total_physical_bytes == 0 {
            return vec![];
        }

        let nonpaged_gb = mem.kernel_nonpaged_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        let pct_of_ram =
            (mem.kernel_nonpaged_bytes as f64 / mem.total_physical_bytes as f64) * 100.0;

        if nonpaged_gb <= 1.5 && pct_of_ram <= 12.0 {
            return vec![];
        }

        let (severity, impact) = if nonpaged_gb > 3.0 || pct_of_ram > 22.0 {
            (Severity::Critical, 25)
        } else {
            (Severity::Warning, 14)
        };

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity,
            title: format!(
                "Elevated Kernel Non-Paged Pool ({})",
                human_bytes(mem.kernel_nonpaged_bytes)
            ),
            summary: "Non-paged kernel memory cannot be paged to disk. An unusually large non-paged pool is a classic signature of a leaking network, RGB/peripheral, antivirus, or virtualization kernel driver.".to_string(),
            evidence: vec![
                EvidenceItem::metric("Kernel Non-Paged Pool", nonpaged_gb, "GB", Some("<= 1.5 GB")),
                EvidenceItem::metric("Share of Physical RAM", pct_of_ram, "%", Some("<= 12%")),
                EvidenceItem::kv("Kernel Paged Pool", human_bytes(mem.kernel_paged_bytes)),
            ],
            recommendation: "Update NIC, Wi-Fi, chipset, and peripheral/RGB drivers. If the pool climbs steadily over days of uptime, inspect driver pool tags using Microsoft's PoolMon (WDK) after rebooting.".to_string(),
            settings_deeplink: Some("ms-settings:windowsupdate".to_string()),
            score_impact: impact,
        }]
    }
}

pub struct ProcessHandleGdiLeakRule;

impl DiagnosticRule for ProcessHandleGdiLeakRule {
    fn rule_id(&self) -> &'static str {
        "MEM-004"
    }

    fn domain(&self) -> Domain {
        Domain::Memory
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(mem) = &snapshot.memory.data else {
            return vec![];
        };

        let leakers: Vec<_> = mem
            .handle_outliers
            .iter()
            .filter(|p| p.handle_count > 10_000 || p.gdi_objects > 3_000 || p.user_objects > 3_000)
            .collect();

        if leakers.is_empty() {
            return vec![];
        }

        let evidence = leakers
            .iter()
            .take(6)
            .map(|p| {
                EvidenceItem::process(
                    p.pid,
                    &p.name,
                    p.path.clone(),
                    format!(
                        "Handles: {}, GDI objects: {}, USER objects: {}",
                        p.handle_count, p.gdi_objects, p.user_objects
                    ),
                )
            })
            .collect();

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Warning,
            title: format!(
                "Possible Handle or GDI/USER Object Leak in {} Process(es)",
                leakers.len()
            ),
            summary: "Processes holding excessive kernel handles or GDI/USER objects consume desktop heap and degrade Desktop Window Manager (dwm.exe) responsiveness over long sessions.".to_string(),
            evidence,
            recommendation: "Restart the flagged application(s) and check for updates; if the handle or GDI count grows continuously after restart, report the leak to the application vendor.".to_string(),
            settings_deeplink: None,
            score_impact: 10,
        }]
    }
}

pub struct SmbiosMemoryConfigRule;

impl DiagnosticRule for SmbiosMemoryConfigRule {
    fn rule_id(&self) -> &'static str {
        "MEM-005"
    }

    fn domain(&self) -> Domain {
        Domain::Memory
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(mem) = &snapshot.memory.data else {
            return vec![];
        };
        if mem.smbios_dimms.is_empty() {
            return vec![];
        }

        let mut findings = Vec::new();

        // Single-channel detection: exactly 1 populated DIMM in a multi-slot motherboard.
        if mem.smbios_dimms.len() == 1 && mem.total_dimm_slots.unwrap_or(1) >= 2 {
            let dimm = &mem.smbios_dimms[0];
            findings.push(Finding {
                rule_id: self.rule_id().to_string(),
                domain: self.domain(),
                severity: Severity::Advisory,
                title: "Single-Channel RAM Configuration Detected (SMBIOS Type 17)".to_string(),
                summary: "Only one memory module is populated across multiple available DIMM slots. Single-channel memory halves theoretical memory bandwidth, impacting integrated GPU performance and memory-bound workloads.".to_string(),
                evidence: vec![
                    EvidenceItem::kv("Populated DIMMs", format!("1 of {} slots", mem.total_dimm_slots.unwrap_or(2))),
                    EvidenceItem::kv("Detected Module", format!("{} ({} MB, {})", dimm.device_locator, dimm.size_mb, dimm.memory_type)),
                ],
                recommendation: "If your system supports upgradeable RAM, installing a matched second DIMM unlocks dual-channel bandwidth.".to_string(),
                settings_deeplink: None,
                score_impact: 6,
            });
        }

        // Underclocked RAM check (configured speed significantly below rated speed, e.g. XMP/EXPO disabled).
        let underclocked: Vec<_> = mem
            .smbios_dimms
            .iter()
            .filter(|d| match (d.rated_speed_mts, d.configured_speed_mts) {
                (Some(rated), Some(cfg)) if rated > 0 && cfg > 0 => {
                    (cfg as f64 / rated as f64) < 0.85
                }
                _ => false,
            })
            .collect();

        if !underclocked.is_empty() {
            let evidence = underclocked
                .iter()
                .map(|d| {
                    EvidenceItem::kv(
                        &d.device_locator,
                        format!(
                            "Configured: {} MT/s vs Rated: {} MT/s ({})",
                            d.configured_speed_mts.unwrap_or(0),
                            d.rated_speed_mts.unwrap_or(0),
                            d.memory_type
                        ),
                    )
                })
                .collect();

            findings.push(Finding {
                rule_id: self.rule_id().to_string(),
                domain: self.domain(),
                severity: Severity::Info,
                title: "Memory Running Below Rated Transfer Speed".to_string(),
                summary: "SMBIOS Type 17 reports memory modules operating below their rated speed, which commonly occurs when BIOS XMP/EXPO profiles are inactive or memory falls back to JEDEC base clocks.".to_string(),
                evidence,
                recommendation: "On desktop motherboards that support XMP/DOCP/EXPO, verify your BIOS memory profile if you want full rated memory speed.".to_string(),
                settings_deeplink: None,
                score_impact: 0,
            });
        }

        findings
    }
}

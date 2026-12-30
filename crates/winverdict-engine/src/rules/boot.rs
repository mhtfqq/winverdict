use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, Severity, TelemetrySnapshot, human_duration_ms,
};

pub struct SlowBootDurationRule;

impl DiagnosticRule for SlowBootDurationRule {
    fn rule_id(&self) -> &'static str {
        "BOOT-001"
    }

    fn domain(&self) -> Domain {
        Domain::Boot
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(boot) = &snapshot.boot.data else {
            return vec![];
        };
        let Some(total_ms) = boot.last_boot_total_ms else {
            return vec![];
        };

        if total_ms <= 30_000 {
            return vec![];
        }

        let (severity, impact) = if total_ms > 60_000 {
            (Severity::Critical, 28)
        } else {
            (Severity::Warning, 14)
        };

        let mut evidence = vec![EvidenceItem::metric(
            "Total Boot Duration (Event ID 100)",
            total_ms as f64 / 1000.0,
            "s",
            Some("<= 30.0 s"),
        )];
        if let Some(main_ms) = boot.main_path_boot_ms {
            evidence.push(EvidenceItem::metric(
                "Main Path Boot Time",
                main_ms as f64 / 1000.0,
                "s",
                None::<&str>,
            ));
        }
        if let Some(post_ms) = boot.post_boot_ms {
            evidence.push(EvidenceItem::metric(
                "Post-Boot Desktop Stabilization",
                post_ms as f64 / 1000.0,
                "s",
                None::<&str>,
            ));
        }

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity,
            title: format!("Slow Windows Boot Detected ({})", human_duration_ms(total_ms)),
            summary: "Windows recorded a prolonged startup duration in the Diagnostics-Performance Event Log. Extended boot times are typically caused by heavy startup applications, auto-start services, or slow storage initialization.".to_string(),
            evidence,
            recommendation: "Review high-impact startup apps in Windows Settings > Apps > Startup and inspect the Boot Forensics tab for specific Event ID 101 culprits.".to_string(),
            settings_deeplink: Some("ms-settings:startupapps".to_string()),
            score_impact: impact,
        }]
    }
}

pub struct BootDegradationCulpritsRule;

impl DiagnosticRule for BootDegradationCulpritsRule {
    fn rule_id(&self) -> &'static str {
        "BOOT-002"
    }

    fn domain(&self) -> Domain {
        Domain::Boot
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(boot) = &snapshot.boot.data else {
            return vec![];
        };

        let culprits: Vec<_> = boot
            .boot_degradations
            .iter()
            .filter(|e| e.degradation_ms >= 1_500)
            .collect();

        if culprits.is_empty() {
            return vec![];
        }

        let max_deg = culprits.iter().map(|c| c.degradation_ms).max().unwrap_or(0);

        let evidence = culprits
            .iter()
            .take(6)
            .map(|c| {
                EvidenceItem::event_log(
                    "Diagnostics-Performance/Operational",
                    101,
                    &c.name,
                    1,
                    c.timestamp,
                    format!(
                        "Added +{} degradation (total startup: {})",
                        human_duration_ms(c.degradation_ms),
                        human_duration_ms(c.total_time_ms)
                    ),
                )
            })
            .collect();

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Warning,
            title: format!(
                "{} Application(s) Measurably Delayed Windows Boot",
                culprits.len()
            ),
            summary: format!(
                "Windows Diagnostics-Performance (Event ID 101) logged concrete startup delays up to +{} caused by individual applications launching at boot.",
                human_duration_ms(max_deg)
            ),
            evidence,
            recommendation: "Disable non-essential applications listed above from launching automatically at sign-in, or switch them to manual launch.".to_string(),
            settings_deeplink: Some("ms-settings:startupapps".to_string()),
            score_impact: 12,
        }]
    }
}

pub struct ExcessiveStartupFootprintRule;

impl DiagnosticRule for ExcessiveStartupFootprintRule {
    fn rule_id(&self) -> &'static str {
        "BOOT-003"
    }

    fn domain(&self) -> Domain {
        Domain::Boot
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(boot) = &snapshot.boot.data else {
            return vec![];
        };

        let enabled_startups: Vec<_> = boot.startup_items.iter().filter(|s| s.enabled).collect();
        let third_party_services = boot.third_party_auto_services.len();

        if enabled_startups.len() <= 8 && third_party_services <= 10 {
            return vec![];
        }

        let (severity, impact) = if enabled_startups.len() > 15 || third_party_services > 20 {
            (Severity::Warning, 12)
        } else {
            (Severity::Advisory, 6)
        };

        let mut evidence = vec![
            EvidenceItem::metric(
                "Enabled Startup Entries",
                enabled_startups.len() as f64,
                "items",
                Some("<= 8"),
            ),
            EvidenceItem::metric(
                "Third-Party Auto-Start Services",
                third_party_services as f64,
                "services",
                Some("<= 10"),
            ),
        ];

        for item in enabled_startups.iter().take(5) {
            evidence.push(EvidenceItem::kv(
                format!("Startup ({})", item.source.label()),
                format!("{} -> {}", item.name, item.command),
            ));
        }

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity,
            title: "High Startup & Auto-Start Service Footprint".to_string(),
            summary: "A large number of applications and third-party services start automatically with Windows, increasing post-login CPU/disk contention and baseline RAM consumption.".to_string(),
            evidence,
            recommendation: "Audit the Startup & Persistence Forensics tab and disable apps you do not need immediately after signing in. Avoid disabling unfamiliar security or hardware driver services.".to_string(),
            settings_deeplink: Some("ms-settings:startupapps".to_string()),
            score_impact: impact,
        }]
    }
}

pub struct FrequentScheduledTasksRule;

impl DiagnosticRule for FrequentScheduledTasksRule {
    fn rule_id(&self) -> &'static str {
        "BOOT-004"
    }

    fn domain(&self) -> Domain {
        Domain::Boot
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(boot) = &snapshot.boot.data else {
            return vec![];
        };

        let frequent: Vec<_> = boot
            .scheduled_tasks
            .iter()
            .filter(|t| {
                t.enabled
                    && t.repeat_interval_minutes
                        .map(|m| m > 0 && m <= 15)
                        .unwrap_or(false)
            })
            .collect();

        if frequent.is_empty() {
            return vec![];
        }

        let evidence = frequent
            .iter()
            .take(6)
            .map(|t| {
                EvidenceItem::kv(
                    &t.path,
                    format!(
                        "Every {} min ({}) — {}",
                        t.repeat_interval_minutes.unwrap_or(0),
                        t.trigger_summary,
                        t.command
                    ),
                )
            })
            .collect();

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Advisory,
            title: format!(
                "{} High-Frequency Background Scheduled Task(s) Detected",
                frequent.len()
            ),
            summary: "Enabled third-party scheduled tasks repeating every 15 minutes or less wake CPU cores periodically and can trigger background updater or telemetry bursts.".to_string(),
            evidence,
            recommendation: "Inspect these tasks in Windows Task Scheduler (taskschd.msc) and disable or lengthen intervals for non-essential third-party updaters.".to_string(),
            settings_deeplink: None,
            score_impact: 5,
        }]
    }
}

use chrono::{DateTime, TimeDelta, Utc};
use std::collections::BTreeMap;
use winverdict_core::{
    BootDegradationEvent, DiagnosticRule, Domain, EvidenceItem, Finding, FindingKey, Severity,
    TelemetrySnapshot, human_duration_ms,
};

/// Event records older than this describe a configuration that has probably changed since.
const MAX_RECORD_AGE_DAYS: i64 = 30;

fn is_recent(timestamp: Option<DateTime<Utc>>, snapshot: &TelemetrySnapshot) -> bool {
    timestamp.is_none_or(|t| snapshot.captured_at - t <= TimeDelta::days(MAX_RECORD_AGE_DAYS))
}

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

        if total_ms <= 30_000 || !is_recent(boot.last_boot_time, snapshot) {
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

        vec![
            Finding::new(
                FindingKey::SlowBoot,
                self.domain(),
                severity,
                impact,
                vec![human_duration_ms(total_ms)],
                evidence,
            )
            .with_deeplink("ms-settings:startupapps"),
        ]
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

        // The same application is logged on every slow boot, so keep its worst record only.
        let mut worst: BTreeMap<String, &BootDegradationEvent> = BTreeMap::new();
        for event in &boot.boot_degradations {
            if event.degradation_ms < 1_500 || !is_recent(event.timestamp, snapshot) {
                continue;
            }
            let slot = worst.entry(event.name.to_lowercase()).or_insert(event);
            if event.degradation_ms > slot.degradation_ms {
                *slot = event;
            }
        }
        let mut culprits: Vec<_> = worst.into_values().collect();
        culprits.sort_by_key(|c| std::cmp::Reverse(c.degradation_ms));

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

        vec![
            Finding::new(
                FindingKey::BootCulprits,
                self.domain(),
                Severity::Warning,
                12,
                vec![culprits.len().to_string(), human_duration_ms(max_deg)],
                evidence,
            )
            .with_deeplink("ms-settings:startupapps"),
        ]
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

        vec![
            Finding::new(
                FindingKey::StartupFootprint,
                self.domain(),
                severity,
                impact,
                vec![],
                evidence,
            )
            .with_deeplink("ms-settings:startupapps"),
        ]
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

        vec![Finding::new(
            FindingKey::FrequentTasks,
            self.domain(),
            Severity::Advisory,
            5,
            vec![frequent.len().to_string()],
            evidence,
        )]
    }
}

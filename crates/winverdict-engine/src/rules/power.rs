use winverdict_core::{DiagnosticRule, Domain, EvidenceItem, Finding, Severity, TelemetrySnapshot};

pub struct SuboptimalPowerPlanRule;

impl DiagnosticRule for SuboptimalPowerPlanRule {
    fn rule_id(&self) -> &'static str {
        "PWR-001"
    }

    fn domain(&self) -> Domain {
        Domain::Power
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(pwr) = &snapshot.power.data else {
            return vec![];
        };

        let lower = pwr.active_scheme_name.to_ascii_lowercase();
        let on_ac = pwr.on_ac_power;

        let ac_power_saver = on_ac == Some(true)
            && (lower.contains("power saver")
                || pwr.active_scheme_guid == "a1841308-3541-4fab-bc81-f71556f20b4a");
        let dc_high_perf = pwr.battery_present
            && on_ac == Some(false)
            && (lower.contains("high performance") || lower.contains("ultimate"));

        if !ac_power_saver && !dc_high_perf {
            return vec![];
        }

        let (title, summary, rec) = if ac_power_saver {
            (
                "Power Saver Plan Active While Plugged Into AC Power".to_string(),
                "The Windows Power Saver scheme caps CPU turbo responsiveness and aggressively parks cores even though the machine is connected to wall power.".to_string(),
                "Switch Windows Power Mode to Balanced or Best Performance while plugged in via Settings > System > Power & battery.".to_string(),
            )
        } else {
            (
                format!("{} Plan Active While Running on Battery", pwr.active_scheme_name),
                "Running a High or Ultimate Performance plan on battery prevents deep processor idle states, rapidly draining battery and raising fan noise.".to_string(),
                "Switch to Balanced power mode when unplugged to improve battery life and thermals.".to_string(),
            )
        };

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Advisory,
            title,
            summary,
            evidence: vec![
                EvidenceItem::kv("Active Power Plan", &pwr.active_scheme_name),
                EvidenceItem::kv(
                    "Power Source",
                    match on_ac {
                        Some(true) => "AC Wall Power",
                        Some(false) => "Battery (DC)",
                        None => "Unknown",
                    },
                ),
            ],
            recommendation: rec,
            settings_deeplink: Some("ms-settings:powersleep".to_string()),
            score_impact: 6,
        }]
    }
}

pub struct BatteryHealthAndDischargeRule;

impl DiagnosticRule for BatteryHealthAndDischargeRule {
    fn rule_id(&self) -> &'static str {
        "PWR-002"
    }

    fn domain(&self) -> Domain {
        Domain::Power
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(pwr) = &snapshot.power.data else {
            return vec![];
        };
        if !pwr.battery_present {
            return vec![];
        }

        let mut findings = Vec::new();

        if let Some(health) = pwr.health_pct
            && health < 75.0
        {
            let severe = health < 60.0;
            let mut evidence = vec![EvidenceItem::metric(
                "Battery Full Charge Capacity",
                health,
                "% of design",
                Some(">= 75%"),
            )];
            if let (Some(full), Some(design)) =
                (pwr.full_charged_capacity_mwh, pwr.designed_capacity_mwh)
            {
                evidence.push(EvidenceItem::kv(
                    "Capacity (Full / Design)",
                    format!("{full} mWh / {design} mWh"),
                ));
            }
            if let Some(cycles) = pwr.cycle_count {
                evidence.push(EvidenceItem::metric(
                    "Charge Cycles",
                    cycles as f64,
                    "cycles",
                    None::<&str>,
                ));
            }

            findings.push(Finding {
                rule_id: self.rule_id().to_string(),
                domain: self.domain(),
                severity: if severe {
                    Severity::Warning
                } else {
                    Severity::Advisory
                },
                title: format!("Significant Battery Capacity Wear ({health:.1}% Health Remaining)"),
                summary: "The laptop battery retains less than 75% of its original design capacity. Degraded cells can also trigger aggressive OEM firmware power throttling under peak load.".to_string(),
                evidence,
                recommendation: "Check OEM battery charge-limit settings (e.g., 80% cap when mostly plugged in) and consider replacing the battery if runtime or sudden power drops affect daily work.".to_string(),
                settings_deeplink: Some("ms-settings:batterysaver".to_string()),
                score_impact: if severe { 14 } else { 8 },
            });
        }

        if let Some(rate_mw) = pwr.discharge_rate_mw
            && rate_mw >= 18_000
        {
            findings.push(Finding {
                rule_id: self.rule_id().to_string(),
                domain: self.domain(),
                severity: Severity::Warning,
                title: format!(
                    "High Battery Discharge Rate Detected ({:.1} W)",
                    rate_mw as f64 / 1000.0
                ),
                summary: "The system is drawing over 18 W from the battery during inspection, pointing to an active discrete GPU wake, high screen brightness, or runaway background CPU task.".to_string(),
                evidence: vec![EvidenceItem::metric(
                    "Live Discharge Rate",
                    rate_mw as f64 / 1000.0,
                    "W",
                    Some("< 18.0 W idle/light work"),
                )],
                recommendation: "Inspect the Live Process Profiler for active background CPU/GPU users and check whether an app is keeping a discrete GPU awake on battery.".to_string(),
                settings_deeplink: Some("ms-settings:batterysaver-usagedetails".to_string()),
                score_impact: 10,
            });
        }

        findings
    }
}

pub struct ModernStandbyChurnRule;

impl DiagnosticRule for ModernStandbyChurnRule {
    fn rule_id(&self) -> &'static str {
        "PWR-003"
    }

    fn domain(&self) -> Domain {
        Domain::Power
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(pwr) = &snapshot.power.data else {
            return vec![];
        };
        if !pwr.battery_present || pwr.modern_standby_exits_7d < 25 {
            return vec![];
        }

        let mut evidence = vec![
            EvidenceItem::event_log(
                "System",
                507,
                "Microsoft-Windows-Kernel-Power",
                pwr.modern_standby_exits_7d,
                None,
                "Modern Standby (S0ix) exits in the last 7 days",
            ),
            EvidenceItem::metric(
                "Modern Standby Entries (7d)",
                pwr.modern_standby_entries_7d as f64,
                "sessions",
                None::<&str>,
            ),
        ];
        if !pwr.recent_wake_sources.is_empty() {
            evidence.push(EvidenceItem::kv(
                "Recent Wake Sources",
                pwr.recent_wake_sources.join(", "),
            ));
        }

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Advisory,
            title: format!(
                "Frequent Modern Standby (S0ix) Wake Churn ({} Exits in 7 Days)",
                pwr.modern_standby_exits_7d
            ),
            summary: "Your laptop exited Modern Standby frequently over the past week, a common driver of warm-bag battery drain on Windows 11 laptops.".to_string(),
            evidence,
            recommendation: "Run `powercfg /sleepstudy` from an elevated terminal to inspect which driver or wake timer is interrupting sleep, or use Hibernate for long travel periods.".to_string(),
            settings_deeplink: Some("ms-settings:powersleep".to_string()),
            score_impact: 6,
        }]
    }
}

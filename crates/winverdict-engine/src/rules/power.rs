use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, FindingKey, PowerTelemetry, Severity,
    TelemetrySnapshot,
};

const POWER_SAVER: [&str; 1] = ["a1841308-3541-4fab-bc81-f71556f20b4a"];
/// High performance and Ultimate Performance.
const HIGH_PERFORMANCE: [&str; 2] = [
    "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
    "e9a42b02-d5df-448d-aa00-03f14749eb61",
];

/// Plan names are translated by Windows, so the well-known GUID decides. The name still covers
/// duplicated plans, which get a random GUID.
fn uses_scheme(power: &PowerTelemetry, guids: &[&str], names: &[&str]) -> bool {
    let name = power.active_scheme_name.to_lowercase();
    guids
        .iter()
        .any(|g| g.eq_ignore_ascii_case(&power.active_scheme_guid))
        || names.iter().any(|n| name.contains(n))
}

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

        let on_ac = pwr.on_ac_power;
        let ac_power_saver =
            on_ac == Some(true) && uses_scheme(pwr, &POWER_SAVER, &["power saver"]);
        let dc_high_perf = pwr.battery_present
            && on_ac == Some(false)
            && uses_scheme(
                pwr,
                &HIGH_PERFORMANCE,
                &["high performance", "ultimate performance"],
            );

        if !ac_power_saver && !dc_high_perf {
            return vec![];
        }

        let (key, params) = if ac_power_saver {
            (FindingKey::PowerSaverOnAc, vec![])
        } else {
            (
                FindingKey::PerformanceOnBattery,
                vec![pwr.active_scheme_name.clone()],
            )
        };

        vec![
            Finding::new(
                key,
                self.domain(),
                Severity::Advisory,
                6,
                params,
                vec![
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
            )
            .with_deeplink("ms-settings:powersleep"),
        ]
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

            findings.push(
                Finding::new(
                    FindingKey::BatteryWear,
                    self.domain(),
                    if severe {
                        Severity::Warning
                    } else {
                        Severity::Advisory
                    },
                    if severe { 14 } else { 8 },
                    vec![format!("{health:.1}")],
                    evidence,
                )
                .with_deeplink("ms-settings:batterysaver"),
            );
        }

        if let Some(rate_mw) = pwr.discharge_rate_mw
            && rate_mw >= 18_000
        {
            findings.push(
                Finding::new(
                    FindingKey::BatteryDischarge,
                    self.domain(),
                    Severity::Warning,
                    10,
                    vec![format!("{:.1}", rate_mw as f64 / 1000.0)],
                    vec![EvidenceItem::metric(
                        "Live Discharge Rate",
                        rate_mw as f64 / 1000.0,
                        "W",
                        Some("< 18.0 W idle/light work"),
                    )],
                )
                .with_deeplink("ms-settings:batterysaver-usagedetails"),
            );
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

        vec![
            Finding::new(
                FindingKey::StandbyChurn,
                self.domain(),
                Severity::Advisory,
                6,
                vec![pwr.modern_standby_exits_7d.to_string()],
                evidence,
            )
            .with_deeplink("ms-settings:powersleep"),
        ]
    }
}

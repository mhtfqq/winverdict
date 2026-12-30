use winverdict_core::{DiagnosticRule, Domain, EvidenceItem, Finding, Severity, TelemetrySnapshot};

pub struct CpuFrequencyThrottlingRule;

impl DiagnosticRule for CpuFrequencyThrottlingRule {
    fn rule_id(&self) -> &'static str {
        "CPU-001"
    }

    fn domain(&self) -> Domain {
        Domain::Cpu
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(cpu) = &snapshot.cpu.data else {
            return vec![];
        };

        let limit_throttled = match (cpu.mhz_limit, cpu.max_mhz) {
            (Some(limit), Some(max)) if max > 0 => (limit as f64 / max as f64) < 0.80,
            _ => false,
        };

        let load_throttled = match (cpu.utilization_pct, cpu.pct_max_frequency) {
            (Some(util), Some(freq_pct)) => util >= 25.0 && freq_pct > 0.0 && freq_pct < 70.0,
            _ => false,
        };

        if !limit_throttled && !load_throttled {
            return vec![];
        }

        let mut evidence = Vec::new();
        if let (Some(curr), Some(limit), Some(max)) = (cpu.current_mhz, cpu.mhz_limit, cpu.max_mhz)
        {
            evidence.push(EvidenceItem::metric(
                "Processor MHz Limit",
                limit as f64,
                "MHz",
                Some(format!(
                    ">= {:.0} MHz (80% of {} MHz)",
                    max as f64 * 0.80,
                    max
                )),
            ));
            evidence.push(EvidenceItem::metric(
                "Current Reported Clock",
                curr as f64,
                "MHz",
                None::<&str>,
            ));
        }
        if let Some(freq_pct) = cpu.pct_max_frequency {
            evidence.push(EvidenceItem::metric(
                "% of Maximum Frequency",
                freq_pct,
                "%",
                Some(">= 70% under active load"),
            ));
        }
        if let Some(util) = cpu.utilization_pct {
            evidence.push(EvidenceItem::metric(
                "CPU Utilization",
                util,
                "%",
                None::<&str>,
            ));
        }

        let severe = cpu
            .mhz_limit
            .zip(cpu.max_mhz)
            .map(|(l, m)| m > 0 && (l as f64 / m as f64) < 0.55)
            .unwrap_or(false);

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: if severe { Severity::Critical } else { Severity::Warning },
            title: "CPU Frequency Throttling or Power Cap Active".to_string(),
            summary: "Windows Power Management reports that processor frequency is significantly capped below rated maximum clock speed, which directly reduces single-threaded responsiveness and build/render throughput.".to_string(),
            evidence,
            recommendation: "Check Windows Power Mode (Balanced / Best Performance on AC power), inspect Advanced Power Plan 'Maximum processor state' (ensure 100% on AC), and verify cooling/airflow if running on a laptop.".to_string(),
            settings_deeplink: Some("ms-settings:powersleep".to_string()),
            score_impact: if severe { 25 } else { 14 },
        }]
    }
}

pub struct CpuQueueContentionRule;

impl DiagnosticRule for CpuQueueContentionRule {
    fn rule_id(&self) -> &'static str {
        "CPU-002"
    }

    fn domain(&self) -> Domain {
        Domain::Cpu
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(cpu) = &snapshot.cpu.data else {
            return vec![];
        };
        let Some(queue_len) = cpu.processor_queue_length else {
            return vec![];
        };

        let cores = cpu.physical_cores.max(1) as f64;
        let threshold = (cores * 2.0).max(4.0);

        if queue_len <= threshold {
            return vec![];
        }

        let mut evidence = vec![
            EvidenceItem::metric(
                "Processor Queue Length",
                queue_len,
                "ready threads",
                Some(format!("<= {threshold:.0}")),
            ),
            EvidenceItem::metric("Physical Cores", cores, "cores", None::<&str>),
        ];
        if let Some(cs) = cpu.context_switches_per_sec {
            evidence.push(EvidenceItem::metric(
                "Context Switches/sec",
                cs,
                "/s",
                None::<&str>,
            ));
        }

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Warning,
            title: "High CPU Scheduler Queue Contention".to_string(),
            summary: "More runnable threads are queued than your physical CPU cores can dispatch promptly, causing visible UI hitching and delayed application responses.".to_string(),
            evidence,
            recommendation: "Check the Live Process Profiler to identify which processes are saturating CPU cores and close or throttle unnecessary background workloads.".to_string(),
            settings_deeplink: None,
            score_impact: 12,
        }]
    }
}

pub struct VbsHvciInfoRule;

impl DiagnosticRule for VbsHvciInfoRule {
    fn rule_id(&self) -> &'static str {
        "CPU-003"
    }

    fn domain(&self) -> Domain {
        Domain::Cpu
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(cpu) = &snapshot.cpu.data else {
            return vec![];
        };

        let vbs = cpu.vbs_enabled.unwrap_or(false);
        let hvci = cpu.hvci_enabled.unwrap_or(false);

        if !vbs && !hvci {
            return vec![];
        }

        let mut evidence = vec![
            EvidenceItem::kv(
                "VBS (Virtualization-Based Security)",
                if vbs { "Enabled" } else { "Disabled" },
            ),
            EvidenceItem::kv(
                "HVCI (Memory Integrity / Core Isolation)",
                if hvci { "Enabled" } else { "Disabled" },
            ),
        ];

        if let (Some(p), Some(e)) = (cpu.performance_cores, cpu.efficiency_cores) {
            evidence.push(EvidenceItem::kv(
                "Hybrid Topology Detected",
                format!("{p} Performance core(s), {e} Efficiency core(s)"),
            ));
        }

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Info,
            title: "Virtualization-Based Security (VBS / Memory Integrity) Is Active".to_string(),
            summary: "VBS and Memory Integrity (HVCI) provide strong hardware-backed kernel protection on Windows 11, at a modest CPU/memory virtualization overhead (~3-8% in select CPU-bound workloads and games). This is reported for transparency and deducts 0 health points.".to_string(),
            evidence,
            recommendation: "Keep Memory Integrity enabled for everyday security. Only consider evaluating its trade-off on dedicated offline gaming rigs via Windows Security > Device Security > Core Isolation.".to_string(),
            settings_deeplink: Some("windowsdefender://coreisolation".to_string()),
            score_impact: 0,
        }]
    }
}

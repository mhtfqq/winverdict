use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, FindingKey, Severity, TelemetrySnapshot,
};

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

        // On hybrid CPUs the lowest core limit and the highest core maximum belong to different core
        // types, so their ratio is only a fallback for snapshots without a per-core value.
        let limit_pct = cpu.worst_core_limit_pct.or_else(|| {
            let (limit, max) = cpu.mhz_limit.zip(cpu.max_mhz)?;
            (max > 0).then_some(limit as f64 / max as f64 * 100.0)
        });
        let limit_throttled = limit_pct.is_some_and(|pct| pct < 80.0);

        let load_throttled = match (cpu.utilization_pct, cpu.pct_max_frequency) {
            (Some(util), Some(freq_pct)) => util >= 25.0 && freq_pct > 0.0 && freq_pct < 70.0,
            _ => false,
        };

        if !limit_throttled && !load_throttled {
            return vec![];
        }

        let mut evidence = Vec::new();
        if let Some(pct) = limit_pct {
            evidence.push(EvidenceItem::metric(
                "Lowest Per-Core Frequency Limit",
                pct,
                "% of core maximum",
                Some(">= 80%"),
            ));
        }
        if let (Some(curr), Some(limit), Some(max)) = (cpu.current_mhz, cpu.mhz_limit, cpu.max_mhz)
        {
            evidence.push(EvidenceItem::metric(
                "Processor MHz Limit",
                limit as f64,
                "MHz",
                None::<&str>,
            ));
            evidence.push(EvidenceItem::metric(
                "Current Reported Clock",
                curr as f64,
                "MHz",
                None::<&str>,
            ));
            evidence.push(EvidenceItem::metric(
                "Rated Maximum Clock",
                max as f64,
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

        let severe = limit_pct.is_some_and(|pct| pct < 55.0);

        vec![
            Finding::new(
                FindingKey::CpuThrottling,
                self.domain(),
                if severe {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                if severe { 25 } else { 14 },
                vec![],
                evidence,
            )
            .with_deeplink("ms-settings:powersleep"),
        ]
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

        // The counter covers all logical processors, each of which can run a ready thread.
        let cores = cpu.logical_processors.max(cpu.physical_cores).max(1) as f64;
        let threshold = (cores * 2.0).max(4.0);
        // A long queue on an otherwise idle CPU is a sampling artifact.
        if cpu.utilization_pct.is_some_and(|util| util < 50.0) {
            return vec![];
        }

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
            EvidenceItem::metric("Logical Processors", cores, "threads", None::<&str>),
        ];
        if let Some(cs) = cpu.context_switches_per_sec {
            evidence.push(EvidenceItem::metric(
                "Context Switches/sec",
                cs,
                "/s",
                None::<&str>,
            ));
        }

        vec![Finding::new(
            FindingKey::CpuQueue,
            self.domain(),
            Severity::Warning,
            12,
            vec![],
            evidence,
        )]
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

        vec![
            Finding::new(
                FindingKey::VbsActive,
                self.domain(),
                Severity::Info,
                0,
                vec![],
                evidence,
            )
            .with_deeplink("windowsdefender://coreisolation"),
        ]
    }
}

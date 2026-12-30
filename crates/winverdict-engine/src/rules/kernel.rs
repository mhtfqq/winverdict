use winverdict_core::{DiagnosticRule, Domain, EvidenceItem, Finding, Severity, TelemetrySnapshot};

pub struct HighDpcInterruptLatencyRule;

impl DiagnosticRule for HighDpcInterruptLatencyRule {
    fn rule_id(&self) -> &'static str {
        "KERN-001"
    }

    fn domain(&self) -> Domain {
        Domain::Kernel
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(k) = &snapshot.kernel.data else {
            return vec![];
        };
        let dpc = k.dpc_time_pct.unwrap_or(0.0);
        let isr = k.interrupt_time_pct.unwrap_or(0.0);
        let combined = dpc + isr;

        if combined <= 5.0 {
            return vec![];
        }

        let (severity, impact) = if combined > 12.0 {
            (Severity::Critical, 28)
        } else {
            (Severity::Warning, 14)
        };

        let mut evidence = vec![
            EvidenceItem::metric(
                "Combined DPC + Interrupt Time",
                combined,
                "%",
                Some("<= 5.0%"),
            ),
            EvidenceItem::metric("DPC Time", dpc, "%", None::<&str>),
            EvidenceItem::metric("Interrupt Time", isr, "%", None::<&str>),
        ];
        if let Some(rate) = k.dpcs_queued_per_sec {
            evidence.push(EvidenceItem::metric(
                "DPCs Queued/sec",
                rate,
                "/s",
                None::<&str>,
            ));
        }

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity,
            title: format!("Elevated Kernel DPC / Interrupt Overhead ({combined:.1}%)"),
            summary: "High Deferred Procedure Call (DPC) or Interrupt Service Routine (ISR) CPU time blocks normal user-mode threads, causing audio crackling, mouse stutter, and frame-time spikes.".to_string(),
            evidence,
            recommendation: "Update Wi-Fi, Ethernet, GPU, audio, and chipset drivers. Inspect high-latency drivers with Windows Performance Recorder (WPR) or LatencyMon if audio/input stutter persists.".to_string(),
            settings_deeplink: Some("ms-settings:windowsupdate".to_string()),
            score_impact: impact,
        }]
    }
}

pub struct LowSystemTimerResolutionRule;

impl DiagnosticRule for LowSystemTimerResolutionRule {
    fn rule_id(&self) -> &'static str {
        "KERN-002"
    }

    fn domain(&self) -> Domain {
        Domain::Kernel
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(k) = &snapshot.kernel.data else {
            return vec![];
        };
        let Some(curr_ms) = k.timer_current_res_ms else {
            return vec![];
        };

        // Windows default idle timer tick is ~15.625 ms. Sub-1.05ms indicates an active high-res timer request.
        if curr_ms > 1.05 {
            return vec![];
        }

        let mut evidence = vec![EvidenceItem::metric(
            "Current Global Timer Resolution",
            curr_ms,
            "ms",
            Some("> 1.05 ms while idle (default 15.6 ms)"),
        )];
        if let (Some(min_ms), Some(max_ms)) = (k.timer_min_res_ms, k.timer_max_res_ms) {
            evidence.push(EvidenceItem::kv(
                "Hardware Timer Bounds",
                format!("Coarsest: {min_ms:.2} ms / Finest: {max_ms:.2} ms"),
            ));
        }

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Advisory,
            title: format!("System Timer Resolution Pinned at {curr_ms:.2} ms"),
            summary: "An active application or background utility is requesting a sub-millisecond global Windows clock interrupt tick. While normal during active gaming or audio DAW work, leaving the timer pinned at 0.5-1.0 ms while idle prevents deeper CPU C-states and increases laptop power draw.".to_string(),
            evidence,
            recommendation: "Run `powercfg /energy` from an elevated terminal if you want to identify which background app (commonly browsers, RGB tools, or Electron apps) is holding the high-resolution timer request.".to_string(),
            settings_deeplink: Some("ms-settings:powersleep".to_string()),
            score_impact: 5,
        }]
    }
}

pub struct KernelInstabilityAndWheaRule;

impl DiagnosticRule for KernelInstabilityAndWheaRule {
    fn rule_id(&self) -> &'static str {
        "KERN-003"
    }

    fn domain(&self) -> Domain {
        Domain::Kernel
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(k) = &snapshot.kernel.data else {
            return vec![];
        };

        let total_incidents = k.whea_error_count_30d
            + k.bugcheck_count_30d
            + k.unexpected_shutdown_count_30d
            + k.minidump_count_30d;

        if total_incidents == 0 {
            return vec![];
        }

        let critical =
            k.whea_error_count_30d > 0 || k.bugcheck_count_30d >= 2 || k.minidump_count_30d >= 2;

        let mut evidence = Vec::new();
        if k.whea_error_count_30d > 0 {
            evidence.push(EvidenceItem::event_log(
                "System",
                0,
                "Microsoft-Windows-WHEA-Logger",
                k.whea_error_count_30d,
                None,
                "Hardware/CPU/PCIe error(s) logged in last 30 days",
            ));
        }
        if k.bugcheck_count_30d > 0 {
            evidence.push(EvidenceItem::event_log(
                "System",
                1001,
                "BugCheck / WER",
                k.bugcheck_count_30d,
                None,
                "BSOD bugcheck event(s) in last 30 days",
            ));
        }
        if k.unexpected_shutdown_count_30d > 0 {
            evidence.push(EvidenceItem::event_log(
                "System",
                41,
                "Microsoft-Windows-Kernel-Power",
                k.unexpected_shutdown_count_30d,
                None,
                "Unexpected shutdown / power loss event(s) in last 30 days",
            ));
        }
        if k.minidump_count_30d > 0 {
            evidence.push(EvidenceItem::path(
                r"C:\Windows\Minidump",
                None,
                format!(
                    "{} crash dump file(s) from last 30 days",
                    k.minidump_count_30d
                ),
            ));
        }
        if k.live_kernel_report_count_30d > 0 {
            evidence.push(EvidenceItem::path(
                r"C:\Windows\LiveKernelReports",
                None,
                format!(
                    "{} live kernel dump(s) from last 30 days",
                    k.live_kernel_report_count_30d
                ),
            ));
        }

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: if critical {
                Severity::Critical
            } else {
                Severity::Warning
            },
            title: "Recent Kernel Crashes, Minidumps, or Hardware Errors Detected (30 Days)".to_string(),
            summary: "Windows recorded kernel-level crashes, unexpected power-loss restarts, or WHEA hardware error logs within the last 30 days. Repeated WHEA errors often indicate unstable CPU/RAM overclocking, PCIe link errors, or failing hardware.".to_string(),
            evidence,
            recommendation: "Inspect recent minidumps with WinDbg (`!analyze -v`), revert unstable CPU undervolts or aggressive RAM overclocks, and update BIOS plus chipset/GPU drivers.".to_string(),
            settings_deeplink: Some("ms-settings:windowsupdate".to_string()),
            score_impact: if critical { 26 } else { 14 },
        }]
    }
}

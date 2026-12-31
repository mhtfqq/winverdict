use winverdict_core::{
    BugCheck, DiagnosticRule, Domain, EvidenceItem, Finding, FindingKey, Severity,
    TelemetrySnapshot,
};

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

        vec![
            Finding::new(
                FindingKey::KernelLatency,
                self.domain(),
                severity,
                impact,
                vec![format!("{combined:.1}")],
                evidence,
            )
            .with_deeplink("ms-settings:windowsupdate"),
        ]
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

        // Without a battery a fine timer costs next to nothing, and it is normal in games and audio.
        let battery_present = snapshot
            .power
            .data
            .as_ref()
            .is_some_and(|p| p.battery_present);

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

        vec![
            Finding::new(
                FindingKey::TimerPinned,
                self.domain(),
                if battery_present {
                    Severity::Advisory
                } else {
                    Severity::Info
                },
                if battery_present { 5 } else { 0 },
                vec![format!("{curr_ms:.2}")],
                evidence,
            )
            .with_deeplink("ms-settings:powersleep"),
        ]
    }
}

/// The installed graphics card that a crash of the graphics kernel refers to.
fn crashed_gpu<'a>(bug_check: &BugCheck, snapshot: &'a TelemetrySnapshot) -> Option<&'a str> {
    // Microsoft does not document the parameters. The IDs of an installed card are no coincidence.
    let [_, _, vendor, device] = bug_check.parameters[..] else {
        return None;
    };
    let adapters = &snapshot.gpu.data.as_ref()?.adapters;
    let gpu = adapters.iter().find(|gpu| {
        gpu.device_id != 0
            && (u64::from(gpu.vendor_id), u64::from(gpu.device_id)) == (vendor, device)
    })?;
    (bug_check.code == 0x113).then_some(gpu.name.as_str())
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

        let corrected = k.whea_corrected_count_30d;
        if total_incidents == 0 {
            if corrected == 0 {
                return vec![];
            }
            // The hardware repaired these on its own; they only matter as a trend.
            let frequent = corrected >= 10;
            return vec![
                Finding::new(
                    FindingKey::CorrectedHardwareErrors,
                    self.domain(),
                    if frequent {
                        Severity::Warning
                    } else {
                        Severity::Advisory
                    },
                    if frequent { 10 } else { 4 },
                    vec![corrected.to_string()],
                    vec![EvidenceItem::event_log(
                        "System",
                        0,
                        "Microsoft-Windows-WHEA-Logger",
                        corrected,
                        None,
                        "Corrected hardware error(s) logged in last 30 days",
                    )],
                )
                .with_deeplink("ms-settings:windowsupdate"),
            ];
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
                "Uncorrected hardware error(s) logged in last 30 days",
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
        // Event 41 repeats the code of event 1001, so it only counts if that one is missing.
        let mut crashes: Vec<_> = k
            .recent_kernel_events
            .iter()
            .filter(|event| event.event_id == 1001 || k.bugcheck_count_30d == 0)
            .filter_map(|event| Some((event, event.bug_check.as_ref()?)))
            .map(|(event, bug_check)| {
                let gpu = crashed_gpu(bug_check, snapshot);
                let label = match gpu {
                    Some(gpu) => format!("{bug_check}, {gpu}"),
                    None => bug_check.to_string(),
                };
                (event, bug_check, label)
            })
            .collect();
        crashes.sort_by_key(|(event, ..)| std::cmp::Reverse(event.timestamp));
        for (event, bug_check, label) in &crashes {
            let parameters: Vec<_> = bug_check
                .parameters
                .iter()
                .map(|p| format!("0x{p:X}"))
                .collect();
            evidence.push(EvidenceItem::event_log(
                "System",
                event.event_id,
                &event.provider,
                1,
                event.timestamp,
                format!("Stop code {label} (parameters: {})", parameters.join(", ")),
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
                r"%SystemRoot%\Minidump",
                None,
                format!(
                    "{} crash dump file(s) from last 30 days",
                    k.minidump_count_30d
                ),
            ));
        }
        if k.live_kernel_report_count_30d > 0 {
            evidence.push(EvidenceItem::path(
                r"%SystemRoot%\LiveKernelReports",
                None,
                format!(
                    "{} live kernel dump(s) from last 30 days",
                    k.live_kernel_report_count_30d
                ),
            ));
        }

        vec![
            Finding::new(
                if crashes.is_empty() {
                    FindingKey::KernelCrashes
                } else {
                    FindingKey::KernelCrashIdentified
                },
                self.domain(),
                if critical {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                if critical { 26 } else { 14 },
                crashes
                    .first()
                    .map(|(.., label)| label.clone())
                    .into_iter()
                    .collect(),
                evidence,
            )
            .with_deeplink("ms-settings:windowsupdate"),
        ]
    }
}

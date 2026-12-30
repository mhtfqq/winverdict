use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, Severity, TelemetrySnapshot, human_bytes,
};

pub struct GpuVramPressureRule;

impl DiagnosticRule for GpuVramPressureRule {
    fn rule_id(&self) -> &'static str {
        "GPU-001"
    }

    fn domain(&self) -> Domain {
        Domain::Gpu
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(gpu) = &snapshot.gpu.data else {
            return vec![];
        };

        const ONE_GB: u64 = 1024 * 1024 * 1024;
        let mut findings = Vec::new();

        for adapter in &gpu.adapters {
            let local_pct = if adapter.local_budget_bytes > 0 {
                (adapter.local_usage_bytes as f64 / adapter.local_budget_bytes as f64) * 100.0
            } else {
                0.0
            };

            let vram_saturated = adapter.local_budget_bytes > 0 && local_pct >= 90.0;
            let heavy_spillover =
                adapter.dedicated_vram_bytes >= ONE_GB && adapter.non_local_usage_bytes >= ONE_GB;

            if !vram_saturated && !heavy_spillover {
                continue;
            }

            let mut evidence = vec![
                EvidenceItem::kv("GPU Adapter", &adapter.name),
                EvidenceItem::kv(
                    "Dedicated VRAM Usage / Budget",
                    format!(
                        "{} / {} ({local_pct:.1}%)",
                        human_bytes(adapter.local_usage_bytes),
                        human_bytes(adapter.local_budget_bytes)
                    ),
                ),
            ];
            if adapter.non_local_usage_bytes > 0 {
                evidence.push(EvidenceItem::kv(
                    "Shared System RAM Spillover",
                    human_bytes(adapter.non_local_usage_bytes),
                ));
            }

            findings.push(Finding {
                rule_id: self.rule_id().to_string(),
                domain: self.domain(),
                severity: if local_pct >= 96.0 {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                title: format!("GPU VRAM Pressure on {}", adapter.name),
                summary: "Dedicated video memory usage is near its DXGI budget or spilling heavily over PCIe into slower system RAM, which causes severe frame-time stuttering in games and GPU-accelerated apps.".to_string(),
                evidence,
                recommendation: "Close idle GPU-accelerated browser tabs, overlays, or background renderers, or lower texture/VRAM allocation settings in heavy workloads.".to_string(),
                settings_deeplink: Some("ms-settings:display-advancedgraphics".to_string()),
                score_impact: if local_pct >= 96.0 { 24 } else { 14 },
            });
        }

        findings
    }
}

pub struct DisplayRefreshMismatchRule;

impl DiagnosticRule for DisplayRefreshMismatchRule {
    fn rule_id(&self) -> &'static str {
        "GPU-002"
    }

    fn domain(&self) -> Domain {
        Domain::Gpu
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(gpu) = &snapshot.gpu.data else {
            return vec![];
        };

        let mismatches: Vec<_> = gpu
            .displays
            .iter()
            .filter(|d| {
                d.current_refresh_hz > 0
                    && d.max_supported_refresh_hz >= d.current_refresh_hz.saturating_add(15)
            })
            .collect();

        if mismatches.is_empty() {
            return vec![];
        }

        let evidence = mismatches
            .iter()
            .map(|d| {
                EvidenceItem::kv(
                    format!(
                        "{} ({}x{}{})",
                        d.monitor_name,
                        d.width,
                        d.height,
                        if d.is_primary { ", Primary" } else { "" }
                    ),
                    format!(
                        "Running at {} Hz — panel supports up to {} Hz at this resolution",
                        d.current_refresh_hz, d.max_supported_refresh_hz
                    ),
                )
            })
            .collect();

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Warning,
            title: format!(
                "{} Display(s) Running Below Native Maximum Refresh Rate",
                mismatches.len()
            ),
            summary: "Windows is driving a high-refresh-rate display below the highest refresh rate it natively supports at the current resolution—a very common cause of sluggish desktop feel after driver updates.".to_string(),
            evidence,
            recommendation: "Open Windows Settings > System > Display > Advanced display and select your monitor's native refresh rate (note: laptops on battery may intentionally lower refresh rate for battery savings).".to_string(),
            settings_deeplink: Some("ms-settings:display-advanced".to_string()),
            score_impact: 10,
        }]
    }
}

pub struct GpuTdrDriverResetRule;

impl DiagnosticRule for GpuTdrDriverResetRule {
    fn rule_id(&self) -> &'static str {
        "GPU-003"
    }

    fn domain(&self) -> Domain {
        Domain::Gpu
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(gpu) = &snapshot.gpu.data else {
            return vec![];
        };
        if gpu.tdr_reset_count_30d == 0 {
            return vec![];
        }

        let severe = gpu.tdr_reset_count_30d >= 3;
        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: if severe {
                Severity::Critical
            } else {
                Severity::Warning
            },
            title: format!(
                "GPU Driver Timeout & Recovery (TDR Event 4101) Logged {} Time(s)",
                gpu.tdr_reset_count_30d
            ),
            summary: "Windows had to reset your graphics driver because the GPU stopped responding for over 2 seconds (Timeout Detection and Recovery), causing black screens, app freezes, or game crashes.".to_string(),
            evidence: vec![EvidenceItem::event_log(
                "System",
                4101,
                "Display",
                gpu.tdr_reset_count_30d,
                None,
                "Display driver stopped responding and recovered (last 30 days)",
            )],
            recommendation: "Perform a clean GPU driver reinstall, verify GPU temperatures and power cables, and disable any unstable GPU core/memory overclocks.".to_string(),
            settings_deeplink: Some("ms-settings:windowsupdate".to_string()),
            score_impact: if severe { 25 } else { 14 },
        }]
    }
}

pub struct DwmAndHagsAuditRule;

impl DiagnosticRule for DwmAndHagsAuditRule {
    fn rule_id(&self) -> &'static str {
        "GPU-004"
    }

    fn domain(&self) -> Domain {
        Domain::Gpu
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(gpu) = &snapshot.gpu.data else {
            return vec![];
        };

        const DWM_WARN_BYTES: u64 = 600 * 1024 * 1024; // 600 MB private RAM for dwm.exe
        let Some(dwm_priv) = gpu.dwm_private_bytes else {
            return vec![];
        };

        if dwm_priv < DWM_WARN_BYTES {
            return vec![];
        }

        let mut evidence = vec![EvidenceItem::metric(
            "dwm.exe Private Memory",
            dwm_priv as f64 / (1024.0 * 1024.0),
            "MB",
            Some("< 600 MB"),
        )];
        if let Some(hags) = gpu.hags_enabled {
            evidence.push(EvidenceItem::kv(
                "Hardware-Accelerated GPU Scheduling (HAGS)",
                if hags { "Enabled" } else { "Disabled" },
            ));
        }

        vec![Finding {
            rule_id: self.rule_id().to_string(),
            domain: self.domain(),
            severity: Severity::Advisory,
            title: format!(
                "Elevated Desktop Window Manager (dwm.exe) Memory Footprint ({})",
                human_bytes(dwm_priv)
            ),
            summary: "Desktop Window Manager (dwm.exe) is holding an unusually large amount of memory, often linked to Intel/NVIDIA graphics driver leaks over multi-day uptimes or heavy multi-monitor overlays.".to_string(),
            evidence,
            recommendation: "Update your iGPU and discrete GPU drivers and reboot periodically if dwm.exe memory grows over long sessions.".to_string(),
            settings_deeplink: Some("ms-settings:display-advancedgraphics".to_string()),
            score_impact: 6,
        }]
    }
}

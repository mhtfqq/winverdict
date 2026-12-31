use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, FindingKey, Severity, TelemetrySnapshot,
    human_bytes,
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
            // Integrated GPUs only have a token carve-out and use system RAM by design.
            if adapter.dedicated_vram_bytes < ONE_GB || adapter.local_budget_bytes == 0 {
                continue;
            }
            let local_pct =
                adapter.local_usage_bytes as f64 / adapter.local_budget_bytes as f64 * 100.0;

            let vram_saturated = local_pct >= 90.0;
            // Shared memory also holds staging buffers, so it only counts once VRAM is filling up.
            let heavy_spillover = local_pct >= 80.0 && adapter.non_local_usage_bytes >= ONE_GB;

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

            findings.push(
                Finding::new(
                    FindingKey::VramPressure,
                    self.domain(),
                    if local_pct >= 96.0 {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    if local_pct >= 96.0 { 24 } else { 14 },
                    vec![adapter.name.clone()],
                    evidence,
                )
                .with_deeplink("ms-settings:display-advancedgraphics")
                .with_instance(&adapter.name),
            );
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

        // Windows and many laptop vendors lower the refresh rate on battery on purpose.
        let on_battery = snapshot
            .power
            .data
            .as_ref()
            .is_some_and(|p| p.battery_present && p.on_ac_power == Some(false));

        vec![
            Finding::new(
                FindingKey::RefreshMismatch,
                self.domain(),
                if on_battery {
                    Severity::Info
                } else {
                    Severity::Warning
                },
                if on_battery { 0 } else { 10 },
                vec![mismatches.len().to_string()],
                evidence,
            )
            .with_deeplink("ms-settings:display-advanced"),
        ]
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
        vec![
            Finding::new(
                FindingKey::GpuTdr,
                self.domain(),
                if severe {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                if severe { 25 } else { 14 },
                vec![gpu.tdr_reset_count_30d.to_string()],
                vec![EvidenceItem::event_log(
                    "System",
                    4101,
                    "Display",
                    gpu.tdr_reset_count_30d,
                    None,
                    "Display driver stopped responding and recovered (last 30 days)",
                )],
            )
            .with_deeplink("ms-settings:windowsupdate"),
        ]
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

        vec![
            Finding::new(
                FindingKey::DwmMemory,
                self.domain(),
                Severity::Advisory,
                6,
                vec![human_bytes(dwm_priv)],
                evidence,
            )
            .with_deeplink("ms-settings:display-advancedgraphics"),
        ]
    }
}

use std::collections::BTreeSet;
use winverdict_core::{AuditReport, Domain, FindingDelta, MetricDelta, SnapshotDiff};

/// Compares a baseline `AuditReport` against a newer target `AuditReport`
/// to measure concrete before-and-after improvements or regressions.
pub fn compare_reports(baseline: &AuditReport, target: &AuditReport) -> SnapshotDiff {
    let domain_score_deltas = Domain::ALL
        .iter()
        .map(|&domain| {
            let before = baseline
                .domain_scores
                .iter()
                .find(|d| d.domain == domain)
                .and_then(|d| d.score);
            let after = target
                .domain_scores
                .iter()
                .find(|d| d.domain == domain)
                .and_then(|d| d.score);
            (domain, before, after)
        })
        .collect();

    let base_keys: BTreeSet<(&str, &str)> = baseline
        .findings
        .iter()
        .map(|f| (f.rule_id.as_str(), f.title.as_str()))
        .collect();
    let target_keys: BTreeSet<(&str, &str)> = target
        .findings
        .iter()
        .map(|f| (f.rule_id.as_str(), f.title.as_str()))
        .collect();

    let resolved_findings = baseline
        .findings
        .iter()
        .filter(|f| !target_keys.contains(&(f.rule_id.as_str(), f.title.as_str())))
        .map(|f| FindingDelta {
            rule_id: f.rule_id.clone(),
            domain: f.domain,
            severity: f.severity,
            title: f.title.clone(),
        })
        .collect();

    let new_findings = target
        .findings
        .iter()
        .filter(|f| !base_keys.contains(&(f.rule_id.as_str(), f.title.as_str())))
        .map(|f| FindingDelta {
            rule_id: f.rule_id.clone(),
            domain: f.domain,
            severity: f.severity,
            title: f.title.clone(),
        })
        .collect();

    let persisting_findings = target
        .findings
        .iter()
        .filter(|f| base_keys.contains(&(f.rule_id.as_str(), f.title.as_str())))
        .map(|f| FindingDelta {
            rule_id: f.rule_id.clone(),
            domain: f.domain,
            severity: f.severity,
            title: f.title.clone(),
        })
        .collect();

    let mut metric_deltas = Vec::new();

    // Boot duration delta
    if let (Some(b), Some(t)) = (
        baseline
            .snapshot
            .boot
            .data
            .as_ref()
            .and_then(|x| x.last_boot_total_ms),
        target
            .snapshot
            .boot
            .data
            .as_ref()
            .and_then(|x| x.last_boot_total_ms),
    ) {
        metric_deltas.push(MetricDelta {
            label: "Boot Duration".to_string(),
            unit: "s".to_string(),
            before: b as f64 / 1000.0,
            after: t as f64 / 1000.0,
            lower_is_better: true,
        });
    }

    // Enabled startup items delta
    if let (Some(b), Some(t)) = (
        baseline.snapshot.boot.data.as_ref(),
        target.snapshot.boot.data.as_ref(),
    ) {
        let b_cnt = b.startup_items.iter().filter(|s| s.enabled).count();
        let t_cnt = t.startup_items.iter().filter(|s| s.enabled).count();
        metric_deltas.push(MetricDelta {
            label: "Enabled Startup Items".to_string(),
            unit: "items".to_string(),
            before: b_cnt as f64,
            after: t_cnt as f64,
            lower_is_better: true,
        });
    }

    // Memory commit & hard page faults delta
    if let (Some(b), Some(t)) = (
        baseline.snapshot.memory.data.as_ref(),
        target.snapshot.memory.data.as_ref(),
    ) {
        if b.commit_limit_bytes > 0 && t.commit_limit_bytes > 0 {
            metric_deltas.push(MetricDelta {
                label: "Commit Charge".to_string(),
                unit: "%".to_string(),
                before: (b.commit_total_bytes as f64 / b.commit_limit_bytes as f64) * 100.0,
                after: (t.commit_total_bytes as f64 / t.commit_limit_bytes as f64) * 100.0,
                lower_is_better: true,
            });
        }
        if let (Some(br), Some(tr)) = (b.page_reads_per_sec, t.page_reads_per_sec) {
            metric_deltas.push(MetricDelta {
                label: "Hard Page Faults".to_string(),
                unit: "/s".to_string(),
                before: br,
                after: tr,
                lower_is_better: true,
            });
        }
    }

    // Reclaimable storage delta
    if let (Some(b), Some(t)) = (
        baseline.snapshot.storage.data.as_ref(),
        target.snapshot.storage.data.as_ref(),
    ) {
        let gb = 1024.0 * 1024.0 * 1024.0;
        let b_gb = b
            .reclaimable_buckets
            .iter()
            .filter(|x| x.safe_to_clean)
            .map(|x| x.total_bytes)
            .sum::<u64>() as f64
            / gb;
        let t_gb = t
            .reclaimable_buckets
            .iter()
            .filter(|x| x.safe_to_clean)
            .map(|x| x.total_bytes)
            .sum::<u64>() as f64
            / gb;
        metric_deltas.push(MetricDelta {
            label: "Reclaimable Cache/Temp".to_string(),
            unit: "GB".to_string(),
            before: b_gb,
            after: t_gb,
            lower_is_better: true,
        });
    }

    // Kernel DPC + Interrupt overhead delta (v0.2)
    if let (Some(b), Some(t)) = (
        baseline.snapshot.kernel.data.as_ref(),
        target.snapshot.kernel.data.as_ref(),
    ) {
        if let (Some(bd), Some(td)) = (b.dpc_time_pct, t.dpc_time_pct) {
            metric_deltas.push(MetricDelta {
                label: "Kernel DPC + ISR Overhead".to_string(),
                unit: "%".to_string(),
                before: bd + b.interrupt_time_pct.unwrap_or(0.0),
                after: td + t.interrupt_time_pct.unwrap_or(0.0),
                lower_is_better: true,
            });
        }
        if let (Some(bt), Some(tt)) = (b.timer_current_res_ms, t.timer_current_res_ms) {
            metric_deltas.push(MetricDelta {
                label: "System Timer Resolution".to_string(),
                unit: "ms".to_string(),
                before: bt,
                after: tt,
                lower_is_better: false,
            });
        }
    }

    // Battery health delta (v0.2)
    if let (Some(b), Some(t)) = (
        baseline.snapshot.power.data.as_ref(),
        target.snapshot.power.data.as_ref(),
    ) && let (Some(bh), Some(th)) = (b.health_pct, t.health_pct)
    {
        metric_deltas.push(MetricDelta {
            label: "Battery Health".to_string(),
            unit: "%".to_string(),
            before: bh,
            after: th,
            lower_is_better: false,
        });
    }

    SnapshotDiff {
        baseline_captured_at: baseline.captured_at,
        target_captured_at: target.captured_at,
        overall_score_before: baseline.overall_score,
        overall_score_after: target.overall_score,
        domain_score_deltas,
        resolved_findings,
        new_findings,
        persisting_findings,
        metric_deltas,
    }
}

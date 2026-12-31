use winverdict_core::{
    AuditReport, Domain, Finding, Locale, MetricDelta, MetricKind, SnapshotDiff, StorageTelemetry,
};

/// Developer caches that only a full scan measures.
const FULL_SCAN_BUCKETS: [&str; 3] = ["npm Cache", "pip Cache", "Cargo Registry Cache"];

/// Safe-to-clean bytes. Without `include_full_scan` the value is comparable between scan modes.
pub(crate) fn reclaimable_bytes(storage: &StorageTelemetry, include_full_scan: bool) -> u64 {
    storage
        .reclaimable_buckets
        .iter()
        .filter(|b| b.safe_to_clean)
        .filter(|b| include_full_scan || !FULL_SCAN_BUCKETS.contains(&b.category.as_str()))
        .map(|b| b.total_bytes)
        .sum()
}

/// Whether two findings describe the same problem. Titles contain measurements that change with
/// every scan, so only stable keys are compared.
fn is_same_problem(a: &Finding, b: &Finding) -> bool {
    if a.variant.is_empty() || b.variant.is_empty() {
        // Snapshots written before 1.1 have no variant or instance.
        a.rule_id == b.rule_id
    } else {
        a.variant == b.variant && a.instance == b.instance
    }
}

/// Findings of `list` that do, or do not, also occur in `other`.
fn select(list: &[Finding], other: &[Finding], present: bool) -> Vec<Finding> {
    list.iter()
        .filter(|f| other.iter().any(|o| is_same_problem(f, o)) == present)
        .cloned()
        .collect()
}

/// Compares a baseline `AuditReport` against a newer target `AuditReport`
/// to measure concrete before-and-after improvements or regressions.
pub fn compare_reports(baseline: &AuditReport, target: &AuditReport) -> SnapshotDiff {
    let score = |report: &AuditReport, domain| {
        report
            .domain_scores
            .iter()
            .find(|d| d.domain == domain)
            .and_then(|d| d.score)
    };

    SnapshotDiff {
        baseline_captured_at: baseline.captured_at,
        target_captured_at: target.captured_at,
        overall_score_before: baseline.overall_score,
        overall_score_after: target.overall_score,
        domain_score_deltas: Domain::ALL
            .iter()
            .map(|&d| (d, score(baseline, d), score(target, d)))
            .collect(),
        resolved_findings: select(&baseline.findings, &target.findings, false),
        new_findings: select(&target.findings, &baseline.findings, false),
        persisting_findings: select(&target.findings, &baseline.findings, true),
        metric_deltas: metric_deltas(baseline, target),
    }
}

fn metric_deltas(baseline: &AuditReport, target: &AuditReport) -> Vec<MetricDelta> {
    // `None` in snapshots written before 1.1, where the scan mode is unknown.
    let same_mode = baseline.snapshot.quick_mode.is_some()
        && baseline.snapshot.quick_mode == target.snapshot.quick_mode;

    let mut deltas = Vec::new();
    let mut add = |kind: MetricKind,
                   unit: &str,
                   lower_is_better: bool,
                   value: &dyn Fn(&AuditReport) -> Option<f64>| {
        if let (Some(before), Some(after)) = (value(baseline), value(target)) {
            deltas.push(MetricDelta {
                kind,
                label: Locale::En.metric(kind).to_string(),
                unit: unit.to_string(),
                before,
                after,
                lower_is_better,
            });
        }
    };

    add(MetricKind::BootDuration, "s", true, &|r| {
        let ms = r.snapshot.boot.data.as_ref()?.last_boot_total_ms?;
        Some(ms as f64 / 1000.0)
    });
    add(MetricKind::EnabledStartupItems, "items", true, &|r| {
        let boot = r.snapshot.boot.data.as_ref()?;
        Some(boot.startup_items.iter().filter(|s| s.enabled).count() as f64)
    });
    add(MetricKind::CommitCharge, "%", true, &|r| {
        let mem = r.snapshot.memory.data.as_ref()?;
        (mem.commit_limit_bytes > 0)
            .then_some(mem.commit_total_bytes as f64 / mem.commit_limit_bytes as f64 * 100.0)
    });
    add(MetricKind::HardPageFaults, "/s", true, &|r| {
        r.snapshot.memory.data.as_ref()?.page_reads_per_sec
    });
    add(MetricKind::ReclaimableStorage, "GB", true, &|r| {
        let bytes = reclaimable_bytes(r.snapshot.storage.data.as_ref()?, same_mode);
        Some(bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    });
    add(MetricKind::KernelLatency, "%", true, &|r| {
        let kernel = r.snapshot.kernel.data.as_ref()?;
        Some(kernel.dpc_time_pct? + kernel.interrupt_time_pct.unwrap_or(0.0))
    });
    add(MetricKind::TimerResolution, "ms", false, &|r| {
        r.snapshot.kernel.data.as_ref()?.timer_current_res_ms
    });
    add(MetricKind::BatteryHealth, "%", false, &|r| {
        r.snapshot.power.data.as_ref()?.health_pct
    });
    deltas
}

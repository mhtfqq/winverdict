use crate::rules::all_rules;
use std::collections::BTreeMap;
use winverdict_core::{
    AuditReport, Domain, DomainScore, Finding, ProbeStatus, SNAPSHOT_SCHEMA_VERSION, Severity,
    TelemetrySnapshot, VerdictBand,
};

/// Highest score of the band below "Healthy".
const MAX_SCORE_WITH_CRITICAL: u8 = 89;

/// Evaluates all diagnostic rules against a captured `TelemetrySnapshot` and
/// computes deterministic, bounded domain & overall health scores.
pub fn evaluate_snapshot(
    snapshot: TelemetrySnapshot,
    app_version: impl Into<String>,
) -> AuditReport {
    let rules = all_rules();
    let mut findings: Vec<Finding> = Vec::new();

    for rule in &rules {
        findings.extend(rule.evaluate(&snapshot));
    }

    // Sort highest severity first, then highest score impact, then rule_id.
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.score_impact.cmp(&a.score_impact))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let mut domain_scores = Vec::with_capacity(Domain::ALL.len());
    let mut weighted_sum = 0.0_f64;
    let mut active_weight_total = 0.0_f64;

    for domain in Domain::ALL {
        let (status, note) = domain_probe_status(&snapshot, domain);
        let domain_findings: Vec<&Finding> =
            findings.iter().filter(|f| f.domain == domain).collect();

        let mut counts: BTreeMap<Severity, usize> = BTreeMap::new();
        for f in &domain_findings {
            *counts.entry(f.severity).or_insert(0) += 1;
        }

        // Only score domains that actually collected data (Ok or Partial).
        let score = match status {
            ProbeStatus::Ok | ProbeStatus::Partial => {
                // Cap per-rule deduction so a repeated rule never collapses a domain alone.
                let mut per_rule_deduction: BTreeMap<&str, u8> = BTreeMap::new();
                for f in &domain_findings {
                    let entry = per_rule_deduction.entry(f.rule_id.as_str()).or_insert(0);
                    let capped = (*entry).saturating_add(f.score_impact).min(35);
                    *entry = capped;
                }
                let total_deduction: u32 = per_rule_deduction.values().map(|&v| v as u32).sum();
                let s = 100u32.saturating_sub(total_deduction) as u8;

                let w = domain.weight();
                weighted_sum += (s as f64) * w;
                active_weight_total += w;
                Some(s)
            }
            ProbeStatus::RequiresElevation | ProbeStatus::Unsupported | ProbeStatus::Failed => None,
        };

        domain_scores.push(DomainScore {
            domain,
            status,
            score,
            note,
            finding_counts: counts,
        });
    }

    // Without a single scored domain there is no evidence of health either.
    let mut overall_score = if active_weight_total > 0.0 {
        (weighted_sum / active_weight_total)
            .round()
            .clamp(0.0, 100.0) as u8
    } else {
        0
    };
    // The weighted average must not call a machine "Healthy" while a critical problem is open.
    if findings.iter().any(|f| f.severity == Severity::Critical) {
        overall_score = overall_score.min(MAX_SCORE_WITH_CRITICAL);
    }

    AuditReport {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        app_version: app_version.into(),
        captured_at: snapshot.captured_at,
        elevated: snapshot.elevated,
        overall_score,
        verdict_band: VerdictBand::from_score(overall_score),
        domain_scores,
        findings,
        snapshot,
    }
}

fn domain_probe_status(
    snapshot: &TelemetrySnapshot,
    domain: Domain,
) -> (ProbeStatus, Option<String>) {
    match domain {
        Domain::Boot => (snapshot.boot.status, snapshot.boot.note.clone()),
        Domain::Cpu => (snapshot.cpu.status, snapshot.cpu.note.clone()),
        Domain::Memory => (snapshot.memory.status, snapshot.memory.note.clone()),
        Domain::Process => (snapshot.process.status, snapshot.process.note.clone()),
        Domain::Storage => (snapshot.storage.status, snapshot.storage.note.clone()),
        Domain::Kernel => (snapshot.kernel.status, snapshot.kernel.note.clone()),
        Domain::Gpu => (snapshot.gpu.status, snapshot.gpu.note.clone()),
        Domain::Power => (snapshot.power.status, snapshot.power.note.clone()),
        Domain::NetworkReliability => (
            snapshot.network_reliability.status,
            snapshot.network_reliability.note.clone(),
        ),
    }
}

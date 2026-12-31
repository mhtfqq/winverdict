use crate::{Domain, Finding, ProbeStatus, Severity, TelemetrySnapshot};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictBand {
    Healthy,
    MinorBottlenecks,
    Degraded,
    CriticalBottlenecks,
}

impl VerdictBand {
    pub fn from_score(score: u8) -> Self {
        match score {
            90..=100 => Self::Healthy,
            75..=89 => Self::MinorBottlenecks,
            55..=74 => Self::Degraded,
            _ => Self::CriticalBottlenecks,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            VerdictBand::Healthy => "Healthy",
            VerdictBand::MinorBottlenecks => "Minor Bottlenecks",
            VerdictBand::Degraded => "Degraded",
            VerdictBand::CriticalBottlenecks => "Critical Bottlenecks",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainScore {
    pub domain: Domain,
    pub status: ProbeStatus,
    pub score: Option<u8>,
    pub note: Option<String>,
    pub finding_counts: BTreeMap<Severity, usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    pub schema_version: u32,
    pub app_version: String,
    pub captured_at: DateTime<Utc>,
    pub elevated: bool,
    pub overall_score: u8,
    pub verdict_band: VerdictBand,
    pub domain_scores: Vec<DomainScore>,
    pub findings: Vec<Finding>,
    pub snapshot: TelemetrySnapshot,
}

/// Measurements tracked by the before/after comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    BootDuration,
    EnabledStartupItems,
    CommitCharge,
    HardPageFaults,
    ReclaimableStorage,
    KernelLatency,
    TimerResolution,
    BatteryHealth,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricDelta {
    pub kind: MetricKind,
    pub label: String,
    pub unit: String,
    pub before: f64,
    pub after: f64,
    /// True if a lower numeric value represents an improvement (e.g., boot time, latency).
    pub lower_is_better: bool,
}

impl MetricDelta {
    pub fn delta(&self) -> f64 {
        self.after - self.before
    }

    pub fn improved(&self) -> bool {
        let diff = self.delta();
        if diff.abs() < 1e-6 {
            false
        } else if self.lower_is_better {
            diff < 0.0
        } else {
            diff > 0.0
        }
    }

    pub fn regressed(&self) -> bool {
        let diff = self.delta();
        if diff.abs() < 1e-6 {
            false
        } else if self.lower_is_better {
            diff > 0.0
        } else {
            diff < 0.0
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotDiff {
    pub baseline_captured_at: DateTime<Utc>,
    pub target_captured_at: DateTime<Utc>,
    pub overall_score_before: u8,
    pub overall_score_after: u8,
    pub domain_score_deltas: Vec<(Domain, Option<u8>, Option<u8>)>,
    pub resolved_findings: Vec<Finding>,
    pub new_findings: Vec<Finding>,
    pub persisting_findings: Vec<Finding>,
    pub metric_deltas: Vec<MetricDelta>,
}

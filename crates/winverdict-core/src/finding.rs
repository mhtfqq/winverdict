use crate::{Domain, EvidenceItem, Severity};
use serde::{Deserialize, Serialize};

/// A single evidence-backed diagnostic verdict produced by a rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable rule identifier (e.g., "BOOT-001", "MEM-002", "STOR-003").
    pub rule_id: String,
    pub domain: Domain,
    pub severity: Severity,
    pub title: String,
    /// Plain-English explanation of why this bottleneck matters.
    pub summary: String,
    /// Concrete measurements, processes, paths, or Event Log records proving the verdict.
    pub evidence: Vec<EvidenceItem>,
    /// Safe, actionable guidance without placebo tweaks.
    pub recommendation: String,
    /// Optional native Windows Settings deep-link (e.g., "ms-settings:startupapps").
    pub settings_deeplink: Option<String>,
    /// Exact points deducted from the owning domain score (0 for Info).
    pub score_impact: u8,
}

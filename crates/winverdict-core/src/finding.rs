use crate::i18n::{FindingKey, Locale, fill};
use crate::{Domain, EvidenceItem, Severity};
use serde::{Deserialize, Serialize};

/// A single evidence-backed diagnostic verdict produced by a rule.
///
/// `title`, `summary` and `recommendation` always hold the canonical English text. `variant` and
/// `params` allow the same verdict to be rendered in another language, and `variant` together with
/// `instance` identifies the same problem across snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable rule identifier (e.g., "BOOT-001", "MEM-002", "STOR-003").
    pub rule_id: String,
    /// Stable verdict key ([`FindingKey::as_str`]); empty in snapshots written before v1.1.
    #[serde(default)]
    pub variant: String,
    /// Language-invariant subject (volume, drive, adapter) for rules that report one finding per
    /// device.
    #[serde(default)]
    pub instance: Option<String>,
    /// Values for the `{0}`, `{1}`, ... placeholders of the localized texts.
    #[serde(default)]
    pub params: Vec<String>,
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

impl Finding {
    /// Builds a finding whose texts come from the translation catalog.
    pub fn new(
        key: FindingKey,
        domain: Domain,
        severity: Severity,
        score_impact: u8,
        params: Vec<String>,
        evidence: Vec<EvidenceItem>,
    ) -> Self {
        Self {
            rule_id: key.rule_id().to_string(),
            variant: key.as_str().to_string(),
            instance: None,
            domain,
            severity,
            title: fill(key.title(Locale::En), &params),
            summary: fill(key.summary(Locale::En), &params),
            evidence,
            recommendation: fill(key.recommendation(Locale::En), &params),
            settings_deeplink: None,
            score_impact,
            params,
        }
    }

    pub fn with_deeplink(mut self, uri: &str) -> Self {
        self.settings_deeplink = Some(uri.to_string());
        self
    }

    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }
}

//! Zero-dependency, type-safe localization.
//!
//! Every translatable string is a variant of [`Msg`] (UI chrome and report headers) or
//! [`FindingKey`] (rule verdicts). The declaring macros require an `en`, `id` and `th` text for
//! each variant, so a missing translation is a compile error rather than a runtime fallback.
//!
//! Persisted data stays language-invariant: snapshots store the canonical English text together
//! with a stable `variant` key and its parameters, and are only localized when displayed.

mod findings;
mod messages;

pub use findings::FindingKey;
pub use messages::Msg;

use crate::{
    Domain, EvidenceItem, Finding, MetricKind, PrivilegeLevel, ProbeStatus, Severity, VerdictBand,
    human_bytes,
};
use serde::{Deserialize, Serialize};
use std::fmt::Display;

/// Supported display languages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    #[default]
    En,
    Id,
    Th,
}

impl Locale {
    pub const ALL: [Locale; 3] = [Locale::En, Locale::Id, Locale::Th];

    /// ISO 639-1 language code, used for the `lang` attribute and the CLI flag.
    pub const fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Id => "id",
            Locale::Th => "th",
        }
    }

    /// Short label shown in the toolbar selector.
    pub const fn badge(self) -> &'static str {
        match self {
            Locale::En => "EN",
            Locale::Id => "ID",
            Locale::Th => "TH",
        }
    }

    /// Name of the language, written in that language.
    pub const fn native_name(self) -> &'static str {
        match self {
            Locale::En => "English",
            Locale::Id => "Bahasa Indonesia",
            Locale::Th => "ไทย",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|l| l.code().eq_ignore_ascii_case(code.trim()))
    }

    /// Static text of a message.
    pub const fn t(self, msg: Msg) -> &'static str {
        msg.text(self)
    }

    /// Text of a message with `{0}`, `{1}`, ... replaced by `args`.
    pub fn f(self, msg: Msg, args: &[&dyn Display]) -> String {
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        fill(msg.text(self), &args)
    }

    pub const fn domain_name(self, domain: Domain) -> &'static str {
        self.t(match domain {
            Domain::Boot => Msg::DomainBoot,
            Domain::Cpu => Msg::DomainCpu,
            Domain::Memory => Msg::DomainMemory,
            Domain::Process => Msg::DomainProcess,
            Domain::Storage => Msg::DomainStorage,
            Domain::Kernel => Msg::DomainKernel,
            Domain::Gpu => Msg::DomainGpu,
            Domain::Power => Msg::DomainPower,
            Domain::NetworkReliability => Msg::DomainNetwork,
        })
    }

    pub const fn domain_short(self, domain: Domain) -> &'static str {
        self.t(match domain {
            Domain::Boot => Msg::DomainShortBoot,
            Domain::Cpu => Msg::DomainShortCpu,
            Domain::Memory => Msg::DomainShortMemory,
            Domain::Process => Msg::DomainShortProcess,
            Domain::Storage => Msg::DomainShortStorage,
            Domain::Kernel => Msg::DomainShortKernel,
            Domain::Gpu => Msg::DomainShortGpu,
            Domain::Power => Msg::DomainShortPower,
            Domain::NetworkReliability => Msg::DomainShortNetwork,
        })
    }

    pub const fn severity(self, severity: Severity) -> &'static str {
        self.t(match severity {
            Severity::Info => Msg::SeverityInfo,
            Severity::Advisory => Msg::SeverityAdvisory,
            Severity::Warning => Msg::SeverityWarning,
            Severity::Critical => Msg::SeverityCritical,
        })
    }

    pub const fn band(self, band: VerdictBand) -> &'static str {
        self.t(match band {
            VerdictBand::Healthy => Msg::BandHealthy,
            VerdictBand::MinorBottlenecks => Msg::BandMinor,
            VerdictBand::Degraded => Msg::BandDegraded,
            VerdictBand::CriticalBottlenecks => Msg::BandCritical,
        })
    }

    pub const fn probe_status(self, status: ProbeStatus) -> &'static str {
        self.t(match status {
            ProbeStatus::Ok => Msg::StatusOk,
            ProbeStatus::Partial => Msg::StatusPartial,
            ProbeStatus::RequiresElevation => Msg::StatusNeedsAdmin,
            ProbeStatus::Unsupported => Msg::StatusUnsupported,
            ProbeStatus::Failed => Msg::StatusFailed,
        })
    }

    pub const fn privilege(self, privilege: PrivilegeLevel) -> &'static str {
        self.t(match privilege {
            PrivilegeLevel::Standard => Msg::PrivilegeStandard,
            PrivilegeLevel::Elevated => Msg::PrivilegeAdmin,
        })
    }

    pub const fn metric(self, kind: MetricKind) -> &'static str {
        self.t(match kind {
            MetricKind::BootDuration => Msg::MetricBootDuration,
            MetricKind::EnabledStartupItems => Msg::MetricStartupItems,
            MetricKind::CommitCharge => Msg::MetricCommitCharge,
            MetricKind::HardPageFaults => Msg::MetricHardFaults,
            MetricKind::ReclaimableStorage => Msg::MetricReclaimable,
            MetricKind::KernelLatency => Msg::MetricKernelLatency,
            MetricKind::TimerResolution => Msg::MetricTimerResolution,
            MetricKind::BatteryHealth => Msg::MetricBatteryHealth,
        })
    }

    /// Localized title. Findings loaded from pre-1.1 snapshots have no variant key and keep the
    /// English text they were stored with.
    pub fn finding_title(self, finding: &Finding) -> String {
        self.finding_part(finding, FindingKey::title, &finding.title)
    }

    pub fn finding_summary(self, finding: &Finding) -> String {
        self.finding_part(finding, FindingKey::summary, &finding.summary)
    }

    pub fn finding_recommendation(self, finding: &Finding) -> String {
        self.finding_part(finding, FindingKey::recommendation, &finding.recommendation)
    }

    fn finding_part(
        self,
        finding: &Finding,
        part: fn(FindingKey, Locale) -> &'static str,
        stored: &str,
    ) -> String {
        if self == Locale::En {
            return stored.to_string();
        }
        match FindingKey::from_key(&finding.variant) {
            Some(key) => fill(part(key, self), &finding.params),
            None => stored.to_string(),
        }
    }

    /// One-line evidence text. Counter names, paths and event channels keep the exact names used
    /// by PerfMon and Event Viewer so they can be looked up; only connecting words are localized.
    pub fn evidence_line(self, item: &EvidenceItem) -> String {
        match item {
            EvidenceItem::Metric {
                label,
                value,
                unit,
                threshold: Some(limit),
            } => {
                let number = if value.fract().abs() < 0.005 {
                    format!("{value:.0}")
                } else {
                    format!("{value:.2}")
                };
                format!(
                    "{label}: {number} {unit} ({}: {limit})",
                    self.t(Msg::EvidenceThreshold)
                )
            }
            EvidenceItem::Path {
                location,
                size_bytes: Some(size),
                detail,
            } => format!("{location} [{}] — {detail}", human_bytes(*size)),
            other => other.summary_line(),
        }
    }

    /// Localizes the category of a reclaimable bucket, which snapshots store in English.
    pub fn bucket_name(self, category: &str) -> &str {
        Msg::BUCKETS
            .iter()
            .find(|m| m.text(Locale::En) == category)
            .map_or(category, |m| m.text(self))
    }

    /// Localizes a probe note. Notes are stored as canonical English sentences joined by spaces.
    pub fn probe_note(self, note: &str) -> String {
        if self == Locale::En {
            return note.to_string();
        }
        let mut out = note.to_string();
        for msg in Msg::PROBE_NOTES {
            out = out.replace(msg.text(Locale::En), msg.text(self));
        }
        out
    }
}

/// Replaces `{0}`, `{1}`, ... in a template. Arguments are never re-scanned for placeholders.
pub fn fill(template: &str, args: &[String]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let tail = &rest[open + 1..];
        let index = tail
            .find('}')
            .and_then(|close| Some((close, tail[..close].parse::<usize>().ok()?)));
        match index {
            Some((close, i)) => {
                if let Some(arg) = args.get(i) {
                    out.push_str(arg);
                }
                rest = &tail[close + 1..];
            }
            None => {
                out.push('{');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn placeholders(text: &str) -> BTreeSet<usize> {
        (0..10)
            .filter(|i| text.contains(&format!("{{{i}}}")))
            .collect()
    }

    fn has_thai(text: &str) -> bool {
        text.chars().any(|c| ('\u{0E00}'..='\u{0E7F}').contains(&c))
    }

    #[test]
    fn every_message_is_translated_with_matching_placeholders() {
        for &msg in Msg::ALL {
            let en = msg.text(Locale::En);
            for locale in Locale::ALL {
                let text = msg.text(locale);
                assert!(!text.trim().is_empty(), "{msg:?} is empty in {locale:?}");
                assert_eq!(
                    placeholders(en),
                    placeholders(text),
                    "{msg:?} placeholders differ in {locale:?}"
                );
            }
        }
    }

    #[test]
    fn every_finding_is_translated_with_matching_placeholders() {
        for &key in FindingKey::ALL {
            for part in [
                FindingKey::title,
                FindingKey::summary,
                FindingKey::recommendation,
            ] {
                let en = part(key, Locale::En);
                for locale in Locale::ALL {
                    let text = part(key, locale);
                    assert!(!text.trim().is_empty(), "{key:?} is empty in {locale:?}");
                    assert_eq!(placeholders(en), placeholders(text), "{key:?} {locale:?}");
                }
                assert_ne!(en, part(key, Locale::Id), "{key:?} untranslated in id");
                assert!(
                    has_thai(part(key, Locale::Th)),
                    "{key:?} untranslated in th"
                );
            }
        }
    }

    #[test]
    fn finding_keys_are_unique_and_round_trip() {
        let keys: BTreeSet<&str> = FindingKey::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(keys.len(), FindingKey::ALL.len());
        for &key in FindingKey::ALL {
            assert_eq!(FindingKey::from_key(key.as_str()), Some(key));
            assert!(key.as_str().starts_with(key.rule_id()));
        }
    }

    #[test]
    fn fill_handles_arguments_containing_braces() {
        let args = vec!["{1}".to_string(), "x".to_string()];
        assert_eq!(fill("a {0} b {1} {z} {", &args), "a {1} b x {z} {");
        assert_eq!(fill("{5}!", &args), "!");
    }

    #[test]
    fn locale_codes_round_trip() {
        for locale in Locale::ALL {
            assert_eq!(Locale::from_code(locale.code()), Some(locale));
        }
        assert_eq!(Locale::from_code("fr"), None);
    }

    #[test]
    fn probe_notes_are_localized_even_when_joined() {
        let joined = format!(
            "{} {}",
            Msg::PROBE_NOTES[0].text(Locale::En),
            Msg::PROBE_NOTES[1].text(Locale::En)
        );
        let th = Locale::Th.probe_note(&joined);
        assert!(th.contains(Msg::PROBE_NOTES[0].text(Locale::Th)));
        assert!(th.contains(Msg::PROBE_NOTES[1].text(Locale::Th)));
        assert_eq!(Locale::En.probe_note(&joined), joined);
    }
}

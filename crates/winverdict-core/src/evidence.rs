use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Strongly typed evidence backing every diagnostic verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceItem {
    Metric {
        label: String,
        value: f64,
        unit: String,
        threshold: Option<String>,
    },
    Process {
        pid: u32,
        name: String,
        path: Option<String>,
        detail: String,
    },
    Path {
        location: String,
        size_bytes: Option<u64>,
        detail: String,
    },
    EventLog {
        channel: String,
        event_id: u32,
        provider: String,
        occurrences: u32,
        latest_timestamp: Option<DateTime<Utc>>,
        detail: String,
    },
    KeyValue {
        key: String,
        value: String,
    },
}

impl EvidenceItem {
    pub fn metric(
        label: impl Into<String>,
        value: f64,
        unit: impl Into<String>,
        threshold: Option<impl Into<String>>,
    ) -> Self {
        Self::Metric {
            label: label.into(),
            value,
            unit: unit.into(),
            threshold: threshold.map(Into::into),
        }
    }

    pub fn process(
        pid: u32,
        name: impl Into<String>,
        path: Option<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self::Process {
            pid,
            name: name.into(),
            path,
            detail: detail.into(),
        }
    }

    pub fn path(
        location: impl Into<String>,
        size_bytes: Option<u64>,
        detail: impl Into<String>,
    ) -> Self {
        Self::Path {
            location: location.into(),
            size_bytes,
            detail: detail.into(),
        }
    }

    pub fn event_log(
        channel: impl Into<String>,
        event_id: u32,
        provider: impl Into<String>,
        occurrences: u32,
        latest_timestamp: Option<DateTime<Utc>>,
        detail: impl Into<String>,
    ) -> Self {
        Self::EventLog {
            channel: channel.into(),
            event_id,
            provider: provider.into(),
            occurrences,
            latest_timestamp,
            detail: detail.into(),
        }
    }

    pub fn kv(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self::KeyValue {
            key: key.into(),
            value: value.into(),
        }
    }

    /// Formats a concise one-line human-readable summary of this evidence item.
    pub fn summary_line(&self) -> String {
        match self {
            EvidenceItem::Metric {
                label,
                value,
                unit,
                threshold,
            } => {
                let val_str = if (value.fract()).abs() < 0.005 {
                    format!("{value:.0}")
                } else {
                    format!("{value:.2}")
                };
                match threshold {
                    Some(t) => format!("{label}: {val_str} {unit} (threshold: {t})"),
                    None => format!("{label}: {val_str} {unit}"),
                }
            }
            EvidenceItem::Process {
                pid, name, detail, ..
            } => format!("{name} (PID {pid}) — {detail}"),
            EvidenceItem::Path {
                location,
                size_bytes,
                detail,
            } => match size_bytes {
                Some(sz) => format!("{location} [{}] — {detail}", human_bytes(*sz)),
                None => format!("{location} — {detail}"),
            },
            EvidenceItem::EventLog {
                channel,
                event_id,
                occurrences,
                detail,
                ..
            } => format!("{channel} Event {event_id} (x{occurrences}) — {detail}"),
            EvidenceItem::KeyValue { key, value } => format!("{key}: {value}"),
        }
    }
}

/// Formats a byte count using IEC-style readable units (B, KB, MB, GB, TB).
pub fn human_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;

    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats milliseconds cleanly as `ms` or `s`.
pub fn human_duration_ms(ms: u64) -> String {
    if ms >= 1000 {
        format!("{:.2} s", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

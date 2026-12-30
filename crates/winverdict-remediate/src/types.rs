use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// Strictly non-destructive or transparently safe user-level hygiene/config.
    Safe,
}

impl RiskTier {
    pub const fn label(self) -> &'static str {
        match self {
            RiskTier::Safe => "Safe",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SafeActionKind {
    CleanCacheBucket {
        category: String,
        path: String,
    },
    EmptyRecycleBin,
    ToggleUserStartup {
        name: String,
        enable: bool,
    },
    ConfigureWslConfig {
        memory_gb: u32,
        auto_reclaim: String,
    },
}

/// Mandatory dry-run preview shown to the user before any remediation runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunPreview {
    pub action: SafeActionKind,
    pub risk_tier: RiskTier,
    pub reversible: bool,
    pub title: String,
    pub summary: String,
    pub affected_items: Vec<String>,
    pub estimated_reclaim_bytes: Option<u64>,
    pub warnings: Vec<String>,
}

/// Exact inverse data stored in the Undo Journal for lossless rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RollbackPayload {
    UserStartupApproved {
        name: String,
        previous_bytes: Option<Vec<u8>>,
    },
    WslConfigFile {
        path: String,
        previous_content: Option<String>,
    },
    NonReversibleCacheCleanup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub title: String,
    pub detail: String,
    pub reversible: bool,
    pub rolled_back: bool,
    pub rolled_back_at: Option<DateTime<Utc>>,
    pub rollback_payload: RollbackPayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutcome {
    pub summary: String,
    pub bytes_reclaimed: u64,
    pub items_affected: u64,
    pub items_skipped: u64,
    pub journal_entry: JournalEntry,
}

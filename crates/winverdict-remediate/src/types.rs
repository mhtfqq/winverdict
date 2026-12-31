use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use winverdict_core::space::FileStamp;
use winverdict_core::{Locale, Msg, human_bytes};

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

/// Failure that can be shown in every display language. `Display` renders English.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationError {
    msg: Msg,
    detail: String,
}

impl RemediationError {
    pub(crate) fn new(msg: Msg) -> Self {
        Self::with(msg, "")
    }

    pub(crate) fn with(msg: Msg, detail: impl fmt::Display) -> Self {
        Self {
            msg,
            detail: detail.to_string(),
        }
    }

    pub fn message(&self) -> Msg {
        self.msg
    }

    pub fn text(&self, locale: Locale) -> String {
        locale.f(self.msg, &[&self.detail])
    }
}

impl fmt::Display for RemediationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Locale::En))
    }
}

impl std::error::Error for RemediationError {}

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
    /// Moves files the user selected to the Recycle Bin.
    RecycleFiles {
        files: Vec<FileStamp>,
        /// Complete groups of identical files that `files` belong to. Not journaled.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        duplicates: Vec<Vec<FileStamp>>,
    },
}

impl SafeActionKind {
    pub fn title(&self, locale: Locale) -> String {
        match self {
            Self::CleanCacheBucket { category, .. } => {
                locale.f(Msg::FixCleanTitle, &[&locale.bucket_name(category)])
            }
            Self::EmptyRecycleBin => locale.t(Msg::FixRecycleTitle).to_string(),
            Self::ToggleUserStartup { name, enable: true } => {
                locale.f(Msg::FixStartupEnableTitle, &[name])
            }
            Self::ToggleUserStartup { name, .. } => locale.f(Msg::FixStartupDisableTitle, &[name]),
            Self::ConfigureWslConfig {
                memory_gb,
                auto_reclaim,
            } => locale.f(Msg::FixWslTitle, &[memory_gb, auto_reclaim]),
            Self::RecycleFiles { files, .. } => locale.f(Msg::FixFilesTitle, &[&files.len()]),
        }
    }

    pub const fn is_reversible(&self) -> bool {
        matches!(
            self,
            Self::ToggleUserStartup { .. }
                | Self::ConfigureWslConfig { .. }
                | Self::RecycleFiles { .. }
        )
    }

    fn done_text(&self, stats: ActionStats, locale: Locale) -> String {
        let size = human_bytes(stats.bytes);
        match self {
            Self::CleanCacheBucket { .. } => {
                locale.f(Msg::FixCleanDone, &[&stats.items, &size, &stats.skipped])
            }
            Self::EmptyRecycleBin => locale.f(Msg::FixRecycleDone, &[&size, &stats.items]),
            Self::ToggleUserStartup { .. } => locale.t(Msg::FixStartupDone).to_string(),
            Self::ConfigureWslConfig { .. } => locale.t(Msg::FixWslDone).to_string(),
            Self::RecycleFiles { .. } => {
                locale.f(Msg::FixFilesDone, &[&stats.items, &size, &stats.skipped])
            }
        }
    }
}

/// Number of files or items an action touches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionStats {
    pub items: u64,
    pub skipped: u64,
    pub bytes: u64,
}

/// Mandatory dry-run preview shown to the user before any remediation runs.
///
/// Only this crate can construct one, so nothing can be executed that was not previewed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DryRunPreview {
    pub action: SafeActionKind,
    pub risk_tier: RiskTier,
    pub reversible: bool,
    /// Folder, file or registry value the action changes.
    pub target: String,
    /// Exact files, registry values or file content involved. Never translated.
    pub affected_items: Vec<String>,
    pub stats: ActionStats,
}

impl DryRunPreview {
    pub(crate) fn new(action: SafeActionKind, target: String, affected_items: Vec<String>) -> Self {
        Self {
            reversible: action.is_reversible(),
            action,
            risk_tier: RiskTier::Safe,
            target,
            affected_items,
            stats: ActionStats::default(),
        }
    }

    pub fn title(&self, locale: Locale) -> String {
        self.action.title(locale)
    }

    pub fn summary(&self, locale: Locale) -> String {
        let ActionStats { items, bytes, .. } = self.stats;
        let size = human_bytes(bytes);
        match &self.action {
            SafeActionKind::CleanCacheBucket { .. } => {
                locale.f(Msg::FixCleanSummary, &[&items, &size, &self.target])
            }
            SafeActionKind::EmptyRecycleBin => locale.f(Msg::FixRecycleSummary, &[&size, &items]),
            SafeActionKind::ToggleUserStartup { name, .. } => {
                locale.f(Msg::FixStartupSummary, &[name])
            }
            SafeActionKind::ConfigureWslConfig { .. } => {
                locale.f(Msg::FixWslSummary, &[&self.target])
            }
            SafeActionKind::RecycleFiles { .. } => locale.f(Msg::FixFilesSummary, &[&items, &size]),
        }
    }

    pub fn warnings(&self, locale: Locale) -> Vec<String> {
        match &self.action {
            SafeActionKind::CleanCacheBucket { .. } => {
                let mut out = vec![locale.t(Msg::FixCleanWarning).to_string()];
                if self.stats.skipped > 0 {
                    out.push(locale.f(Msg::FixCleanRecentKept, &[&self.stats.skipped]));
                }
                out
            }
            SafeActionKind::EmptyRecycleBin => vec![locale.t(Msg::FixRecycleWarning).to_string()],
            SafeActionKind::ToggleUserStartup { .. } => Vec::new(),
            SafeActionKind::ConfigureWslConfig { .. } => {
                vec![locale.t(Msg::FixWslWarning).to_string()]
            }
            SafeActionKind::RecycleFiles { .. } => {
                let mut out = vec![locale.t(Msg::FixFilesWarning).to_string()];
                if self.stats.skipped > 0 {
                    out.push(locale.f(Msg::FixFilesSkipped, &[&self.stats.skipped]));
                }
                out
            }
        }
    }
}

/// A file and the place it has in the Recycle Bin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecycledFile {
    pub file: FileStamp,
    pub recycled_path: String,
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
    RecycledFiles {
        files: Vec<RecycledFile>,
    },
    NonReversibleCacheCleanup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    /// English title and detail, kept readable for anyone opening the JSON file.
    pub title: String,
    pub detail: String,
    pub reversible: bool,
    pub rolled_back: bool,
    pub rolled_back_at: Option<DateTime<Utc>>,
    pub rollback_payload: RollbackPayload,
    /// Absent in journals written before 1.1.
    #[serde(default)]
    pub action: Option<SafeActionKind>,
    #[serde(default)]
    pub stats: ActionStats,
}

impl JournalEntry {
    pub(crate) fn new(
        action: SafeActionKind,
        stats: ActionStats,
        payload: RollbackPayload,
    ) -> Self {
        Self {
            id: crate::journal::new_entry_id(),
            timestamp: Utc::now(),
            title: action.title(Locale::En),
            detail: action.done_text(stats, Locale::En),
            reversible: action.is_reversible(),
            rolled_back: false,
            rolled_back_at: None,
            rollback_payload: payload,
            action: Some(action),
            stats,
        }
    }

    pub fn localized_title(&self, locale: Locale) -> String {
        match &self.action {
            Some(action) => action.title(locale),
            None => self.title.clone(),
        }
    }

    pub fn localized_detail(&self, locale: Locale) -> String {
        match &self.action {
            Some(action) => action.done_text(self.stats, locale),
            None => self.detail.clone(),
        }
    }
}

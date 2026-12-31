mod anonymize;
pub mod diff;
pub mod export;
pub mod history;
pub mod rules;
pub mod scoring;

pub use diff::compare_reports;
pub use export::{ExportOptions, export_html, export_json, export_markdown, summary_markdown};
pub use history::{HistoryEntry, HistoryStore};
pub use scoring::evaluate_snapshot;

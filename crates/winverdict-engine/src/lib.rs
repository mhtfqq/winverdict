pub mod diff;
pub mod export;
pub mod rules;
pub mod scoring;

pub use diff::compare_reports;
pub use export::{ExportOptions, export_html, export_json, export_markdown};
pub use scoring::evaluate_snapshot;

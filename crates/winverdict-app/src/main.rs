mod icon;
mod state;
mod theme;
mod views;

use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use winverdict_collectors::{collect_snapshot, is_elevated};
use winverdict_core::{AuditReport, CollectionContext, ScanProgressEvent};
use winverdict_engine::{
    ExportOptions, compare_reports, evaluate_snapshot, export_html, export_json, export_markdown,
};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// WinVerdict — Evidence-based Windows 11 performance auditor and bottleneck doctor.
#[derive(Parser, Debug)]
#[command(name = "winverdict", version = APP_VERSION, about)]
struct CliArgs {
    /// Run a headless read-only system audit without opening the desktop GUI.
    #[arg(long)]
    scan: bool,

    /// Use faster sampling (1.5s profiler window, skips slower dev-cache walks).
    #[arg(long)]
    quick: bool,

    /// Redact Windows username and computer name in exported reports.
    #[arg(long)]
    anonymize: bool,

    /// Export audit report as JSON to the specified file path.
    #[arg(long)]
    export_json: Option<PathBuf>,

    /// Export audit report as Markdown to the specified file path.
    #[arg(long)]
    export_md: Option<PathBuf>,

    /// Export audit report as self-contained HTML to the specified file path.
    #[arg(long)]
    export_html: Option<PathBuf>,

    /// Compare two previously exported JSON audit reports: --compare <BEFORE> <AFTER>.
    #[arg(long, num_args = 2, value_names = ["BEFORE", "AFTER"])]
    compare: Option<Vec<PathBuf>>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let args = CliArgs::parse();

    if let Some(paths) = args.compare {
        return run_headless_compare(&paths[0], &paths[1]);
    }

    if args.scan
        || args.export_json.is_some()
        || args.export_md.is_some()
        || args.export_html.is_some()
    {
        return run_headless_scan(&args);
    }

    // Launch native egui/eframe Desktop GUI
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!(
                "WinVerdict v{APP_VERSION} — Windows 11 Performance Auditor"
            ))
            .with_icon(Arc::new(icon::build_app_icon()))
            .with_inner_size([1240.0, 800.0])
            .with_min_inner_size([960.0, 620.0]),
        ..Default::default()
    };

    eframe::run_native(
        "WinVerdict",
        native_options,
        Box::new(|cc| Ok(Box::new(state::WinVerdictApp::new(cc)))),
    )?;

    Ok(())
}

fn run_headless_scan(args: &CliArgs) -> Result<(), Box<dyn std::error::Error>> {
    let elevated = is_elevated();
    let ctx = CollectionContext::new(elevated, args.quick);
    println!(
        "WinVerdict v{APP_VERSION} — Starting {} read-only audit ({} mode)...",
        if args.quick { "quick" } else { "full" },
        if elevated {
            "Administrator"
        } else {
            "Standard User"
        }
    );

    let snapshot = collect_snapshot(&ctx, |ev| {
        if let ScanProgressEvent::DomainFinished {
            domain,
            step_index,
            total_steps,
            duration_ms,
        } = ev
        {
            println!(
                "  [{step_index}/{total_steps}] {} ({duration_ms} ms)",
                domain.display_name()
            );
        }
    })
    .ok_or("Audit scan was cancelled.")?;

    let report = evaluate_snapshot(snapshot, APP_VERSION);
    println!(
        "\nOverall Verdict: {}/100 ({}) — {} finding(s)",
        report.overall_score,
        report.verdict_band.label(),
        report.findings.len()
    );
    for ds in &report.domain_scores {
        if let Some(sc) = ds.score {
            println!(
                "  - {:36} {sc:>3}/100 ({})",
                ds.domain.display_name(),
                ds.status.label()
            );
        }
    }
    if !report.findings.is_empty() {
        println!("\nTop Findings:");
        for f in report.findings.iter().take(10) {
            println!(
                "  [{}] {} — {}",
                f.severity.label().to_uppercase(),
                f.rule_id,
                f.title
            );
        }
    }

    let opts = ExportOptions {
        anonymize: args.anonymize,
    };
    if let Some(path) = &args.export_json {
        let content = export_json(&report, opts)?;
        std::fs::write(path, content)?;
        println!("Exported JSON report to {}", path.display());
    }
    if let Some(path) = &args.export_md {
        let content = export_markdown(&report, opts);
        std::fs::write(path, content)?;
        println!("Exported Markdown report to {}", path.display());
    }
    if let Some(path) = &args.export_html {
        let content = export_html(&report, opts);
        std::fs::write(path, content)?;
        println!("Exported HTML report to {}", path.display());
    }

    Ok(())
}

fn run_headless_compare(
    before_path: &PathBuf,
    after_path: &PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    let before: AuditReport = serde_json::from_str(&std::fs::read_to_string(before_path)?)?;
    let after: AuditReport = serde_json::from_str(&std::fs::read_to_string(after_path)?)?;
    let diff = compare_reports(&before, &after);

    println!(
        "WinVerdict Snapshot Comparison: {}/100 -> {}/100 (delta: {:+})",
        diff.overall_score_before,
        diff.overall_score_after,
        diff.overall_score_after as i16 - diff.overall_score_before as i16
    );
    println!(
        "Findings: {} resolved, {} new, {} persisting",
        diff.resolved_findings.len(),
        diff.new_findings.len(),
        diff.persisting_findings.len()
    );
    for m in &diff.metric_deltas {
        println!(
            "  - {:24} {:.2} {} -> {:.2} {} ({:+.2} {})",
            m.label,
            m.before,
            m.unit,
            m.after,
            m.unit,
            m.delta(),
            m.unit
        );
    }

    Ok(())
}

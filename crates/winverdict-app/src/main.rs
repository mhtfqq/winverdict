#![forbid(unsafe_code)]

mod alerts;
mod fixes;
mod fonts;
mod icon;
mod settings;
mod state;
mod storage;
mod theme;
#[cfg(test)]
mod ui_tests;
mod views;

use clap::Parser;
use eframe::egui_wgpu;
use settings::Settings;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use winverdict_collectors::{collect_snapshot, is_elevated, release_own_console};
use winverdict_core::{CollectionContext, Locale, ScanProgressEvent};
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

    /// Redact user name, computer name and account IDs in exported reports.
    #[arg(long)]
    anonymize: bool,

    /// Language of exported Markdown and HTML reports: en, id or th. JSON is language-neutral.
    #[arg(long, value_name = "LANG", default_value = "en", value_parser = parse_locale)]
    lang: Locale,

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

fn parse_locale(code: &str) -> Result<Locale, String> {
    Locale::from_code(code).ok_or_else(|| "expected en, id or th".to_string())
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

    release_own_console();
    let settings_path = Settings::default_path();
    let language = settings_path
        .as_deref()
        .map(Settings::load)
        .unwrap_or_default()
        .language;
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(state::window_title(language))
            .with_icon(Arc::new(icon::build_app_icon()))
            .with_inner_size([1240.0, 800.0])
            // Fits a 1366x768 laptop at 125% scaling with the taskbar visible.
            .with_min_inner_size([900.0, 520.0]),
        wgpu_options: graphics_options(),
        ..Default::default()
    };

    eframe::run_native(
        "WinVerdict",
        native_options,
        Box::new(|cc| Ok(Box::new(state::WinVerdictApp::new(cc, settings_path)))),
    )?;

    Ok(())
}

/// Graphics settings for a small utility window: the integrated GPU and small memory blocks.
/// The defaults wake up the discrete GPU and reserve several hundred megabytes in advance.
fn graphics_options() -> eframe::WgpuConfiguration {
    let mut setup = egui_wgpu::WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backends = wgpu::Backends::DX12 | wgpu::Backends::GL;
    setup.power_preference = wgpu::PowerPreference::LowPower;
    let default_descriptor = setup.device_descriptor.clone();
    setup.device_descriptor = Arc::new(move |adapter| wgpu::DeviceDescriptor {
        memory_hints: wgpu::MemoryHints::MemoryUsage,
        ..default_descriptor(adapter)
    });
    eframe::WgpuConfiguration {
        wgpu_setup: egui_wgpu::WgpuSetup::CreateNew(setup),
        ..Default::default()
    }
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
        locale: args.lang,
    };
    if let Some(path) = &args.export_json {
        let content = export_json(&report, opts)?;
        std::fs::write(path, content)?;
        println!("Exported JSON report to {}", path.display());
    }
    if let Some(path) = &args.export_md {
        let content = export_markdown(&report, opts)?;
        std::fs::write(path, content)?;
        println!("Exported Markdown report to {}", path.display());
    }
    if let Some(path) = &args.export_html {
        let content = export_html(&report, opts)?;
        std::fs::write(path, content)?;
        println!("Exported HTML report to {}", path.display());
    }

    Ok(())
}

fn run_headless_compare(
    before_path: &Path,
    after_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let before = views::compare::load_report(before_path)?;
    let after = views::compare::load_report(after_path)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_accepts_only_supported_languages() {
        let parse = |args: &[&str]| CliArgs::try_parse_from([&["winverdict"], args].concat());
        assert_eq!(parse(&[]).unwrap().lang, Locale::En);
        assert_eq!(parse(&["--lang", "TH"]).unwrap().lang, Locale::Th);
        assert!(parse(&["--lang", "fr"]).is_err());
    }
}

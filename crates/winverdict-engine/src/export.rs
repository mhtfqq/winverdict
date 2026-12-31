use crate::anonymize::anonymized;
use std::borrow::Cow;
use std::fmt::Write;
use winverdict_core::{AuditReport, Locale, Msg, PrivilegeLevel, Severity, human_bytes};

type ExportResult = Result<String, serde_json::Error>;

#[derive(Debug, Clone, Copy, Default)]
pub struct ExportOptions {
    /// Removes user name, computer name, profile folder names and account SIDs so that the report
    /// can be shared publicly.
    pub anonymize: bool,
    /// Language of Markdown and HTML reports. JSON is always language-invariant.
    pub locale: Locale,
}

/// Redacts the data before rendering, so every format is covered by the same code.
fn prepare(
    report: &AuditReport,
    anonymize: bool,
) -> Result<Cow<'_, AuditReport>, serde_json::Error> {
    if anonymize {
        anonymized(report).map(Cow::Owned)
    } else {
        Ok(Cow::Borrowed(report))
    }
}

pub fn export_json(report: &AuditReport, opts: ExportOptions) -> ExportResult {
    serde_json::to_string_pretty(prepare(report, opts.anonymize)?.as_ref())
}

/// Escapes Markdown syntax outside of `code spans`. Unescaped, `<USER>` would be swallowed as an
/// HTML tag and a pipe would break the table layout.
fn md(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut in_code = false;
    for c in text.chars() {
        match c {
            '`' => in_code = !in_code,
            '\\' | '<' | '*' | '_' | '[' if !in_code => out.push('\\'),
            '|' => out.push('\\'),
            '\r' | '\n' => {
                out.push(' ');
                continue;
            }
            _ => {}
        }
        out.push(c);
    }
    out
}

/// Wraps literal text in a code span with a fence longer than any backtick run inside.
fn md_code(text: &str) -> String {
    let longest = text
        .split(|c| c != '`')
        .map(str::len)
        .max()
        .unwrap_or_default();
    let fence = "`".repeat(longest + 1);
    let pad = if longest > 0 { " " } else { "" };
    let text = text.replace(['\r', '\n'], " ");
    format!("{fence}{pad}{text}{pad}{fence}")
}

const fn privilege(report: &AuditReport) -> PrivilegeLevel {
    if report.elevated {
        PrivilegeLevel::Elevated
    } else {
        PrivilegeLevel::Standard
    }
}

fn score_text(score: Option<u8>) -> String {
    score.map_or_else(|| "—".to_string(), |s| format!("{s}/100"))
}

pub fn export_markdown(report: &AuditReport, opts: ExportOptions) -> ExportResult {
    let report = prepare(report, opts.anonymize)?;
    let report = report.as_ref();
    let l = opts.locale;
    let system = &report.snapshot.system;
    let mut out = format!("# {}\n\n", l.t(Msg::ReportTitle));
    let mut facts = |label: Msg, value: String| {
        let _ = writeln!(out, "- **{}:** {value}", l.t(label));
    };
    facts(
        Msg::ReportOverall,
        format!(
            "`{}/100` (**{}**)",
            report.overall_score,
            l.band(report.verdict_band)
        ),
    );
    facts(
        Msg::ReportCapturedAt,
        format!("`{}`", report.captured_at.format("%Y-%m-%d %H:%M:%S")),
    );
    facts(
        Msg::ReportPrivilege,
        l.privilege(privilege(report)).to_string(),
    );
    facts(
        Msg::ReportOs,
        md(&format!(
            "{} ({}, {})",
            system.os_name, system.os_build, system.architecture
        )),
    );
    facts(Msg::ReportHost, md_code(&system.computer_name));

    let _ = write!(
        out,
        "\n## {}\n\n| {} | {} | {} | {} |\n| :--- | :--- | ---: | :--- |\n",
        l.t(Msg::ReportDomainScores),
        l.t(Msg::ReportColDomain),
        l.t(Msg::ReportColStatus),
        l.t(Msg::ReportColScore),
        l.t(Msg::ReportColNotes),
    );
    for ds in &report.domain_scores {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            md(l.domain_name(ds.domain)),
            l.probe_status(ds.status),
            score_text(ds.score),
            md(&l.probe_note(ds.note.as_deref().unwrap_or("")))
        );
    }

    let _ = write!(out, "\n## {}\n\n", l.t(Msg::ReportVerdicts));
    if report.findings.is_empty() {
        let _ = writeln!(out, "{}", l.t(Msg::ReportNoFindings));
    }
    for f in &report.findings {
        let _ = write!(
            out,
            "### [{}] `{}` — {}\n\n**{}:** {}\n\n{}\n\n",
            l.severity(f.severity).to_uppercase(),
            f.rule_id,
            md(&l.finding_title(f)),
            l.t(Msg::ReportColDomain),
            md(l.domain_name(f.domain)),
            md(&l.finding_summary(f)),
        );
        if !f.evidence.is_empty() {
            let _ = writeln!(out, "**{}:**\n", l.t(Msg::ReportEvidence));
            for item in &f.evidence {
                let _ = writeln!(out, "- {}", md_code(&l.evidence_line(item)));
            }
            out.push('\n');
        }
        let _ = write!(
            out,
            "**{}:** {}\n\n",
            l.t(Msg::ReportRecommendation),
            md(&l.finding_recommendation(f))
        );
    }
    Ok(out)
}

fn html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const STYLE: &str = "\
body{font-family:'Segoe UI','Leelawadee UI',Tahoma,system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px;line-height:1.5}\
.wrap{max-width:980px;margin:0 auto}h1,h2,h3{color:#f8fafc}\
.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px}\
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:700}\
.critical{background:#7f1d1d;color:#fecaca}.warning{background:#78350f;color:#fde68a}\
.advisory{background:#164e63;color:#a5f3fc}.info{background:#334155;color:#cbd5e1}\
table{width:100%;border-collapse:collapse;margin-top:8px}th,td{padding:8px;border-bottom:1px solid #334155;text-align:left}\
code{font-family:Consolas,monospace;background:#0f172a;padding:2px 5px;border-radius:4px;overflow-wrap:anywhere}\
@media print{body{background:#fff;color:#111}h1,h2,h3{color:#111}.card,code{background:#fff;border-color:#bbb}}";

pub fn export_html(report: &AuditReport, opts: ExportOptions) -> ExportResult {
    let report = prepare(report, opts.anonymize)?;
    let report = report.as_ref();
    let l = opts.locale;
    let t = |msg| html(l.t(msg));
    let system = &report.snapshot.system;
    let title = t(Msg::ReportTitle);
    let mut out = format!(
        "<!DOCTYPE html><html lang=\"{}\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{title}</title><style>{STYLE}</style></head><body><div class=\"wrap\">\
         <h1>{title}</h1><div class=\"card\">",
        l.code()
    );
    let facts = [
        (
            Msg::ReportOverall,
            format!(
                "{}/100 ({})",
                report.overall_score,
                l.band(report.verdict_band)
            ),
        ),
        (
            Msg::ReportCapturedAt,
            report.captured_at.format("%Y-%m-%d %H:%M:%S").to_string(),
        ),
        (
            Msg::ReportPrivilege,
            l.privilege(privilege(report)).to_string(),
        ),
        (
            Msg::ReportOs,
            format!("{} ({})", system.os_name, system.os_build),
        ),
        (Msg::ReportHost, system.computer_name.clone()),
    ];
    for (label, value) in facts {
        let _ = write!(
            out,
            "<div><strong>{}:</strong> {}</div>",
            t(label),
            html(&value)
        );
    }

    let _ = write!(
        out,
        "</div><div class=\"card\"><h2>{}</h2><table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        t(Msg::ReportDomainScores),
        t(Msg::ReportColDomain),
        t(Msg::ReportColStatus),
        t(Msg::ReportColScore),
        t(Msg::ReportColNotes),
    );
    for ds in &report.domain_scores {
        let _ = write!(
            out,
            "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            html(l.domain_name(ds.domain)),
            html(l.probe_status(ds.status)),
            score_text(ds.score),
            html(&l.probe_note(ds.note.as_deref().unwrap_or("")))
        );
    }
    let _ = write!(
        out,
        "</tbody></table></div><h2>{}</h2>",
        t(Msg::ReportVerdicts)
    );

    if report.findings.is_empty() {
        let _ = write!(
            out,
            "<div class=\"card\">{}</div>",
            t(Msg::ReportNoFindings)
        );
    }
    for f in &report.findings {
        let _ = write!(
            out,
            "<div class=\"card\"><span class=\"badge {}\">{}</span> <code>{}</code> <strong>{}</strong><p>{}</p>",
            f.severity.label().to_lowercase(),
            html(l.severity(f.severity)),
            html(&f.rule_id),
            html(&l.finding_title(f)),
            html(&l.finding_summary(f)),
        );
        if !f.evidence.is_empty() {
            let _ = write!(out, "<strong>{}:</strong><ul>", t(Msg::ReportEvidence));
            for item in &f.evidence {
                let _ = write!(
                    out,
                    "<li><code>{}</code></li>",
                    html(&l.evidence_line(item))
                );
            }
            out.push_str("</ul>");
        }
        let _ = write!(
            out,
            "<p><strong>{}:</strong> {}</p></div>",
            t(Msg::ReportRecommendation),
            html(&l.finding_recommendation(f))
        );
    }
    out.push_str("</div></body></html>");
    Ok(out)
}

/// Short Markdown summary for forums and support tickets. Always anonymized.
pub fn summary_markdown(report: &AuditReport, locale: Locale) -> ExportResult {
    const MAX_FINDINGS: usize = 8;
    let report = anonymized(report)?;
    let l = locale;
    let snapshot = &report.snapshot;
    let mut out = format!(
        "**WinVerdict {}** — **{}/100** ({}) — {} UTC\n\n",
        report.app_version,
        report.overall_score,
        l.band(report.verdict_band),
        report.captured_at.format("%Y-%m-%d %H:%M"),
    );
    let mut line = |label: &str, value: &str| {
        let _ = writeln!(out, "- **{label}:** {}", md(value));
    };
    let system = &snapshot.system;
    line(
        l.t(Msg::ReportOs),
        &format!("{} ({})", system.os_name, system.os_build),
    );
    if let Some(cpu) = &snapshot.cpu.data {
        let value = format!(
            "{} ({}C/{}T)",
            cpu.brand_name.trim(),
            cpu.physical_cores,
            cpu.logical_processors
        );
        line("CPU", &value);
    }
    if let Some(mem) = &snapshot.memory.data {
        let mut value = human_bytes(mem.total_physical_bytes);
        if let Some(dimm) = mem.smbios_dimms.first() {
            let _ = write!(value, ", {}x {}", mem.smbios_dimms.len(), dimm.memory_type);
            if let Some(speed) = dimm.configured_speed_mts {
                let _ = write!(value, " {speed} MT/s");
            }
        }
        line("RAM", &value);
    }
    if let Some(gpu) = &snapshot.gpu.data
        && !gpu.adapters.is_empty()
    {
        let names: Vec<&str> = gpu.adapters.iter().map(|a| a.name.as_str()).collect();
        line("GPU", &names.join(" + "));
    }
    if let Some(storage) = &snapshot.storage.data {
        let drives: Vec<String> = storage
            .physical_drives
            .iter()
            .map(|d| format!("{} ({})", d.model.trim(), d.bus_type))
            .collect();
        if !drives.is_empty() {
            line(l.t(Msg::DomainShortStorage), &drives.join(", "));
        }
    }
    if let Some(health) = snapshot.power.data.as_ref().and_then(|p| p.health_pct) {
        line(l.t(Msg::MetricBatteryHealth), &format!("{health:.0}%"));
    }

    let relevant: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity > Severity::Info)
        .collect();
    let _ = write!(
        out,
        "\n**{} ({})**\n\n",
        l.t(Msg::ReportVerdicts),
        relevant.len()
    );
    if relevant.is_empty() {
        let _ = writeln!(out, "{}", l.t(Msg::ReportNoFindings));
    }
    for f in relevant.iter().take(MAX_FINDINGS) {
        let _ = writeln!(
            out,
            "- [{}] `{}` {}",
            l.severity(f.severity),
            f.rule_id,
            md(&l.finding_title(f))
        );
    }
    if relevant.len() > MAX_FINDINGS {
        let _ = writeln!(out, "- … +{}", relevant.len() - MAX_FINDINGS);
    }
    Ok(out)
}

use winverdict_core::AuditReport;

#[derive(Debug, Clone, Copy, Default)]
pub struct ExportOptions {
    /// When enabled, replaces the current Windows username and computer name
    /// across exported text so reports can be safely shared publicly.
    pub anonymize: bool,
}

fn redact_if_needed(text: String, report: &AuditReport, opts: ExportOptions) -> String {
    if !opts.anonymize {
        return text;
    }
    let mut out = text;
    let user = &report.snapshot.system.username;
    let host = &report.snapshot.system.computer_name;
    if !user.is_empty() && user != "Unknown" {
        out = out.replace(user, "<USER>");
    }
    if !host.is_empty() && host != "Unknown" {
        out = out.replace(host, "<COMPUTER>");
    }
    out
}

pub fn export_json(report: &AuditReport, opts: ExportOptions) -> Result<String, serde_json::Error> {
    let raw = serde_json::to_string_pretty(report)?;
    Ok(redact_if_needed(raw, report, opts))
}

pub fn export_markdown(report: &AuditReport, opts: ExportOptions) -> String {
    let mut md = String::new();
    md.push_str("# WinVerdict Performance Audit Report\n\n");
    md.push_str(&format!(
        "- **Overall Verdict:** `{}/100` (**{}**)\n",
        report.overall_score,
        report.verdict_band.label()
    ));
    md.push_str(&format!(
        "- **Captured At (UTC):** `{}`\n",
        report.captured_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    md.push_str(&format!(
        "- **Privilege Mode:** `{}`\n",
        if report.elevated {
            "Administrator"
        } else {
            "Standard User"
        }
    ));
    md.push_str(&format!(
        "- **OS:** {} ({}, {})\n",
        report.snapshot.system.os_name,
        report.snapshot.system.os_build,
        report.snapshot.system.architecture
    ));
    md.push_str(&format!(
        "- **Host:** `{}`\n\n",
        report.snapshot.system.computer_name
    ));

    md.push_str("## Domain Scores\n\n");
    md.push_str("| Domain | Status | Score | Notes |\n");
    md.push_str("| :--- | :--- | ---: | :--- |\n");
    for ds in &report.domain_scores {
        let score_str = ds
            .score
            .map(|s| format!("{s}/100"))
            .unwrap_or_else(|| "—".to_string());
        let note = ds.note.as_deref().unwrap_or("");
        md.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            ds.domain.display_name(),
            ds.status.label(),
            score_str,
            note
        ));
    }

    md.push_str("\n## Diagnostic Verdicts\n\n");
    if report.findings.is_empty() {
        md.push_str("No performance bottlenecks detected in the evaluated domains.\n");
    } else {
        for f in &report.findings {
            md.push_str(&format!(
                "### [{}] `{}` — {}\n\n",
                f.severity.label().to_uppercase(),
                f.rule_id,
                f.title
            ));
            md.push_str(&format!("**Domain:** {}\n\n", f.domain.display_name()));
            md.push_str(&format!("{}\n\n", f.summary));
            if !f.evidence.is_empty() {
                md.push_str("**Evidence:**\n");
                for ev in &f.evidence {
                    md.push_str(&format!("- {}\n", ev.summary_line()));
                }
                md.push('\n');
            }
            md.push_str(&format!("**Recommendation:** {}\n\n", f.recommendation));
        }
    }

    redact_if_needed(md, report, opts)
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn export_html(report: &AuditReport, opts: ExportOptions) -> String {
    let mut html = String::new();
    html.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<title>WinVerdict Performance Audit Report</title>");
    html.push_str(
        "<style>body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px;line-height:1.5}\
        .wrap{max-width:980px;margin:0 auto}h1,h2,h3{color:#f8fafc}\
        .card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px}\
        .badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:700}\
        .critical{background:#7f1d1d;color:#fecaca}.warning{background:#78350f;color:#fde68a}\
        .advisory{background:#164e63;color:#a5f3fc}.info{background:#334155;color:#cbd5e1}\
        table{width:100%;border-collapse:collapse;margin-top:8px}th,td{padding:8px;border-bottom:1px solid #334155;text-align:left}\
        code{font-family:Consolas,monospace;background:#0f172a;padding:2px 5px;border-radius:4px}</style></head><body><div class=\"wrap\">",
    );

    html.push_str(&format!(
        "<h1>WinVerdict Performance Audit Report</h1>\
        <div class=\"card\"><strong>Overall Score:</strong> {}/100 ({}) &nbsp;|&nbsp; \
        <strong>Captured:</strong> {} &nbsp;|&nbsp; <strong>Mode:</strong> {} &nbsp;|&nbsp; <strong>OS:</strong> {} ({})</div>",
        report.overall_score,
        html_escape(report.verdict_band.label()),
        report.captured_at.format("%Y-%m-%d %H:%M:%S UTC"),
        if report.elevated { "Administrator" } else { "Standard User" },
        html_escape(&report.snapshot.system.os_name),
        html_escape(&report.snapshot.system.os_build),
    ));

    html.push_str("<div class=\"card\"><h2>Domain Scores</h2><table><thead><tr><th>Domain</th><th>Status</th><th>Score</th><th>Notes</th></tr></thead><tbody>");
    for ds in &report.domain_scores {
        let sc = ds
            .score
            .map(|s| format!("{s}/100"))
            .unwrap_or_else(|| "—".to_string());
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            html_escape(ds.domain.display_name()),
            html_escape(ds.status.label()),
            sc,
            html_escape(ds.note.as_deref().unwrap_or(""))
        ));
    }
    html.push_str("</tbody></table></div>");

    html.push_str("<h2>Diagnostic Verdicts</h2>");
    if report.findings.is_empty() {
        html.push_str("<div class=\"card\">No bottlenecks detected across active domains.</div>");
    } else {
        for f in &report.findings {
            let cls = f.severity.label().to_lowercase();
            html.push_str(&format!(
                "<div class=\"card\"><span class=\"badge {cls}\">{}</span> <code>{}</code> <strong>{}</strong><p>{}</p>",
                html_escape(f.severity.label()),
                html_escape(&f.rule_id),
                html_escape(&f.title),
                html_escape(&f.summary),
            ));
            if !f.evidence.is_empty() {
                html.push_str("<ul>");
                for ev in &f.evidence {
                    html.push_str(&format!(
                        "<li><code>{}</code></li>",
                        html_escape(&ev.summary_line())
                    ));
                }
                html.push_str("</ul>");
            }
            html.push_str(&format!(
                "<p><strong>Recommendation:</strong> {}</p></div>",
                html_escape(&f.recommendation)
            ));
        }
    }

    html.push_str("</div></body></html>");
    redact_if_needed(html, report, opts)
}

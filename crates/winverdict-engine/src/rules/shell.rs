use winverdict_core::{
    DiagnosticRule, Domain, EvidenceItem, Finding, FindingKey, Severity, ShellExtensionEntry,
    ShellExtensionKind, TelemetrySnapshot,
};

/// Audits COM extensions that Explorer loads for context menus and icon overlays.
pub struct ShellExtensionFootprintRule;

/// Third-party handlers Explorer can absorb without a noticeable context menu delay.
const MAX_THIRD_PARTY_MENUS: usize = 9;
/// Windows loads the first 15 overlay identifiers in alphabetical order and ignores the rest.
const OVERLAY_SLOTS: usize = 15;

fn describe(entry: &ShellExtensionEntry) -> EvidenceItem {
    let location = entry.dll_path.as_deref().unwrap_or(&entry.clsid);
    let vendor = entry.vendor.as_deref().unwrap_or("Unknown vendor");
    EvidenceItem::path(location, None, format!("{} ({vendor})", entry.name.trim()))
}

fn evidence_for(
    metric: (&str, usize, String),
    entries: &[&ShellExtensionEntry],
) -> Vec<EvidenceItem> {
    let (label, value, threshold) = metric;
    let mut evidence = vec![EvidenceItem::metric(
        label,
        value as f64,
        "handlers",
        Some(threshold),
    )];
    evidence.extend(entries.iter().take(6).map(|e| describe(e)));
    evidence
}

impl DiagnosticRule for ShellExtensionFootprintRule {
    fn rule_id(&self) -> &'static str {
        "SHELL-001"
    }

    fn domain(&self) -> Domain {
        Domain::Boot
    }

    fn evaluate(&self, snapshot: &TelemetrySnapshot) -> Vec<Finding> {
        let Some(boot) = &snapshot.boot.data else {
            return vec![];
        };
        let select = |filter: &dyn Fn(&ShellExtensionEntry) -> bool| -> Vec<&ShellExtensionEntry> {
            boot.shell_extensions.iter().filter(|e| filter(e)).collect()
        };
        let mut findings = Vec::new();

        let menus = select(&|e| {
            e.kind == ShellExtensionKind::ContextMenu && e.third_party && !e.dll_missing
        });
        if menus.len() > MAX_THIRD_PARTY_MENUS {
            findings.push(
                Finding::new(
                    FindingKey::ShellFootprint,
                    self.domain(),
                    Severity::Advisory,
                    4,
                    vec![menus.len().to_string()],
                    evidence_for(
                        (
                            "Third-Party Context Menu Handlers",
                            menus.len(),
                            format!("<= {MAX_THIRD_PARTY_MENUS}"),
                        ),
                        &menus,
                    ),
                )
                .with_deeplink("ms-settings:appsfeatures"),
            );
        }

        let overlays = select(&|e| e.kind == ShellExtensionKind::IconOverlay);
        if overlays.len() > OVERLAY_SLOTS {
            let third_party =
                select(&|e| e.kind == ShellExtensionKind::IconOverlay && e.third_party);
            findings.push(Finding::new(
                FindingKey::ShellOverlaySlots,
                self.domain(),
                Severity::Advisory,
                3,
                vec![overlays.len().to_string()],
                evidence_for(
                    (
                        "Registered Icon Overlay Handlers",
                        overlays.len(),
                        format!("<= {OVERLAY_SLOTS}"),
                    ),
                    &third_party,
                ),
            ));
        }

        let orphaned = select(&|e| e.dll_missing);
        if !orphaned.is_empty() {
            findings.push(Finding::new(
                FindingKey::ShellOrphaned,
                self.domain(),
                Severity::Info,
                0,
                vec![orphaned.len().to_string()],
                orphaned.iter().take(8).map(|e| describe(e)).collect(),
            ));
        }
        findings
    }
}

pub mod compare;
pub mod findings;
pub mod forensics;
pub mod live_monitor;
pub mod overview;
pub mod remediate;
pub mod search;
pub mod storage;
pub mod trends;

use crate::state::WinVerdictApp;
use crate::theme;
use chrono::{DateTime, Local, Utc};
use egui::Ui;
use winverdict_core::Msg;

/// Formats a timestamp in the time zone of the PC. Exported reports stay in UTC.
pub fn local_time(time: DateTime<Utc>, format: &str) -> String {
    time.with_timezone(&Local).format(format).to_string()
}

/// Placeholder for tabs that need a report.
fn no_report(app: &WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    theme::section(ui, "", |ui| {
        ui.vertical_centered(|ui| {
            ui.add_space(28.0);
            if app.is_scanning() {
                ui.heading(locale.t(Msg::Scanning));
                ui.add_space(8.0);
                theme::muted(ui, app.scan_status_text());
            } else {
                ui.heading(locale.t(Msg::NoReportTitle));
                ui.add_space(6.0);
                theme::muted(ui, locale.t(Msg::NoReportBody));
            }
            ui.add_space(28.0);
        });
    });
}

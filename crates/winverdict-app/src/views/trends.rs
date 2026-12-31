use crate::state::WinVerdictApp;
use crate::theme;
use egui::{RichText, Ui};
use egui_plot::{GridInput, GridMark, HoverPosition, Line, Plot, PlotPoints, Points};
use winverdict_core::{Msg, human_bytes, human_duration_ms};
use winverdict_engine::HistoryEntry;

const GB: f64 = (1u64 << 30) as f64;

struct Trend {
    title: Msg,
    unit: &'static str,
    decimals: usize,
    /// Fixed upper end for percentages and scores.
    maximum: Option<f64>,
    value: fn(&HistoryEntry) -> Option<f64>,
}

const TRENDS: [Trend; 4] = [
    Trend {
        title: Msg::TrScore,
        unit: "/ 100",
        decimals: 0,
        maximum: Some(100.0),
        value: |e| Some(f64::from(e.overall_score)),
    },
    Trend {
        title: Msg::TrBoot,
        unit: "s",
        decimals: 1,
        maximum: None,
        value: |e| e.boot_duration_ms.map(|ms| ms as f64 / 1000.0),
    },
    Trend {
        title: Msg::TrBattery,
        unit: "%",
        decimals: 1,
        maximum: Some(100.0),
        value: |e| e.battery_health_pct,
    },
    Trend {
        title: Msg::TrReclaimable,
        unit: "GB",
        decimals: 1,
        maximum: None,
        value: |e| e.reclaimable_bytes.map(|bytes| bytes as f64 / GB),
    },
];

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    ui.horizontal(|ui| {
        ui.heading(locale.t(Msg::NavTrends));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !app.history.is_empty() && ui.button(locale.t(Msg::TrClear)).clicked() {
                app.confirm_clear_history = true;
            }
        });
    });
    theme::muted(ui, locale.t(Msg::TrIntro));
    if app.settings.history_retention == 0 {
        theme::muted(ui, locale.t(Msg::TrDisabled));
    }
    ui.add_space(8.0);

    if app.confirm_clear_history {
        theme::section(ui, "", |ui| {
            ui.label(RichText::new(locale.t(Msg::TrClearConfirm)).strong());
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button(locale.t(Msg::TrClear)).clicked() {
                    app.confirm_clear_history = false;
                    app.clear_history();
                }
                if ui.button(locale.t(Msg::Cancel)).clicked() {
                    app.confirm_clear_history = false;
                }
            });
        });
    }

    if app.history.is_empty() {
        theme::section(ui, "", |ui| ui.label(locale.t(Msg::TrEmpty)));
        return;
    }

    let history = &app.history;
    theme::responsive_grid(ui, TRENDS.len(), 380.0, 2, |ui, index| {
        let trend = &TRENDS[index];
        theme::card_frame(ui).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            trend_chart(ui, trend, locale.t(trend.title), history).unwrap_or_else(|| {
                ui.set_min_height(190.0);
                theme::muted(ui, locale.t(Msg::TrNoData));
            });
        });
    });

    let title = locale.f(Msg::TrScans, &[&history.len()]);
    let missing = locale.t(Msg::NotAvailable);
    theme::section(ui, &title, |ui| {
        let time = locale.t(Msg::FoColTime);
        let headers = [
            time,
            locale.t(Msg::TrColMode),
            locale.t(Msg::ReportColScore),
            locale.t(Msg::MetricBootDuration),
            locale.t(Msg::MetricBatteryHealth),
            locale.t(Msg::MetricReclaimable),
            locale.t(Msg::TrColFindings),
        ];
        theme::table(ui, "history_table", &headers, |ui| {
            for entry in history.iter().rev() {
                theme::mono(ui, super::local_time(entry.captured_at, "%Y-%m-%d %H:%M"));
                ui.label(locale.t(if entry.quick_mode {
                    Msg::BarQuickScan
                } else {
                    Msg::BarFullScan
                }));
                theme::mono(ui, entry.overall_score.to_string());
                let or_missing = |text: Option<String>| text.unwrap_or_else(|| missing.to_string());
                theme::mono(
                    ui,
                    or_missing(entry.boot_duration_ms.map(human_duration_ms)),
                );
                let battery = entry.battery_health_pct.map(|h| format!("{h:.1}%"));
                theme::mono(ui, or_missing(battery));
                theme::mono(ui, or_missing(entry.reclaimable_bytes.map(human_bytes)));
                let rules: Vec<&str> = entry.findings.iter().map(|(id, _)| id.as_str()).collect();
                ui.label(rules.len().to_string())
                    .on_hover_text(rules.join("\n"));
                ui.end_row();
            }
        });
    });
}

/// Draws one measurement over time, or only its title if no scan recorded it.
fn trend_chart(ui: &mut Ui, trend: &Trend, title: &str, history: &[HistoryEntry]) -> Option<()> {
    let points: Vec<[f64; 2]> = history
        .iter()
        .filter_map(|e| Some([e.captured_at.timestamp() as f64, (trend.value)(e)?]))
        .collect();
    let format = |value: f64| format!("{value:.*} {}", trend.decimals, trend.unit);
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).strong());
        if let Some(last) = points.last() {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(format(last[1])).monospace().strong());
            });
        }
    });
    let (first, last) = (points.first()?[0], points.last()?[0]);
    let span = last - first;
    // A single scan, or several within a minute, would otherwise collapse to zero width.
    let margin = (span * 0.04).max(60.0);

    let color = theme::series_color(ui, 0);
    let top = trend.maximum.unwrap_or_else(|| {
        let highest = points.iter().fold(0.0, |max: f64, p| max.max(p[1]));
        (highest * 1.15).max(1.0)
    });
    Plot::new(title)
        .height(160.0)
        .allow_zoom(false)
        .allow_drag(false)
        .allow_scroll(false)
        .allow_boxed_zoom(false)
        .allow_double_click_reset(false)
        .show_x(true)
        .show_y(false)
        .show_grid([false, true])
        .set_margin_fraction(egui::vec2(0.0, 0.04))
        .include_x(first - margin)
        .include_x(last + margin)
        .include_y(0.0)
        .include_y(top)
        .x_grid_spacer(time_marks)
        .y_grid_spacer(theme::value_marks)
        .x_axis_formatter(move |mark, _| {
            time_label(mark.value, if span < 2.0 * DAY { "%H:%M" } else { "%d/%m" })
        })
        .label_formatter(move |position| match position {
            HoverPosition::NearDataPoint { position, .. } => Some(format!(
                "{}\n{}",
                time_label(position.x, "%Y-%m-%d %H:%M"),
                format(position.y)
            )),
            HoverPosition::Elsewhere { .. } => None,
        })
        .show(ui, |plot| {
            plot.line(
                Line::new(title, PlotPoints::from(points.clone()))
                    .color(color)
                    .width(2.0)
                    .allow_hover(false),
            );
            plot.points(
                Points::new(title, PlotPoints::from(points))
                    .color(color)
                    .radius(4.0),
            );
        });
    Some(())
}

const DAY: f64 = 86_400.0;

fn time_label(seconds: f64, format: &str) -> String {
    chrono::DateTime::from_timestamp(seconds as i64, 0)
        .map(|time| super::local_time(time, format))
        .unwrap_or_default()
}

/// At most six marks at intervals that people use for time, instead of powers of ten.
fn time_marks(input: GridInput) -> Vec<GridMark> {
    const STEPS: [f64; 14] = [
        60.0,
        300.0,
        900.0,
        1_800.0,
        3_600.0,
        3.0 * 3_600.0,
        6.0 * 3_600.0,
        12.0 * 3_600.0,
        DAY,
        2.0 * DAY,
        7.0 * DAY,
        14.0 * DAY,
        30.0 * DAY,
        90.0 * DAY,
    ];
    let (start, end) = input.bounds;
    let wanted = (end - start) / 5.0;
    let step = STEPS
        .into_iter()
        .find(|step| *step >= wanted)
        .unwrap_or_else(|| (wanted / (365.0 * DAY)).ceil().max(1.0) * 365.0 * DAY);
    let first = (start / step).ceil();
    (0..=6)
        .map(|n| (first + f64::from(n)) * step)
        .take_while(|value| *value <= end)
        .map(|value| GridMark {
            value,
            step_size: step,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_axis_never_gets_crowded() {
        let start = 1_790_000_000.0;
        for span in [120.0, 3_600.0, DAY, 3.0 * DAY, 90.0 * DAY, 4_000.0 * DAY] {
            let marks = time_marks(GridInput {
                bounds: (start, start + span),
                base_step_size: 1.0,
            });
            assert!((1..=6).contains(&marks.len()), "{span}: {}", marks.len());
            assert!(
                marks
                    .iter()
                    .all(|m| (start..=start + span).contains(&m.value))
            );
        }
    }
}

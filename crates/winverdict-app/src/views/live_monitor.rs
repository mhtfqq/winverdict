use crate::state::{ProcessRow, ProcessSortKey, WinVerdictApp};
use crate::theme::{self, Stat};
use egui::{RichText, Ui};
use egui_plot::{Legend, Line, Plot, PlotPoints};
use std::cmp::Ordering;
use winverdict_collectors::LiveTick;
use winverdict_core::{Locale, Msg, human_bytes};

const TABLE_ROWS: usize = 20;

pub fn show(app: &mut WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    ui.heading(locale.t(Msg::NavLive));
    theme::muted(ui, locale.t(Msg::LvIntro));
    ui.add_space(8.0);

    let Some(last) = app.live_ticks.back() else {
        theme::section(ui, "", |ui| ui.label(locale.t(Msg::LvWarmup)));
        return;
    };
    theme::stat_row(ui, &stats(last, locale));

    let ticks = &app.live_ticks;
    let points = |value: fn(&LiveTick) -> f64| -> Vec<[f64; 2]> {
        ticks.iter().map(|t| [t.timestamp_secs, value(t)]).collect()
    };
    type Series = (Msg, fn(&LiveTick) -> f64);
    let charts: [(Msg, f64, &[Series]); 4] = [
        (
            Msg::LvPlotCpu,
            100.0,
            &[
                (Msg::LvSeriesUtil, |t| t.cpu_util_pct),
                (Msg::LvSeriesFreq, |t| t.cpu_freq_pct),
            ],
        ),
        (
            Msg::LvPlotDpc,
            5.0,
            &[(Msg::MetricKernelLatency, |t| {
                t.dpc_time_pct + t.interrupt_time_pct
            })],
        ),
        (
            Msg::LvPlotFaults,
            10.0,
            &[(Msg::LvPlotFaults, |t| t.hard_page_faults_per_sec)],
        ),
        (
            Msg::LvPlotDisk,
            10.0,
            &[
                (Msg::LvSeriesRead, |t| t.disk_read_latency_ms),
                (Msg::LvSeriesWrite, |t| t.disk_write_latency_ms),
            ],
        ),
    ];
    theme::responsive_grid(ui, charts.len(), 380.0, 2, |ui, index| {
        let (title, minimum_top, series) = charts[index];
        theme::card_frame(ui).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(locale.t(title)).strong());
            let mut plot = Plot::new(title)
                .height(140.0)
                .include_y(0.0)
                .include_y(minimum_top)
                .show_x(false)
                .show_grid([false, true])
                .y_grid_spacer(theme::value_marks)
                .x_axis_formatter(|_, _| String::new())
                .allow_zoom(false)
                .allow_drag(false)
                .allow_scroll(false)
                .allow_boxed_zoom(false)
                .allow_double_click_reset(false);
            if series.len() > 1 {
                plot = plot.legend(Legend::default().position(egui_plot::Corner::LeftTop));
            }
            let colors = [theme::series_color(ui, 0), theme::series_color(ui, 1)];
            plot.show(ui, |plot| {
                for ((name, value), color) in series.iter().zip(colors) {
                    let line = Line::new(locale.t(*name), PlotPoints::from(points(*value)));
                    plot.line(line.color(color).width(2.0));
                }
            });
        });
    });

    process_table(app, ui);
}

fn stats(last: &LiveTick, locale: Locale) -> [Stat; 5] {
    let one = |value: f64| format!("{value:.1}");
    let two = |value: f64| format!("{value:.2}");
    let level = |high: bool, color| if high { color } else { theme::EMERALD };
    let latency = last.disk_read_latency_ms.max(last.disk_write_latency_ms);
    let kernel = last.dpc_time_pct + last.interrupt_time_pct;
    [
        Stat::new(
            locale.t(Msg::LvCpu),
            format!("{:.1}%", last.cpu_util_pct),
            locale.f(Msg::LvCpuFreq, &[&format!("{:.0}", last.cpu_freq_pct)]),
            level(last.cpu_util_pct > 80.0, theme::AMBER),
        ),
        Stat::new(
            locale.t(Msg::LvMemory),
            format!("{:.0}%", last.memory_load_pct),
            locale.f(Msg::LvFaults, &[&one(last.hard_page_faults_per_sec)]),
            level(last.memory_load_pct >= 90.0, theme::CORAL),
        ),
        Stat::new(
            locale.t(Msg::LvDiskLatency),
            format!("{latency:.2} ms"),
            locale.f(
                Msg::LvDiskRw,
                &[
                    &two(last.disk_read_latency_ms),
                    &two(last.disk_write_latency_ms),
                ],
            ),
            level(latency > 15.0, theme::AMBER),
        ),
        Stat::new(
            locale.t(Msg::LvQueue),
            format!("{:.0}", last.disk_queue_length),
            locale.t(Msg::LvQueueSub),
            theme::INDIGO,
        ),
        Stat::new(
            locale.t(Msg::MetricKernelLatency),
            format!("{kernel:.2}%"),
            locale.f(
                Msg::LvDpcSub,
                &[&two(last.dpc_time_pct), &two(last.interrupt_time_pct)],
            ),
            level(kernel > 5.0, theme::CORAL),
        ),
    ]
}

fn compare(key: ProcessSortKey, a: &ProcessRow, b: &ProcessRow) -> Ordering {
    match key {
        ProcessSortKey::Cpu => b.cpu_pct.total_cmp(&a.cpu_pct),
        ProcessSortKey::PrivateRam => b.private_bytes.cmp(&a.private_bytes),
        ProcessSortKey::DiskIo => b.io_bytes_per_sec.total_cmp(&a.io_bytes_per_sec),
        ProcessSortKey::Handles => b.handle_count.cmp(&a.handle_count),
    }
    // Idle processes tie at zero; a stable order keeps the table from flickering.
    .then_with(|| b.private_bytes.cmp(&a.private_bytes))
    .then_with(|| a.pid.cmp(&b.pid))
}

fn process_table(app: &mut WinVerdictApp, ui: &mut Ui) {
    let locale = app.locale();
    let mut rows: Vec<&ProcessRow> = app.live_processes.iter().collect();
    rows.sort_unstable_by(|a, b| compare(app.process_sort, a, b));
    let shown = rows.len().min(TABLE_ROWS);
    let title = locale.f(Msg::LvProcesses, &[&shown, &rows.len()]);
    let mut sort = app.process_sort;
    theme::section(ui, &title, |ui| {
        if rows.is_empty() {
            theme::muted(ui, locale.t(Msg::LvWarmup));
            return;
        }
        ui.horizontal_wrapped(|ui| {
            theme::muted(ui, locale.t(Msg::SortBy));
            for (key, label) in [
                (ProcessSortKey::Cpu, "CPU"),
                (ProcessSortKey::PrivateRam, locale.t(Msg::ColPrivateRam)),
                (ProcessSortKey::DiskIo, locale.t(Msg::ColDiskIo)),
                (ProcessSortKey::Handles, locale.t(Msg::ColHandles)),
            ] {
                ui.selectable_value(&mut sort, key, label);
            }
        });
        ui.add_space(6.0);
        let headers = [
            "PID",
            locale.t(Msg::ColProcess),
            "CPU",
            locale.t(Msg::ColPrivateRam),
            locale.t(Msg::ColDiskIo),
            locale.t(Msg::ColHandles),
        ];
        theme::table(ui, "live_process_table", &headers, |ui| {
            for row in &rows[..shown] {
                theme::mono(ui, row.pid.to_string());
                ui.label(RichText::new(&row.name).strong());
                theme::mono(ui, format!("{:>5.1}%", row.cpu_pct));
                theme::mono(ui, human_bytes(row.private_bytes));
                theme::mono(
                    ui,
                    format!("{}/s", human_bytes(row.io_bytes_per_sec as u64)),
                );
                theme::mono(ui, row.handle_count.to_string());
                ui.end_row();
            }
        });
    });
    app.process_sort = sort;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processes_sort_by_each_column_with_a_stable_order() {
        let row = |pid, cpu_pct, private_bytes, io_bytes_per_sec, handle_count| ProcessRow {
            pid,
            name: String::new(),
            cpu_pct,
            private_bytes,
            io_bytes_per_sec,
            handle_count,
        };
        let mut rows = [
            row(1, 0.0, 10, 5.0, 100),
            row(2, 9.0, 20, 0.0, 300),
            row(3, 0.0, 30, 9.0, 200),
            row(4, 0.0, 10, 0.0, 50),
        ];
        let mut order = |key| {
            rows.sort_unstable_by(|a, b| compare(key, a, b));
            rows.iter().map(|r| r.pid).collect::<Vec<_>>()
        };
        assert_eq!(order(ProcessSortKey::Cpu), [2, 3, 1, 4]);
        assert_eq!(order(ProcessSortKey::PrivateRam), [3, 2, 1, 4]);
        assert_eq!(order(ProcessSortKey::DiskIo), [3, 1, 2, 4]);
        assert_eq!(order(ProcessSortKey::Handles), [2, 3, 1, 4]);
    }
}

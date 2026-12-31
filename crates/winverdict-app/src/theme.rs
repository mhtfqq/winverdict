use egui::{Color32, CornerRadius, FontId, Frame, Margin, Pos2, RichText, Stroke, Ui, Vec2};
use winverdict_core::{Locale, ProbeStatus, Severity, VerdictBand};

pub const EMERALD: Color32 = Color32::from_rgb(16, 185, 129);
pub const AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const CORAL: Color32 = Color32::from_rgb(239, 68, 68);
pub const CYAN: Color32 = Color32::from_rgb(6, 182, 212);
pub const INDIGO: Color32 = Color32::from_rgb(99, 102, 241);
pub const MUTED_DARK: Color32 = Color32::from_rgb(148, 163, 184);
pub const MUTED_LIGHT: Color32 = Color32::from_rgb(100, 116, 139);

pub fn apply_theme(ctx: &egui::Context, dark_mode: bool) {
    let mut visuals = if dark_mode {
        let mut v = egui::Visuals::dark();
        v.panel_fill = Color32::from_rgb(14, 20, 27);
        v.window_fill = Color32::from_rgb(21, 30, 41);
        v.extreme_bg_color = Color32::from_rgb(10, 15, 21);
        v.faint_bg_color = Color32::from_rgb(24, 34, 46);
        v.widgets.noninteractive.bg_fill = Color32::from_rgb(21, 30, 41);
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(38, 52, 69));
        v.widgets.inactive.bg_fill = Color32::from_rgb(28, 40, 54);
        v.widgets.hovered.bg_fill = Color32::from_rgb(37, 52, 70);
        v.selection.bg_fill = Color32::from_rgb(30, 64, 175);
        v.selection.stroke.color = Color32::WHITE;
        // Body text; egui's default gray is hard to read on the dark cards.
        v.widgets.noninteractive.fg_stroke.color = Color32::from_rgb(203, 213, 225);
        v
    } else {
        let mut v = egui::Visuals::light();
        v.panel_fill = Color32::from_rgb(244, 247, 250);
        v.window_fill = Color32::WHITE;
        v.widgets.noninteractive.fg_stroke.color = Color32::from_rgb(51, 65, 85);
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(220, 228, 238));
        v
    };

    visuals.window_corner_radius = CornerRadius::same(10);
    // Without an explicit theme egui follows Windows and ignores the user's choice.
    let theme = if dark_mode {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    ctx.set_theme(theme);
    ctx.set_visuals_of(theme, visuals);
}

/// Accent color that stays readable as text. The accents are tuned for the dark theme and fall
/// below a 3:1 contrast on white, so the light theme uses darker steps of the same hues.
pub fn ink(ui: &Ui, color: Color32) -> Color32 {
    if ui.visuals().dark_mode {
        return color;
    }
    match color {
        EMERALD => Color32::from_rgb(4, 120, 87),
        AMBER => Color32::from_rgb(166, 84, 5),
        CORAL => Color32::from_rgb(200, 30, 30),
        CYAN => Color32::from_rgb(14, 116, 144),
        INDIGO => Color32::from_rgb(79, 70, 229),
        MUTED_DARK => MUTED_LIGHT,
        other => other,
    }
}

/// Plot line colors, a pair that stays distinguishable with color vision deficiencies.
pub fn series_color(ui: &Ui, index: usize) -> Color32 {
    match (ui.visuals().dark_mode, index) {
        (true, 0) => Color32::from_rgb(0x33, 0x8c, 0xed),
        (true, _) => Color32::from_rgb(0xe7, 0x66, 0x24),
        (false, 0) => Color32::from_rgb(0x25, 0x7d, 0xe0),
        (false, _) => Color32::from_rgb(0xf4, 0x72, 0x30),
    }
}

/// Value axis marks at 1, 2 or 5 times a power of ten, few enough to label every one of them.
pub fn value_marks(input: egui_plot::GridInput) -> Vec<egui_plot::GridMark> {
    let (start, end) = input.bounds;
    let wanted = ((end - start) / 5.0).max(f64::MIN_POSITIVE);
    let magnitude = 10_f64.powf(wanted.log10().floor());
    let step = [1.0, 2.0, 5.0, 10.0]
        .map(|factor| factor * magnitude)
        .into_iter()
        .find(|step| *step >= wanted)
        .unwrap_or(10.0 * magnitude);
    let first = (start / step).ceil();
    (0..=6)
        .map(|n| (first + f64::from(n)) * step)
        .take_while(|value| *value <= end)
        .map(|value| egui_plot::GridMark {
            value,
            step_size: step,
        })
        .collect()
}

pub fn muted_color(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        MUTED_DARK
    } else {
        MUTED_LIGHT
    }
}

pub fn card_frame(ui: &Ui) -> Frame {
    let (fill, stroke_col) = if ui.visuals().dark_mode {
        (Color32::from_rgb(21, 30, 41), Color32::from_rgb(38, 52, 69))
    } else {
        (Color32::WHITE, Color32::from_rgb(218, 226, 236))
    };
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, stroke_col))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}

pub fn score_color(score: u8) -> Color32 {
    match score {
        90..=100 => EMERALD,
        75..=89 => CYAN,
        55..=74 => AMBER,
        _ => CORAL,
    }
}

pub fn severity_color(sev: Severity) -> Color32 {
    match sev {
        Severity::Critical => CORAL,
        Severity::Warning => AMBER,
        Severity::Advisory => CYAN,
        Severity::Info => MUTED_DARK,
    }
}

pub fn status_color(status: ProbeStatus) -> Color32 {
    match status {
        ProbeStatus::Ok => EMERALD,
        ProbeStatus::Partial => AMBER,
        ProbeStatus::RequiresElevation => INDIGO,
        ProbeStatus::Unsupported => MUTED_DARK,
        ProbeStatus::Failed => CORAL,
    }
}

pub fn pill_badge(ui: &mut Ui, text: &str, color: Color32) {
    let color = ink(ui, color);
    let tint = |alpha| Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha);
    // Painted directly, because a nested frame would stretch to the height of the toolbar.
    let font = FontId::proportional(11.5);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, color);
    let padding = Vec2::new(8.0, 3.0);
    let (rect, response) =
        ui.allocate_exact_size(galley.size() + padding * 2.0, egui::Sense::hover());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, text));
    ui.painter().rect(
        rect,
        CornerRadius::same(6),
        tint(34),
        Stroke::new(1.0, tint(120)),
        egui::StrokeKind::Inside,
    );
    ui.painter().galley(rect.min + padding, galley, color);
}

pub fn severity_badge(ui: &mut Ui, sev: Severity, locale: Locale) {
    pill_badge(ui, locale.severity(sev), severity_color(sev));
}

pub fn status_badge(ui: &mut Ui, status: ProbeStatus, locale: Locale) {
    pill_badge(ui, locale.probe_status(status), status_color(status));
}

/// Lays out `count` cells in as many equal columns as fit.
pub fn responsive_grid(
    ui: &mut Ui,
    count: usize,
    min_width: f32,
    max_columns: usize,
    mut cell: impl FnMut(&mut Ui, usize),
) {
    let gap = ui.spacing().item_spacing.x;
    let columns = columns_for(ui.available_width(), min_width, gap, max_columns.min(count));
    for start in (0..count).step_by(columns) {
        ui.columns(columns, |cols| {
            for (ui, index) in cols.iter_mut().zip(start..count) {
                // Columns justify text by default, which tears short lines apart.
                ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                    cell(ui, index)
                });
            }
        });
        ui.add_space(6.0);
    }
}

fn columns_for(width: f32, min_width: f32, gap: f32, max: usize) -> usize {
    (((width + gap) / (min_width + gap)) as usize).clamp(1, max.max(1))
}

pub struct Stat {
    pub label: String,
    pub value: String,
    pub subtitle: String,
    pub accent: Color32,
}

impl Stat {
    pub fn new(
        label: &str,
        value: impl Into<String>,
        subtitle: impl Into<String>,
        accent: Color32,
    ) -> Self {
        Self {
            label: label.to_string(),
            value: value.into(),
            subtitle: subtitle.into(),
            accent,
        }
    }
}

pub fn stat_row(ui: &mut Ui, stats: &[Stat]) {
    responsive_grid(ui, stats.len(), 172.0, 5, |ui, index| {
        let stat = &stats[index];
        card_frame(ui).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let muted = muted_color(ui);
            ui.add(egui::Label::new(RichText::new(&stat.label).size(11.5).color(muted)).truncate());
            ui.add_space(4.0);
            let value = RichText::new(&stat.value)
                .size(20.0)
                .strong()
                .color(ink(ui, stat.accent));
            ui.add(egui::Label::new(value).truncate());
            ui.add_space(2.0);
            let subtitle = RichText::new(&stat.subtitle).size(11.0).color(muted);
            ui.add(egui::Label::new(subtitle).truncate());
        });
    });
}

/// Full-width card with an optional heading.
pub fn section<R>(ui: &mut Ui, title: &str, content: impl FnOnce(&mut Ui) -> R) -> R {
    let inner = card_frame(ui).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        if !title.is_empty() {
            ui.label(RichText::new(title).strong().size(14.5));
            ui.add_space(6.0);
        }
        content(ui)
    });
    ui.add_space(10.0);
    inner.inner
}

/// Striped table that scrolls sideways when it does not fit.
pub fn table(ui: &mut Ui, id: &str, headers: &[&str], rows: impl FnOnce(&mut Ui)) {
    egui::ScrollArea::horizontal().id_salt(id).show(ui, |ui| {
        egui::Grid::new(id)
            .num_columns(headers.len())
            .striped(true)
            .spacing([14.0, 5.0])
            .show(ui, |ui| {
                let muted = muted_color(ui);
                for header in headers {
                    ui.label(RichText::new(*header).strong().color(muted));
                }
                ui.end_row();
                rows(ui);
            });
    });
}

/// Draws checkboxes with an outline. The default box disappears on the dark cards.
pub fn outlined<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> R {
    ui.scope(|ui| {
        let outline = Stroke::new(1.0, MUTED_DARK);
        let widgets = &mut ui.visuals_mut().widgets;
        for state in [
            &mut widgets.noninteractive,
            &mut widgets.inactive,
            &mut widgets.hovered,
            &mut widgets.active,
        ] {
            state.bg_stroke = outline;
        }
        content(ui)
    })
    .inner
}

pub fn mono(ui: &mut Ui, text: impl Into<String>) {
    ui.label(RichText::new(text).monospace());
}

pub fn muted(ui: &mut Ui, text: impl Into<String>) -> egui::Response {
    ui.label(RichText::new(text).size(11.5).color(muted_color(ui)))
}

/// Path or command, shortened in the middle with the full text as tooltip.
pub fn path_label(ui: &mut Ui, text: &str) {
    const MAX: usize = 72;
    let short = shorten_middle(text, MAX);
    let shortened = short.len() != text.len();
    let label = RichText::new(short)
        .monospace()
        .size(11.0)
        .color(muted_color(ui));
    let response = ui.label(label);
    if shortened {
        response.on_hover_text(text);
    }
}

pub fn shorten_middle(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    let head = (max - 1) / 2;
    let tail = max - 1 - head;
    text.chars()
        .take(head)
        .chain(['…'])
        .chain(text.chars().skip(count - tail))
        .collect()
}

/// Draws a crisp circular vector arc gauge for the overall Health Verdict score.
pub fn draw_verdict_gauge(ui: &mut Ui, score: u8, band: VerdictBand, locale: Locale) {
    let size = Vec2::splat(146.0);
    let (rect, _resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter_at(rect);

    let center = rect.center();
    let radius = 58.0_f32;
    let stroke_width = 11.0_f32;

    let start_angle = 135.0_f32.to_radians();
    let sweep_total = 270.0_f32.to_radians();
    let segments = 48;

    let track_color = if ui.visuals().dark_mode {
        Color32::from_rgb(38, 52, 69)
    } else {
        Color32::from_rgb(220, 228, 238)
    };

    // Background arc track
    let track_pts: Vec<Pos2> = (0..=segments)
        .map(|i| {
            let t = i as f32 / segments as f32;
            let a = start_angle + t * sweep_total;
            Pos2::new(center.x + radius * a.cos(), center.y + radius * a.sin())
        })
        .collect();
    painter.add(egui::Shape::line(
        track_pts,
        Stroke::new(stroke_width, track_color),
    ));

    // Active score arc
    let ratio = (score as f32 / 100.0).clamp(0.0, 1.0);
    let active_segs = ((segments as f32) * ratio).round().max(1.0) as usize;
    let accent = ink(ui, score_color(score));
    let active_pts: Vec<Pos2> = (0..=active_segs)
        .map(|i| {
            let t = i as f32 / segments as f32;
            let a = start_angle + t * sweep_total;
            Pos2::new(center.x + radius * a.cos(), center.y + radius * a.sin())
        })
        .collect();
    if score > 0 {
        painter.add(egui::Shape::line(
            active_pts,
            Stroke::new(stroke_width, accent),
        ));
    }

    // Numeric verdict score
    painter.text(
        Pos2::new(center.x, center.y - 6.0),
        egui::Align2::CENTER_CENTER,
        format!("{score}"),
        FontId::monospace(34.0),
        accent,
    );
    painter.text(
        Pos2::new(center.x, center.y + 18.0),
        egui::Align2::CENTER_CENTER,
        "/ 100",
        FontId::proportional(11.5),
        muted_color(ui),
    );
    painter.text(
        Pos2::new(center.x, center.y + 46.0),
        egui::Align2::CENTER_CENTER,
        locale.band(band),
        FontId::proportional(12.5),
        accent,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grids_reflow_instead_of_overflowing() {
        assert_eq!(columns_for(900.0, 280.0, 8.0, 3), 3);
        assert_eq!(columns_for(640.0, 280.0, 8.0, 3), 2);
        assert_eq!(columns_for(200.0, 280.0, 8.0, 3), 1);
        assert_eq!(columns_for(5000.0, 280.0, 8.0, 3), 3);
        assert_eq!(columns_for(500.0, 280.0, 8.0, 0), 1);
    }

    #[test]
    fn long_paths_are_shortened_at_character_boundaries() {
        assert_eq!(shorten_middle("short", 10), "short");
        assert_eq!(shorten_middle("ไฟล์ภาษาไทย.exe", 9), "ไฟล์….exe");
    }
}

#[cfg(test)]
mod theme_choice {
    use super::*;

    #[test]
    fn chosen_theme_wins_over_the_system_theme() {
        let ctx = egui::Context::default();
        for system in [egui::Theme::Light, egui::Theme::Dark] {
            let input = egui::RawInput {
                system_theme: Some(system),
                ..Default::default()
            };
            ctx.run_ui(input, |_| {}).textures_delta.clear();
            for dark_mode in [true, false] {
                apply_theme(&ctx, dark_mode);
                assert_eq!(ctx.global_style().visuals.dark_mode, dark_mode);
            }
        }
    }
}

#[cfg(test)]
mod value_axis {
    use super::*;

    #[test]
    fn value_axis_has_a_few_round_marks() {
        for top in [1.0, 5.0, 10.4, 32.0, 100.0, 104.0, 47_000.0] {
            let marks = value_marks(egui_plot::GridInput {
                bounds: (-0.04 * top, top),
                base_step_size: 1.0,
            });
            assert!((3..=7).contains(&marks.len()), "{top}: {}", marks.len());
            assert_eq!(marks[0].value, 0.0);
        }
    }
}

use egui::{Color32, CornerRadius, FontId, Frame, Margin, Pos2, RichText, Stroke, Ui, Vec2};
use std::f32::consts::PI;
use winverdict_core::{ProbeStatus, Severity, VerdictBand};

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
        v
    } else {
        let mut v = egui::Visuals::light();
        v.panel_fill = Color32::from_rgb(244, 247, 250);
        v.window_fill = Color32::WHITE;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(220, 228, 238));
        v
    };

    visuals.window_corner_radius = CornerRadius::same(10);
    ctx.set_visuals(visuals);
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
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 34);
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 120),
        ))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(color));
        });
}

pub fn severity_badge(ui: &mut Ui, sev: Severity) {
    pill_badge(ui, sev.label(), severity_color(sev));
}

pub fn status_badge(ui: &mut Ui, status: ProbeStatus) {
    pill_badge(ui, status.label(), status_color(status));
}

pub fn stat_card(ui: &mut Ui, label: &str, value: &str, subtitle: &str, accent: Color32) {
    card_frame(ui).show(ui, |ui| {
        ui.set_min_width(155.0);
        ui.label(RichText::new(label).size(11.5).color(muted_color(ui)));
        ui.add_space(4.0);
        ui.label(
            RichText::new(value)
                .size(20.0)
                .strong()
                .monospace()
                .color(accent),
        );
        ui.add_space(2.0);
        ui.label(RichText::new(subtitle).size(11.0).color(muted_color(ui)));
    });
}

/// Draws a crisp circular vector arc gauge for the overall Health Verdict score.
pub fn draw_verdict_gauge(ui: &mut Ui, score: u8, band: VerdictBand) {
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
    let accent = score_color(score);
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
        band.label(),
        FontId::proportional(12.5),
        accent,
    );
    let _ = PI;
}

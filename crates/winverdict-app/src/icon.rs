use egui::IconData;

/// Generates a crisp 64x64 RGBA taskbar/titlebar icon in pure Rust:
/// dark slate rounded badge + cyan diagnostic arc + emerald verdict checkmark.
pub fn build_app_icon() -> IconData {
    const SIZE: usize = 64;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    let half = (SIZE as f32 - 1.0) * 0.5;

    for y in 0..SIZE {
        for x in 0..SIZE {
            let fx = x as f32;
            let fy = y as f32;
            let dx = fx - half;
            let dy = fy - half;
            let dist = (dx * dx + dy * dy).sqrt();

            // Rounded-square SDF (radius 13, half-extent 28)
            let qx = dx.abs() - 17.0;
            let qy = dy.abs() - 17.0;
            let outside = (qx.max(0.0).hypot(qy.max(0.0))) + qx.max(qy).min(0.0) - 13.0;

            let idx = (y * SIZE + x) * 4;
            if outside > 0.8 {
                continue;
            }

            // Base dark slate fill with subtle top-to-bottom depth
            let mut r = 15.0_f32;
            let mut g = 23.0_f32 + (1.0 - fy / SIZE as f32) * 8.0;
            let mut b = 34.0_f32 + (1.0 - fy / SIZE as f32) * 10.0;
            let mut a = ((0.8 - outside).clamp(0.0, 1.0)) * 255.0;

            // Subtle slate outer rim
            if outside > -2.0 {
                r = 38.0;
                g = 56.0;
                b = 76.0;
            }

            // Cyan diagnostic gauge ring (radius ~21, 270-degree sweep opening at bottom)
            let angle_deg = dy.atan2(dx).to_degrees();
            let in_bottom_gap = (55.0..=125.0).contains(&angle_deg);
            let ring_dist = (dist - 20.5).abs();
            if ring_dist < 2.6 && !in_bottom_gap {
                let blend = (1.0 - (ring_dist / 2.6)).clamp(0.0, 1.0);
                r = r * (1.0 - blend) + 6.0 * blend;
                g = g * (1.0 - blend) + 182.0 * blend;
                b = b * (1.0 - blend) + 212.0 * blend;
                a = 255.0;
            }

            // Crisp emerald verdict checkmark in center
            let seg1 = dist_to_segment(fx, fy, 22.0, 33.0, 29.5, 41.0);
            let seg2 = dist_to_segment(fx, fy, 29.5, 41.0, 44.0, 24.5);
            let check_d = seg1.min(seg2);
            if check_d < 3.0 {
                let blend = ((3.0 - check_d) / 1.5).clamp(0.0, 1.0);
                r = r * (1.0 - blend) + 16.0 * blend;
                g = g * (1.0 - blend) + 185.0 * blend;
                b = b * (1.0 - blend) + 129.0 * blend;
                a = 255.0;
            }

            rgba[idx] = r.clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = g.clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = b.clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = a.clamp(0.0, 255.0) as u8;
        }
    }

    IconData {
        rgba,
        width: SIZE as u32,
        height: SIZE as u32,
    }
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let abx = bx - ax;
    let aby = by - ay;
    let len_sq = abx * abx + aby * aby;
    if len_sq <= 1e-6 {
        return (px - ax).hypot(py - ay);
    }
    let t = (((px - ax) * abx + (py - ay) * aby) / len_sq).clamp(0.0, 1.0);
    let cx = ax + t * abx;
    let cy = ay + t * aby;
    (px - cx).hypot(py - cy)
}

//! Crisp painted vector country flags, signal bars, and shield glyphs.
//!
//! All artwork is drawn directly with `egui::Painter` primitives so desktop
//! flags and icons stay resolution-independent without depending on host emoji
//! font coverage.

use eframe::egui::{Color32, CornerRadius, Painter, Pos2, Rect, Shape, Stroke, Vec2};

use crate::theme::{self, alpha, mix, Tokens};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldGlyph {
    KillSwitch,
    Tun,
    SysProxy,
    TlsFragment,
    AutoReconnect,
    Bolt,
    Globe,
    Table,
    Refresh,
}

/// Signal strength tier derived from measured TCP latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalTier {
    Strong,
    Good,
    Fair,
    Weak,
    Unknown,
}

impl SignalTier {
    pub fn from_ping(ping_ms: Option<f64>) -> Self {
        match ping_ms {
            Some(ms) if (0.0..90.0).contains(&ms) => Self::Strong,
            Some(ms) if (0.0..180.0).contains(&ms) => Self::Good,
            Some(ms) if (0.0..320.0).contains(&ms) => Self::Fair,
            Some(ms) if ms >= 0.0 => Self::Weak,
            _ => Self::Unknown,
        }
    }

    pub fn active_bars(self) -> usize {
        match self {
            Self::Strong => 4,
            Self::Good => 3,
            Self::Fair => 2,
            Self::Weak => 1,
            Self::Unknown => 0,
        }
    }
}

/// Draw a circular vector country flag badge with a subtle outer bezel and
/// top highlight arc, falling back to a clean two-letter monogram when the
/// country is not in the vector table.
pub fn draw_flag_badge(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    code: Option<&str>,
    tokens: &Tokens,
) {
    let norm = code
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase());

    // Backing disc.
    let base_bg = mix(tokens.surface_hi, tokens.bg, 0.25);
    painter.circle_filled(center, radius, base_bg);

    match norm.as_deref() {
        Some("DE") => draw_h_triband(
            painter,
            center,
            radius,
            Color32::from_rgb(28, 28, 32),
            Color32::from_rgb(214, 44, 44),
            Color32::from_rgb(245, 198, 42),
        ),
        Some("NL") => draw_h_triband(
            painter,
            center,
            radius,
            Color32::from_rgb(174, 34, 46),
            Color32::from_rgb(242, 244, 248),
            Color32::from_rgb(33, 76, 152),
        ),
        Some("RU") => draw_h_triband(
            painter,
            center,
            radius,
            Color32::from_rgb(242, 244, 248),
            Color32::from_rgb(28, 72, 168),
            Color32::from_rgb(213, 43, 30),
        ),
        Some("FR") => draw_v_triband(
            painter,
            center,
            radius,
            Color32::from_rgb(24, 62, 148),
            Color32::from_rgb(244, 246, 250),
            Color32::from_rgb(218, 46, 46),
        ),
        Some("IT") => draw_v_triband(
            painter,
            center,
            radius,
            Color32::from_rgb(18, 148, 76),
            Color32::from_rgb(244, 246, 250),
            Color32::from_rgb(210, 44, 52),
        ),
        Some("FI") => draw_nordic_cross(
            painter,
            center,
            radius,
            Color32::from_rgb(244, 246, 250),
            Color32::from_rgb(22, 68, 146),
        ),
        Some("SE") => draw_nordic_cross(
            painter,
            center,
            radius,
            Color32::from_rgb(24, 98, 168),
            Color32::from_rgb(250, 204, 34),
        ),
        Some("CH") => {
            painter.circle_filled(center, radius, Color32::from_rgb(214, 40, 40));
            let arm = radius * 0.56;
            let bar = radius * 0.20;
            painter.rect_filled(
                Rect::from_center_size(center, Vec2::new(arm * 2.0, bar * 2.0)),
                CornerRadius::same(1),
                Color32::WHITE,
            );
            painter.rect_filled(
                Rect::from_center_size(center, Vec2::new(bar * 2.0, arm * 2.0)),
                CornerRadius::same(1),
                Color32::WHITE,
            );
        }
        Some("JP") => {
            painter.circle_filled(center, radius, Color32::from_rgb(246, 246, 248));
            painter.circle_filled(center, radius * 0.44, Color32::from_rgb(206, 28, 52));
        }
        Some("PL") => draw_bicolor_h(
            painter,
            center,
            radius,
            Color32::from_rgb(244, 244, 246),
            Color32::from_rgb(212, 34, 60),
        ),
        Some("SG") => {
            draw_bicolor_h(
                painter,
                center,
                radius,
                Color32::from_rgb(220, 42, 54),
                Color32::from_rgb(246, 246, 248),
            );
            let cres_c = center + Vec2::new(-radius * 0.28, -radius * 0.34);
            painter.circle_filled(cres_c, radius * 0.24, Color32::WHITE);
            painter.circle_filled(
                cres_c + Vec2::new(radius * 0.11, 0.0),
                radius * 0.21,
                Color32::from_rgb(220, 42, 54),
            );
        }
        Some("US") => {
            let red = Color32::from_rgb(198, 42, 56);
            let white = Color32::from_rgb(244, 246, 248);
            let blue = Color32::from_rgb(32, 62, 132);
            draw_h_stripes(painter, center, radius, 5, &[red, white]);
            // Canton quarter circle at top-left.
            let mut pts = vec![center];
            let steps = 14;
            for i in 0..=steps {
                let a = std::f32::consts::PI + (i as f32 / steps as f32) * std::f32::consts::FRAC_PI_2;
                pts.push(center + Vec2::new(a.cos(), a.sin()) * radius);
            }
            painter.add(Shape::convex_polygon(pts, blue, Stroke::NONE));
            painter.circle_filled(center + Vec2::new(-radius * 0.38, -radius * 0.36), 1.1, white);
            painter.circle_filled(center + Vec2::new(-radius * 0.18, -radius * 0.22), 1.1, white);
        }
        Some("GB") | Some("UK") | Some("AU") => {
            let navy = Color32::from_rgb(22, 48, 126);
            let red = Color32::from_rgb(206, 34, 48);
            let white = Color32::from_rgb(246, 248, 252);
            painter.circle_filled(center, radius, navy);
            let d = radius * 0.64;
            painter.line_segment(
                [center - Vec2::splat(d), center + Vec2::splat(d)],
                Stroke::new(radius * 0.26, white),
            );
            painter.line_segment(
                [center + Vec2::new(-d, d), center + Vec2::new(d, -d)],
                Stroke::new(radius * 0.26, white),
            );
            painter.line_segment(
                [center - Vec2::splat(d), center + Vec2::splat(d)],
                Stroke::new(radius * 0.12, red),
            );
            painter.line_segment(
                [center + Vec2::new(-d, d), center + Vec2::new(d, -d)],
                Stroke::new(radius * 0.12, red),
            );
            painter.line_segment(
                [center - Vec2::new(radius * 0.92, 0.0), center + Vec2::new(radius * 0.92, 0.0)],
                Stroke::new(radius * 0.32, white),
            );
            painter.line_segment(
                [center - Vec2::new(0.0, radius * 0.92), center + Vec2::new(0.0, radius * 0.92)],
                Stroke::new(radius * 0.32, white),
            );
            painter.line_segment(
                [center - Vec2::new(radius * 0.92, 0.0), center + Vec2::new(radius * 0.92, 0.0)],
                Stroke::new(radius * 0.16, red),
            );
            painter.line_segment(
                [center - Vec2::new(0.0, radius * 0.92), center + Vec2::new(0.0, radius * 0.92)],
                Stroke::new(radius * 0.16, red),
            );
        }
        Some("TR") => {
            painter.circle_filled(center, radius, Color32::from_rgb(212, 24, 38));
            painter.circle_filled(center - Vec2::new(radius * 0.12, 0.0), radius * 0.36, Color32::WHITE);
            painter.circle_filled(
                center + Vec2::new(radius * 0.02, 0.0),
                radius * 0.28,
                Color32::from_rgb(212, 24, 38),
            );
            painter.circle_filled(center + Vec2::new(radius * 0.34, 0.0), radius * 0.12, Color32::WHITE);
        }
        Some("AE") => {
            draw_h_triband(
                painter,
                center,
                radius,
                Color32::from_rgb(16, 134, 68),
                Color32::from_rgb(246, 246, 248),
                Color32::from_rgb(24, 24, 28),
            );
            draw_left_cap(painter, center, radius, -0.35, Color32::from_rgb(210, 32, 42));
        }
        Some("ES") => {
            draw_h_triband(
                painter,
                center,
                radius,
                Color32::from_rgb(196, 30, 42),
                Color32::from_rgb(244, 198, 36),
                Color32::from_rgb(196, 30, 42),
            );
        }
        Some("CA") => {
            draw_v_triband(
                painter,
                center,
                radius,
                Color32::from_rgb(216, 34, 42),
                Color32::from_rgb(248, 248, 250),
                Color32::from_rgb(216, 34, 42),
            );
            painter.circle_filled(center, radius * 0.22, Color32::from_rgb(216, 34, 42));
        }
        Some("IR") => {
            draw_h_triband(
                painter,
                center,
                radius,
                Color32::from_rgb(35, 159, 64),
                Color32::from_rgb(246, 246, 248),
                Color32::from_rgb(218, 0, 0),
            );
            painter.circle_filled(center, radius * 0.13, Color32::from_rgb(218, 0, 0));
        }
        Some("KR") => {
            painter.circle_filled(center, radius, Color32::from_rgb(246, 246, 250));
            draw_circle_half(painter, center, radius * 0.38, true, Color32::from_rgb(205, 46, 58));
            draw_circle_half(painter, center, radius * 0.38, false, Color32::from_rgb(0, 71, 160));
        }
        Some(other) => {
            painter.circle_filled(center, radius, alpha(tokens.accent, 0.16));
            let text: String = other.chars().take(2).collect();
            painter.text(
                center,
                eframe::egui::Align2::CENTER_CENTER,
                text,
                theme::mono((radius * 0.85).max(8.0)),
                tokens.accent_bright,
            );
        }
        None => {
            painter.circle_filled(center, radius, alpha(tokens.surface_hi, 0.9));
            let s = radius * 0.56;
            painter.circle_stroke(center, s, Stroke::new(1.1, tokens.muted));
            painter.line_segment(
                [center - Vec2::new(s, 0.0), center + Vec2::new(s, 0.0)],
                Stroke::new(0.9, alpha(tokens.muted, 0.75)),
            );
            painter.line_segment(
                [center - Vec2::new(0.0, s), center + Vec2::new(0.0, s)],
                Stroke::new(0.9, alpha(tokens.muted, 0.75)),
            );
        }
    }

    // Crisp outer rim + subtle top-left glass sheen.
    painter.circle_stroke(center, radius, Stroke::new(1.1, alpha(tokens.border, 0.95)));
    let sheen_pts: Vec<Pos2> = (0..=10)
        .map(|i| {
            let a = -std::f32::consts::PI * 0.85 + (i as f32 / 10.0) * std::f32::consts::FRAC_PI_2;
            center + Vec2::new(a.cos(), a.sin()) * (radius - 1.2)
        })
        .collect();
    painter.add(Shape::line(sheen_pts, Stroke::new(1.0, alpha(Color32::WHITE, 0.24))));
}

fn draw_h_triband(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    top: Color32,
    mid: Color32,
    bot: Color32,
) {
    draw_h_stripes(painter, center, radius, 3, &[top, mid, bot]);
}

fn draw_bicolor_h(painter: &Painter, center: Pos2, radius: f32, top: Color32, bot: Color32) {
    draw_h_stripes(painter, center, radius, 2, &[top, bot]);
}

fn draw_h_stripes(painter: &Painter, center: Pos2, radius: f32, bands: usize, palette: &[Color32]) {
    let steps = 28;
    for b in 0..bands {
        let y0_n = -1.0 + 2.0 * (b as f32 / bands as f32);
        let y1_n = -1.0 + 2.0 * ((b + 1) as f32 / bands as f32);
        let a0_r = y0_n.clamp(-1.0, 1.0).asin();
        let a1_r = y1_n.clamp(-1.0, 1.0).asin();
        let mut pts = Vec::with_capacity(steps * 2 + 2);
        for i in 0..=steps / 2 {
            let a = a0_r + (i as f32 / (steps / 2) as f32) * (a1_r - a0_r);
            pts.push(center + Vec2::new(a.cos() * radius, a.sin() * radius));
        }
        for i in 0..=steps / 2 {
            let a = (std::f32::consts::PI - a1_r)
                + (i as f32 / (steps / 2) as f32) * (a1_r - a0_r);
            pts.push(center + Vec2::new(a.cos() * radius, a.sin() * radius));
        }
        let color = palette[b % palette.len()];
        painter.add(Shape::convex_polygon(pts, color, Stroke::NONE));
    }
}

fn draw_v_triband(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    left: Color32,
    mid: Color32,
    right: Color32,
) {
    let steps = 24;
    let bands = [(-1.0f32, -0.333f32, left), (-0.333, 0.333, mid), (0.333, 1.0, right)];
    for (x0_n, x1_n, color) in bands {
        let a0 = x0_n.clamp(-1.0, 1.0).acos();
        let a1 = x1_n.clamp(-1.0, 1.0).acos();
        let mut pts = Vec::with_capacity(steps + 4);
        for i in 0..=steps / 2 {
            let a = a0 + (i as f32 / (steps / 2) as f32) * (a1 - a0);
            pts.push(center + Vec2::new(a.cos() * radius, -a.sin() * radius));
        }
        for i in 0..=steps / 2 {
            let a = a1 + (i as f32 / (steps / 2) as f32) * (a0 - a1);
            pts.push(center + Vec2::new(a.cos() * radius, a.sin() * radius));
        }
        painter.add(Shape::convex_polygon(pts, color, Stroke::NONE));
    }
}

fn draw_left_cap(painter: &Painter, center: Pos2, radius: f32, x_cut: f32, color: Color32) {
    let steps = 18;
    let a_max = x_cut.clamp(-1.0, 1.0).acos();
    let mut pts = Vec::with_capacity(steps + 2);
    for i in 0..=steps {
        let a = a_max + (i as f32 / steps as f32) * (2.0 * (std::f32::consts::PI - a_max));
        pts.push(center + Vec2::new(a.cos() * radius, -a.sin() * radius));
    }
    painter.add(Shape::convex_polygon(pts, color, Stroke::NONE));
}

fn draw_circle_half(painter: &Painter, center: Pos2, radius: f32, top: bool, color: Color32) {
    let steps = 16;
    let mut pts = Vec::with_capacity(steps + 2);
    let start = if top { std::f32::consts::PI } else { 0.0 };
    for i in 0..=steps {
        let a = start + (i as f32 / steps as f32) * std::f32::consts::PI;
        pts.push(center + Vec2::new(a.cos(), a.sin()) * radius);
    }
    painter.add(Shape::convex_polygon(pts, color, Stroke::NONE));
}

fn draw_nordic_cross(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    field: Color32,
    cross: Color32,
) {
    painter.circle_filled(center, radius, field);
    let sw = radius * 0.34;
    let cx = center.x - radius * 0.22;
    painter.line_segment(
        [Pos2::new(center.x - radius * 0.94, center.y), Pos2::new(center.x + radius * 0.94, center.y)],
        Stroke::new(sw, cross),
    );
    let dy = ((radius * radius - (cx - center.x).powi(2)).max(0.0)).sqrt() * 0.92;
    painter.line_segment(
        [Pos2::new(cx, center.y - dy), Pos2::new(cx, center.y + dy)],
        Stroke::new(sw, cross),
    );
}

/// Paint 4 ascending signal-strength bars reflecting measured TCP latency.
pub fn draw_signal_bars(painter: &Painter, rect: Rect, ping_ms: Option<f64>, tokens: &Tokens) {
    let tier = SignalTier::from_ping(ping_ms);
    let active = tier.active_bars();
    let on_color = match tier {
        SignalTier::Strong | SignalTier::Good => tokens.ok,
        SignalTier::Fair => tokens.warn,
        SignalTier::Weak => tokens.err,
        SignalTier::Unknown => alpha(tokens.muted, 0.35),
    };
    let off_color = alpha(tokens.muted, 0.24);
    let bar_w = ((rect.width() - 6.0) / 4.0).clamp(2.0, 4.0);
    let gap = 2.0;
    let total_w = bar_w * 4.0 + gap * 3.0;
    let start_x = rect.center().x - total_w * 0.5;

    for i in 0..4 {
        let frac = (i + 1) as f32 / 4.0;
        let h = (rect.height() * (0.32 + 0.68 * frac)).max(3.0);
        let x = start_x + i as f32 * (bar_w + gap);
        let bar = Rect::from_min_max(
            Pos2::new(x, rect.bottom() - h),
            Pos2::new(x + bar_w, rect.bottom()),
        );
        painter.rect_filled(
            bar,
            CornerRadius::same(1),
            if i < active { on_color } else { off_color },
        );
    }
}

/// Paint crisp custom geometric vector glyphs for shield controls and toolbars.
pub fn draw_shield_glyph(
    painter: &Painter,
    center: Pos2,
    size: f32,
    kind: ShieldGlyph,
    color: Color32,
) {
    let r = size * 0.44;
    let stroke = Stroke::new((size * 0.105).clamp(1.25, 2.0), color);
    match kind {
        ShieldGlyph::KillSwitch => {
            let pts = vec![
                Pos2::new(center.x, center.y - r),
                Pos2::new(center.x + r * 0.82, center.y - r * 0.55),
                Pos2::new(center.x + r * 0.72, center.y + r * 0.28),
                Pos2::new(center.x, center.y + r),
                Pos2::new(center.x - r * 0.72, center.y + r * 0.28),
                Pos2::new(center.x - r * 0.82, center.y - r * 0.55),
            ];
            painter.add(Shape::closed_line(pts, stroke));
            painter.line_segment(
                [Pos2::new(center.x, center.y - r * 0.38), Pos2::new(center.x, center.y + r * 0.35)],
                stroke,
            );
        }
        ShieldGlyph::Tun => {
            painter.circle_stroke(center, r * 0.85, stroke);
            painter.circle_stroke(center, r * 0.42, Stroke::new(stroke.width * 0.85, alpha(color, 0.85)));
            painter.circle_filled(center, r * 0.14, color);
        }
        ShieldGlyph::SysProxy => {
            let top = center + Vec2::new(0.0, -r * 0.68);
            let left = center + Vec2::new(-r * 0.68, r * 0.54);
            let right = center + Vec2::new(r * 0.68, r * 0.54);
            painter.line_segment([top, left], Stroke::new(stroke.width * 0.85, alpha(color, 0.75)));
            painter.line_segment([top, right], Stroke::new(stroke.width * 0.85, alpha(color, 0.75)));
            painter.line_segment([left, right], Stroke::new(stroke.width * 0.85, alpha(color, 0.75)));
            for p in [top, left, right] {
                painter.circle_filled(p, r * 0.22, color);
            }
        }
        ShieldGlyph::TlsFragment => {
            let d = r * 0.66;
            painter.line_segment(
                [Pos2::new(center.x - r * 0.85, center.y), Pos2::new(center.x - r * 0.22, center.y)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(center.x + r * 0.22, center.y), Pos2::new(center.x + r * 0.85, center.y)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(center.x - r * 0.16, center.y - d), Pos2::new(center.x + r * 0.16, center.y + d)],
                Stroke::new(stroke.width * 0.9, alpha(color, 0.75)),
            );
        }
        ShieldGlyph::AutoReconnect => {
            draw_arc(painter, center, r * 0.78, stroke, -0.4, 4.3);
            let tip = center + Vec2::new(0.0, -r * 0.78);
            painter.line_segment([tip, tip + Vec2::new(-r * 0.34, -r * 0.18)], stroke);
            painter.line_segment([tip, tip + Vec2::new(-r * 0.22, r * 0.32)], stroke);
        }
        ShieldGlyph::Bolt => {
            let pts = vec![
                Pos2::new(center.x + r * 0.18, center.y - r * 0.95),
                Pos2::new(center.x - r * 0.58, center.y + r * 0.08),
                Pos2::new(center.x - r * 0.02, center.y + r * 0.08),
                Pos2::new(center.x - r * 0.18, center.y + r * 0.95),
                Pos2::new(center.x + r * 0.58, center.y - r * 0.08),
                Pos2::new(center.x + r * 0.02, center.y - r * 0.08),
            ];
            painter.add(Shape::convex_polygon(pts, color, Stroke::NONE));
        }
        ShieldGlyph::Globe => {
            painter.circle_stroke(center, r * 0.88, stroke);
            painter.line_segment(
                [Pos2::new(center.x - r * 0.85, center.y), Pos2::new(center.x + r * 0.85, center.y)],
                Stroke::new(stroke.width * 0.85, color),
            );
            painter.line_segment(
                [Pos2::new(center.x, center.y - r * 0.85), Pos2::new(center.x, center.y + r * 0.85)],
                Stroke::new(stroke.width * 0.85, color),
            );
        }
        ShieldGlyph::Table => {
            let box_r = Rect::from_center_size(center, Vec2::splat(r * 1.65));
            painter.rect_stroke(
                box_r,
                CornerRadius::same(2),
                stroke,
                eframe::egui::StrokeKind::Inside,
            );
            painter.line_segment(
                [Pos2::new(box_r.left(), box_r.top() + box_r.height() * 0.38), Pos2::new(box_r.right(), box_r.top() + box_r.height() * 0.38)],
                Stroke::new(stroke.width * 0.85, color),
            );
            painter.line_segment(
                [Pos2::new(box_r.left() + box_r.width() * 0.40, box_r.top() + box_r.height() * 0.38), Pos2::new(box_r.left() + box_r.width() * 0.40, box_r.bottom())],
                Stroke::new(stroke.width * 0.85, color),
            );
        }
        ShieldGlyph::Refresh => {
            draw_arc(painter, center, r * 0.76, stroke, 0.35, 4.9);
            let tip = center + Vec2::new((0.35f32).cos() * r * 0.76, (0.35f32).sin() * r * 0.76);
            painter.circle_filled(tip, stroke.width * 0.9, color);
        }
    }
}

fn draw_arc(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    stroke: Stroke,
    start: f32,
    sweep: f32,
) {
    let steps = 16;
    let pts: Vec<Pos2> = (0..=steps)
        .map(|i| {
            let a = start + (i as f32 / steps as f32) * sweep;
            center + Vec2::new(a.cos(), a.sin()) * radius
        })
        .collect();
    painter.add(Shape::line(pts, stroke));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_tiers_classify_latency_honestly() {
        assert_eq!(SignalTier::from_ping(None), SignalTier::Unknown);
        assert_eq!(SignalTier::from_ping(Some(-1.0)), SignalTier::Unknown);
        assert_eq!(SignalTier::from_ping(Some(42.0)).active_bars(), 4);
        assert_eq!(SignalTier::from_ping(Some(140.0)).active_bars(), 3);
        assert_eq!(SignalTier::from_ping(Some(240.0)).active_bars(), 2);
        assert_eq!(SignalTier::from_ping(Some(600.0)).active_bars(), 1);
    }
}

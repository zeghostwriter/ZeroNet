//! The connect orb: one living control instead of a button.
//!
//! It is the phone app's orb translated to the desktop: idle it breathes
//! almost imperceptibly, while connecting it spins dashed rings around the
//! core, and while connected it breathes green with expanding pulse rings
//! and traffic particles whose speed follows the measured byte rate. With
//! animations off everything freezes in place — motion here is decoration,
//! never information the state colours do not already carry.

use eframe::egui::{self, Color32, Pos2, Rect, Stroke, Vec2};

use crate::theme::{alpha, mix, Tokens};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrbState {
    Idle,
    Connecting,
    Connected,
    Failed,
}

impl OrbState {
    pub fn label(self) -> &'static str {
        match self {
            OrbState::Idle => "Not connected",
            OrbState::Connecting => "Connecting…",
            OrbState::Connected => "Connected",
            OrbState::Failed => "Connection failed",
        }
    }
}

/// Draw the orb centred in `rect`. Returns nothing; hit-testing is the
/// caller's (the whole rect is the button).
pub fn draw_orb(
    painter: &egui::Painter,
    rect: Rect,
    tokens: &Tokens,
    state: OrbState,
    clock: f32,
    flow: f32,
    animated: bool,
) {
    let t = if animated { clock } else { 0.0 };
    let center = rect.center();
    let base_r = (rect.width().min(rect.height()) * 0.5).min(86.0);

    let core_color = match state {
        OrbState::Connected => tokens.ok,
        OrbState::Failed => tokens.err,
        _ => tokens.accent,
    };
    let ring_color = match state {
        OrbState::Connected => tokens.ok,
        OrbState::Failed => tokens.err,
        _ => tokens.accent_bright,
    };

    // A quiet halo keeps the icon atmospheric without turning it into a
    // second, oversized connect button.
    let glow = match state {
        OrbState::Connected => 0.075,
        OrbState::Connecting => 0.06,
        OrbState::Failed => 0.055,
        OrbState::Idle => 0.035,
    };
    for i in (1..=4).rev() {
        let r = base_r * (0.92 + i as f32 * 0.16);
        painter.circle_filled(center, r, alpha(core_color, glow / (i as f32 * 1.7)));
    }
    painter.circle_stroke(
        center,
        base_r * 1.22,
        Stroke::new(1.0, alpha(ring_color, 0.18)),
    );
    painter.circle_stroke(
        center,
        base_r * 1.08,
        Stroke::new(1.0, alpha(ring_color, 0.28)),
    );

    // A single moving marker gives the idle state a little life. Connecting
    // and connected states get their own more legible motion below.
    if state == OrbState::Idle {
        let angle = if animated { t * 0.34 } else { -0.9 };
        let marker = center + Vec2::new(angle.cos(), angle.sin()) * base_r * 1.22;
        painter.circle_filled(marker, 3.2, alpha(ring_color, 0.9));
    }

    // Expanding pulse rings while connected (the "signal leaving" feel).
    if state == OrbState::Connected {
        for i in 0..3 {
            let phase = if animated {
                (t * 0.32 + i as f32 / 3.0) % 1.0
            } else {
                i as f32 / 3.0
            };
            let r = base_r * (1.12 + phase * 0.85);
            painter.circle_stroke(
                center,
                r,
                Stroke::new(2.0, alpha(ring_color, (1.0 - phase) * 0.24)),
            );
        }
    }

    // Traffic particles orbiting: faster and brighter as the measured rate
    // grows. Frozen (evenly spaced) when motion is off.
    if state == OrbState::Connected && flow > 0.02 {
        let orbit_r = base_r * 1.42;
        let speed = 0.5 + flow * 2.4;
        let count = 16;
        for i in 0..count {
            let frac = i as f32 / count as f32;
            let angle = if animated {
                frac * std::f32::consts::TAU + t * speed
            } else {
                frac * std::f32::consts::TAU
            };
            let p = center + Vec2::new(angle.cos(), angle.sin()) * orbit_r;
            let tw = 0.55 + 0.45 * (angle * 3.0).sin().abs();
            painter.circle_filled(
                p,
                2.2 + flow * 1.6,
                alpha(tokens.accent_bright, (0.35 + 0.55 * flow) * tw),
            );
        }
    }

    // Connecting: two counter-rotating dashed rings.
    if state == OrbState::Connecting {
        dashed_ring(
            painter,
            center,
            base_r * 1.28,
            alpha(ring_color, 0.85),
            t * 2.1,
            2.4,
        );
        dashed_ring(
            painter,
            center,
            base_r * 1.5,
            alpha(tokens.accent, 0.4),
            -t * 1.3 + 1.7,
            2.0,
        );
    }

    // Failed: a broken red ring, still — a mistake should look like one.
    if state == OrbState::Failed {
        arc_ring(
            painter,
            center,
            base_r * 1.28,
            alpha(tokens.err, 0.8),
            2.4,
            std::f32::consts::FRAC_PI_2 + 0.5,
            std::f32::consts::TAU - 1.0,
        );
    }

    // The core stays dark and glassy; the state colour lives on its rim and
    // symbol so the visual reads as an instrument, not a solid colour blob.
    let breath = if animated {
        match state {
            OrbState::Connected => (t * 1.7).sin() * 0.035,
            OrbState::Connecting => (t * 3.0).sin() * 0.02,
            _ => (t * 0.9).sin() * 0.015,
        }
    } else {
        0.0
    };
    let core_r = base_r * 0.78 * (1.0 + breath);
    painter.circle_filled(center, core_r, mix(tokens.surface, tokens.bg, 0.22));
    painter.circle_filled(
        center,
        core_r * 0.82,
        mix(tokens.surface_hi, tokens.bg, 0.38),
    );
    painter.circle_stroke(center, core_r, Stroke::new(1.6, alpha(ring_color, 0.88)));
    painter.circle_stroke(
        center,
        core_r * 0.76,
        Stroke::new(1.0, alpha(ring_color, 0.22)),
    );

    power_glyph(painter, center, core_r * 0.84, ring_color, state);
}

/// The universal power symbol inside the core.
pub(crate) fn power_glyph(
    painter: &egui::Painter,
    center: Pos2,
    r: f32,
    color: Color32,
    state: OrbState,
) {
    let stroke = Stroke::new((r * 0.13).max(2.0), color);
    let glyph_r = r * 0.52;
    // Arc with a gap at the top where the stem sits. While connecting the
    // stem/arc rotates slowly, suggesting work in progress.
    let _ = state;
    arc_ring(
        painter,
        center + Vec2::new(0.0, r * 0.06),
        glyph_r,
        color,
        stroke.width,
        -std::f32::consts::FRAC_PI_2 + 0.62,
        std::f32::consts::TAU - 1.24,
    );
    let top = center + Vec2::new(0.0, -glyph_r - r * 0.04);
    let bottom = center + Vec2::new(0.0, -r * 0.02);
    painter.line_segment([top, bottom], stroke);
}

pub(crate) fn arc_ring(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    color: Color32,
    width: f32,
    start: f32,
    sweep: f32,
) {
    let steps = 48.max((sweep.abs() * radius / 4.0) as usize);
    let mut prev = center + Vec2::new(start.cos(), start.sin()) * radius;
    for i in 1..=steps {
        let a = start + sweep * (i as f32 / steps as f32);
        let p = center + Vec2::new(a.cos(), a.sin()) * radius;
        painter.line_segment([prev, p], Stroke::new(width, color));
        prev = p;
    }
}

pub(crate) fn dashed_ring(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    color: Color32,
    offset: f32,
    width: f32,
) {
    let dashes = 14;
    let dash = std::f32::consts::TAU / dashes as f32;
    for i in 0..dashes {
        let start = offset + i as f32 * dash;
        arc_ring(painter, center, radius, color, width, start, dash * 0.55);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_have_honest_labels() {
        assert_eq!(OrbState::Idle.label(), "Not connected");
        assert_eq!(OrbState::Connected.label(), "Connected");
        assert_eq!(OrbState::Failed.label(), "Connection failed");
    }
}

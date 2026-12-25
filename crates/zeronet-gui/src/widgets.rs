//! The window's primitives: rounded gradient cards, crisp vector icons,
//! status pills, segmented controls, switches, mini flags, and the traffic plot.
//! Every primitive takes `Tokens`; none owns a hardcoded colour.

use eframe::egui::{
    self, Align, Align2, Button, Color32, CornerRadius, Label, Layout, Pos2, Rect, RichText, Sense,
    Shape, Stroke, StrokeKind, TextWrapMode, Ui, Vec2,
};

use zeronet_tui::traffic::{Direction, TrafficStrip};

use crate::theme::{self, alpha, mix, Tokens};

// ------------------------------------------------------------ geometry -----

/// Paint a vertical linear gradient inside a smoothly rounded rectangle.
pub fn rounded_gradient_v(
    painter: &egui::Painter,
    rect: Rect,
    radius: f32,
    top: Color32,
    bottom: Color32,
) {
    let r = radius.min(rect.width() * 0.5).min(rect.height() * 0.5).max(0.0);
    let mut ring: Vec<Pos2> = Vec::with_capacity(28);
    let segs = 6usize;
    let corners = [
        (Pos2::new(rect.right() - r, rect.top() + r), -std::f32::consts::FRAC_PI_2, 0.0),
        (Pos2::new(rect.right() - r, rect.bottom() - r), 0.0, std::f32::consts::FRAC_PI_2),
        (
            Pos2::new(rect.left() + r, rect.bottom() - r),
            std::f32::consts::FRAC_PI_2,
            std::f32::consts::PI,
        ),
        (
            Pos2::new(rect.left() + r, rect.top() + r),
            std::f32::consts::PI,
            std::f32::consts::PI * 1.5,
        ),
    ];
    for (c, a0, a1) in corners {
        for i in 0..=segs {
            let t = i as f32 / segs as f32;
            let a = a0 + (a1 - a0) * t;
            ring.push(Pos2::new(c.x + a.cos() * r, c.y + a.sin() * r));
        }
    }
    let h = rect.height().max(1.0);
    let mut mesh = egui::Mesh::default();
    let center = rect.center();
    mesh.colored_vertex(center, mix(top, bottom, 0.5));
    for p in &ring {
        let t = ((p.y - rect.top()) / h).clamp(0.0, 1.0);
        mesh.colored_vertex(*p, mix(top, bottom, t));
    }
    let n = ring.len() as u32;
    for i in 0..n {
        mesh.add_triangle(0, i + 1, (i + 1) % n + 1);
    }
    painter.add(Shape::mesh(mesh));
}

/// Paint a horizontal linear gradient inside a smoothly rounded rectangle.
pub fn rounded_gradient_h(
    painter: &egui::Painter,
    rect: Rect,
    radius: f32,
    left: Color32,
    right: Color32,
) {
    let r = radius.min(rect.width() * 0.5).min(rect.height() * 0.5).max(0.0);
    let mut ring: Vec<Pos2> = Vec::with_capacity(28);
    let segs = 6usize;
    let corners = [
        (Pos2::new(rect.right() - r, rect.top() + r), -std::f32::consts::FRAC_PI_2, 0.0),
        (Pos2::new(rect.right() - r, rect.bottom() - r), 0.0, std::f32::consts::FRAC_PI_2),
        (
            Pos2::new(rect.left() + r, rect.bottom() - r),
            std::f32::consts::FRAC_PI_2,
            std::f32::consts::PI,
        ),
        (
            Pos2::new(rect.left() + r, rect.top() + r),
            std::f32::consts::PI,
            std::f32::consts::PI * 1.5,
        ),
    ];
    for (c, a0, a1) in corners {
        for i in 0..=segs {
            let t = i as f32 / segs as f32;
            let a = a0 + (a1 - a0) * t;
            ring.push(Pos2::new(c.x + a.cos() * r, c.y + a.sin() * r));
        }
    }
    let w = rect.width().max(1.0);
    let mut mesh = egui::Mesh::default();
    let center = rect.center();
    mesh.colored_vertex(center, mix(left, right, 0.5));
    for p in &ring {
        let t = ((p.x - rect.left()) / w).clamp(0.0, 1.0);
        mesh.colored_vertex(*p, mix(left, right, t));
    }
    let n = ring.len() as u32;
    for i in 0..n {
        mesh.add_triangle(0, i + 1, (i + 1) % n + 1);
    }
    painter.add(Shape::mesh(mesh));
}

// ---------------------------------------------------------------- icons ----

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Dashboard,
    Profiles,
    Ledger,
    Diagnostics,
    Settings,
    Socket,
    Globe,
    Pin,
    Clock,
    ShieldOff,
    Split,
    Dns,
    Refresh,
    ArrowRight,
    ExternalLink,
    Moon,
    Sun,
}

/// Crisp vector line icons sized to fit comfortably in a `size x size` box.
pub fn draw_icon(painter: &egui::Painter, icon: Icon, center: Pos2, size: f32, color: Color32) {
    let s = size * 0.5;
    let st = Stroke::new(1.3, color);
    let thin = Stroke::new(1.05, color);
    match icon {
        Icon::Dashboard => {
            painter.circle_stroke(center, s * 0.85, st);
            painter.line_segment(
                [
                    Pos2::new(center.x - s * 0.85, center.y),
                    Pos2::new(center.x + s * 0.85, center.y),
                ],
                thin,
            );
            let mut meridian = Vec::with_capacity(19);
            for step in 0..=18 {
                let a = step as f32 / 18.0 * std::f32::consts::TAU;
                meridian.push(Pos2::new(
                    center.x + a.sin() * s * 0.36,
                    center.y - a.cos() * s * 0.85,
                ));
            }
            painter.add(Shape::line(meridian, thin));
        }
        Icon::Profiles => {
            let doc = Rect::from_center_size(center, Vec2::new(s * 1.35, s * 1.65));
            painter.rect_stroke(doc, CornerRadius::same(2), st, StrokeKind::Inside);
            for row in [-0.32f32, 0.05, 0.42] {
                let y = center.y + s * row;
                let w = if row > 0.3 { 0.32 } else { 0.42 };
                painter.line_segment(
                    [Pos2::new(center.x - s * 0.38, y), Pos2::new(center.x + s * w, y)],
                    thin,
                );
            }
        }
        Icon::Ledger => {
            for row in [-0.45f32, 0.0, 0.45] {
                let y = center.y + s * row;
                painter.circle_filled(Pos2::new(center.x - s * 0.62, y), 1.3, color);
                painter.line_segment(
                    [Pos2::new(center.x - s * 0.28, y), Pos2::new(center.x + s * 0.72, y)],
                    st,
                );
            }
        }
        Icon::Diagnostics => {
            painter.add(Shape::line(
                vec![
                    Pos2::new(center.x - s * 0.85, center.y),
                    Pos2::new(center.x - s * 0.45, center.y),
                    Pos2::new(center.x - s * 0.2, center.y - s * 0.62),
                    Pos2::new(center.x + s * 0.1, center.y + s * 0.65),
                    Pos2::new(center.x + s * 0.38, center.y - s * 0.3),
                    Pos2::new(center.x + s * 0.56, center.y),
                    Pos2::new(center.x + s * 0.85, center.y),
                ],
                st,
            ));
        }
        Icon::Settings => {
            painter.circle_stroke(center, s * 0.34, st);
            for k in 0..8 {
                let a = k as f32 * std::f32::consts::FRAC_PI_4;
                let (sn, cs) = a.sin_cos();
                painter.line_segment(
                    [
                        Pos2::new(center.x + cs * s * 0.52, center.y + sn * s * 0.52),
                        Pos2::new(center.x + cs * s * 0.82, center.y + sn * s * 0.82),
                    ],
                    Stroke::new(1.8, color),
                );
            }
            painter.circle_stroke(center, s * 0.6, thin);
        }
        Icon::Socket => {
            painter.circle_stroke(center, s * 0.38, st);
            for k in 0..6 {
                let a = k as f32 * std::f32::consts::TAU / 6.0;
                let (sn, cs) = a.sin_cos();
                painter.line_segment(
                    [
                        Pos2::new(center.x + cs * s * 0.48, center.y + sn * s * 0.48),
                        Pos2::new(center.x + cs * s * 0.82, center.y + sn * s * 0.82),
                    ],
                    st,
                );
            }
        }
        Icon::Globe => draw_icon(painter, Icon::Dashboard, center, size, color),
        Icon::Pin => {
            let head = Pos2::new(center.x, center.y - s * 0.18);
            painter.circle_stroke(head, s * 0.46, st);
            painter.circle_filled(head, s * 0.15, color);
            painter.add(Shape::line(
                vec![
                    Pos2::new(head.x - s * 0.35, head.y + s * 0.28),
                    Pos2::new(center.x, center.y + s * 0.84),
                    Pos2::new(head.x + s * 0.35, head.y + s * 0.28),
                ],
                st,
            ));
        }
        Icon::Clock => {
            painter.circle_stroke(center, s * 0.78, st);
            painter.line_segment(
                [center, Pos2::new(center.x, center.y - s * 0.45)],
                st,
            );
            painter.line_segment(
                [center, Pos2::new(center.x + s * 0.35, center.y + s * 0.12)],
                st,
            );
        }
        Icon::ShieldOff => {
            painter.circle_stroke(center, s * 0.76, st);
            painter.line_segment(
                [
                    Pos2::new(center.x - s * 0.52, center.y - s * 0.52),
                    Pos2::new(center.x + s * 0.52, center.y + s * 0.52),
                ],
                st,
            );
        }
        Icon::Split => {
            let bot = Pos2::new(center.x, center.y + s * 0.75);
            let mid = Pos2::new(center.x, center.y + s * 0.05);
            let left = Pos2::new(center.x - s * 0.56, center.y - s * 0.62);
            let right = Pos2::new(center.x + s * 0.56, center.y - s * 0.62);
            painter.line_segment([bot, mid], st);
            painter.line_segment([mid, left], st);
            painter.line_segment([mid, right], st);
            painter.circle_filled(left, 1.8, color);
            painter.circle_filled(right, 1.8, color);
        }
        Icon::Dns => {
            for (i, h) in [0.42f32, 0.72, 0.55].iter().enumerate() {
                let x = center.x + (i as f32 - 1.0) * s * 0.5;
                painter.line_segment(
                    [
                        Pos2::new(x, center.y + s * 0.65),
                        Pos2::new(x, center.y + s * 0.65 - s * 1.4 * h),
                    ],
                    Stroke::new(1.8, color),
                );
            }
            painter.line_segment(
                [
                    Pos2::new(center.x - s * 0.75, center.y + s * 0.7),
                    Pos2::new(center.x + s * 0.75, center.y + s * 0.7),
                ],
                thin,
            );
        }
        Icon::Refresh => {
            let r = s * 0.68;
            let mut arc = Vec::with_capacity(18);
            for k in 0..=16 {
                let a = -0.35 + k as f32 / 16.0 * (std::f32::consts::TAU * 0.8);
                arc.push(Pos2::new(center.x + a.cos() * r, center.y + a.sin() * r));
            }
            if let Some(&end) = arc.first() {
                painter.line_segment([end, Pos2::new(end.x - 0.5, end.y - 4.0)], st);
                painter.line_segment([end, Pos2::new(end.x - 4.0, end.y + 0.5)], st);
            }
            painter.add(Shape::line(arc, st));
        }
        Icon::ArrowRight => {
            painter.line_segment(
                [
                    Pos2::new(center.x - s * 0.72, center.y),
                    Pos2::new(center.x + s * 0.62, center.y),
                ],
                Stroke::new(1.6, color),
            );
            painter.line_segment(
                [
                    Pos2::new(center.x + s * 0.14, center.y - s * 0.48),
                    Pos2::new(center.x + s * 0.66, center.y),
                ],
                Stroke::new(1.6, color),
            );
            painter.line_segment(
                [
                    Pos2::new(center.x + s * 0.14, center.y + s * 0.48),
                    Pos2::new(center.x + s * 0.66, center.y),
                ],
                Stroke::new(1.6, color),
            );
        }
        Icon::ExternalLink => {
            let b = Rect::from_center_size(
                center + Vec2::new(-s * 0.12, s * 0.12),
                Vec2::splat(s * 1.15),
            );
            painter.add(Shape::line(
                vec![
                    Pos2::new(b.left() + b.width() * 0.48, b.top()),
                    b.left_top(),
                    b.left_bottom(),
                    b.right_bottom(),
                    Pos2::new(b.right(), b.bottom() - b.height() * 0.48),
                ],
                thin,
            ));
            let tip = Pos2::new(center.x + s * 0.72, center.y - s * 0.72);
            painter.line_segment([center, tip], st);
            painter.line_segment([tip, Pos2::new(tip.x - s * 0.48, tip.y)], st);
            painter.line_segment([tip, Pos2::new(tip.x, tip.y + s * 0.48)], st);
        }
        Icon::Moon => {
            let mut pts = Vec::with_capacity(20);
            let r = s * 0.72;
            for k in 0..=16 {
                let a = 0.5 + k as f32 / 16.0 * (std::f32::consts::PI * 1.42);
                pts.push(Pos2::new(center.x + a.cos() * r, center.y + a.sin() * r));
            }
            let c2 = Pos2::new(center.x + r * 0.42, center.y - r * 0.25);
            for k in (0..=12).rev() {
                let a = 0.8 + k as f32 / 12.0 * (std::f32::consts::PI * 1.1);
                pts.push(Pos2::new(c2.x + a.cos() * r * 0.65, c2.y + a.sin() * r * 0.65));
            }
            painter.add(Shape::closed_line(pts, st));
        }
        Icon::Sun => {
            painter.circle_stroke(center, s * 0.36, st);
            for k in 0..8 {
                let a = k as f32 * std::f32::consts::FRAC_PI_4;
                let (sn, cs) = a.sin_cos();
                painter.line_segment(
                    [
                        Pos2::new(center.x + cs * s * 0.56, center.y + sn * s * 0.56),
                        Pos2::new(center.x + cs * s * 0.82, center.y + sn * s * 0.82),
                    ],
                    thin,
                );
            }
        }
    }
}

/// Crisp mini tricolor/band flag drawn with vector rectangles (no emoji font required).
pub fn draw_flag(painter: &egui::Painter, rect: Rect, code: &str, edge: Color32) {
    let code = code.trim().to_ascii_uppercase();
    let r = CornerRadius::same(2);
    let stripe_h = rect.height() / 3.0;
    let stripe_w = rect.width() / 3.0;
    let h3 = |c0: Color32, c1: Color32, c2: Color32| {
        painter.rect_filled(
            Rect::from_min_size(rect.min, Vec2::new(rect.width(), stripe_h + 0.5)),
            CornerRadius::ZERO,
            c0,
        );
        painter.rect_filled(
            Rect::from_min_size(
                Pos2::new(rect.left(), rect.top() + stripe_h),
                Vec2::new(rect.width(), stripe_h + 0.5),
            ),
            CornerRadius::ZERO,
            c1,
        );
        painter.rect_filled(
            Rect::from_min_size(
                Pos2::new(rect.left(), rect.top() + stripe_h * 2.0),
                Vec2::new(rect.width(), stripe_h),
            ),
            CornerRadius::ZERO,
            c2,
        );
    };
    let v3 = |c0: Color32, c1: Color32, c2: Color32| {
        painter.rect_filled(
            Rect::from_min_size(rect.min, Vec2::new(stripe_w + 0.5, rect.height())),
            CornerRadius::ZERO,
            c0,
        );
        painter.rect_filled(
            Rect::from_min_size(
                Pos2::new(rect.left() + stripe_w, rect.top()),
                Vec2::new(stripe_w + 0.5, rect.height()),
            ),
            CornerRadius::ZERO,
            c1,
        );
        painter.rect_filled(
            Rect::from_min_size(
                Pos2::new(rect.left() + stripe_w * 2.0, rect.top()),
                Vec2::new(stripe_w, rect.height()),
            ),
            CornerRadius::ZERO,
            c2,
        );
    };
    match code.as_str() {
        "NL" => h3(
            Color32::from_rgb(174, 28, 40),
            Color32::from_rgb(245, 245, 245),
            Color32::from_rgb(33, 70, 139),
        ),
        "DE" => h3(
            Color32::from_rgb(22, 22, 22),
            Color32::from_rgb(221, 0, 0),
            Color32::from_rgb(255, 206, 0),
        ),
        "FR" => v3(
            Color32::from_rgb(0, 85, 164),
            Color32::from_rgb(245, 245, 245),
            Color32::from_rgb(239, 65, 53),
        ),
        "IT" => v3(
            Color32::from_rgb(0, 146, 70),
            Color32::from_rgb(245, 245, 245),
            Color32::from_rgb(206, 43, 55),
        ),
        "BE" => v3(
            Color32::from_rgb(22, 22, 22),
            Color32::from_rgb(250, 224, 66),
            Color32::from_rgb(237, 41, 57),
        ),
        "AT" => h3(
            Color32::from_rgb(237, 41, 57),
            Color32::from_rgb(245, 245, 245),
            Color32::from_rgb(237, 41, 57),
        ),
        "RU" => h3(
            Color32::from_rgb(245, 245, 245),
            Color32::from_rgb(0, 57, 166),
            Color32::from_rgb(213, 43, 30),
        ),
        "LU" => h3(
            Color32::from_rgb(234, 24, 33),
            Color32::from_rgb(245, 245, 245),
            Color32::from_rgb(0, 161, 222),
        ),
        "PL" => {
            painter.rect_filled(
                Rect::from_min_size(rect.min, Vec2::new(rect.width(), rect.height() * 0.5)),
                CornerRadius::ZERO,
                Color32::from_rgb(245, 245, 245),
            );
            painter.rect_filled(
                Rect::from_min_size(
                    Pos2::new(rect.left(), rect.center().y),
                    Vec2::new(rect.width(), rect.height() * 0.5),
                ),
                CornerRadius::ZERO,
                Color32::from_rgb(220, 20, 60),
            );
        }
        "UA" => {
            painter.rect_filled(
                Rect::from_min_size(rect.min, Vec2::new(rect.width(), rect.height() * 0.5)),
                CornerRadius::ZERO,
                Color32::from_rgb(0, 87, 184),
            );
            painter.rect_filled(
                Rect::from_min_size(
                    Pos2::new(rect.left(), rect.center().y),
                    Vec2::new(rect.width(), rect.height() * 0.5),
                ),
                CornerRadius::ZERO,
                Color32::from_rgb(255, 215, 0),
            );
        }
        "US" => {
            painter.rect_filled(rect, r, Color32::from_rgb(178, 34, 52));
            for i in [1, 3, 5] {
                let y = rect.top() + rect.height() * (i as f32 / 7.0);
                painter.rect_filled(
                    Rect::from_min_size(
                        Pos2::new(rect.left(), y),
                        Vec2::new(rect.width(), rect.height() / 7.0),
                    ),
                    CornerRadius::ZERO,
                    Color32::from_rgb(245, 245, 245),
                );
            }
            painter.rect_filled(
                Rect::from_min_size(rect.min, Vec2::new(rect.width() * 0.44, rect.height() * 0.55)),
                CornerRadius::ZERO,
                Color32::from_rgb(60, 59, 110),
            );
        }
        "GB" => {
            painter.rect_filled(rect, r, Color32::from_rgb(1, 33, 105));
            painter.line_segment(
                [Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)],
                Stroke::new(3.0, Color32::WHITE),
            );
            painter.line_segment(
                [Pos2::new(rect.center().x, rect.top()), Pos2::new(rect.center().x, rect.bottom())],
                Stroke::new(3.0, Color32::WHITE),
            );
            painter.line_segment(
                [Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)],
                Stroke::new(1.5, Color32::from_rgb(200, 16, 46)),
            );
            painter.line_segment(
                [Pos2::new(rect.center().x, rect.top()), Pos2::new(rect.center().x, rect.bottom())],
                Stroke::new(1.5, Color32::from_rgb(200, 16, 46)),
            );
        }
        "FI" => {
            painter.rect_filled(rect, r, Color32::from_rgb(245, 245, 245));
            painter.line_segment(
                [Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)],
                Stroke::new(2.5, Color32::from_rgb(0, 47, 108)),
            );
            painter.line_segment(
                [
                    Pos2::new(rect.left() + rect.width() * 0.34, rect.top()),
                    Pos2::new(rect.left() + rect.width() * 0.34, rect.bottom()),
                ],
                Stroke::new(2.5, Color32::from_rgb(0, 47, 108)),
            );
        }
        "SE" => {
            painter.rect_filled(rect, r, Color32::from_rgb(0, 106, 167));
            painter.line_segment(
                [Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)],
                Stroke::new(2.4, Color32::from_rgb(254, 204, 2)),
            );
            painter.line_segment(
                [
                    Pos2::new(rect.left() + rect.width() * 0.34, rect.top()),
                    Pos2::new(rect.left() + rect.width() * 0.34, rect.bottom()),
                ],
                Stroke::new(2.4, Color32::from_rgb(254, 204, 2)),
            );
        }
        "CH" => {
            painter.rect_filled(rect, r, Color32::from_rgb(218, 41, 28));
            painter.line_segment(
                [
                    Pos2::new(rect.center().x - 3.5, rect.center().y),
                    Pos2::new(rect.center().x + 3.5, rect.center().y),
                ],
                Stroke::new(2.0, Color32::WHITE),
            );
            painter.line_segment(
                [
                    Pos2::new(rect.center().x, rect.center().y - 3.5),
                    Pos2::new(rect.center().x, rect.center().y + 3.5),
                ],
                Stroke::new(2.0, Color32::WHITE),
            );
        }
        "JP" => {
            painter.rect_filled(rect, r, Color32::from_rgb(245, 245, 245));
            painter.circle_filled(rect.center(), rect.height() * 0.28, Color32::from_rgb(188, 0, 45));
        }
        "TR" => {
            painter.rect_filled(rect, r, Color32::from_rgb(227, 10, 23));
            painter.circle_filled(
                Pos2::new(rect.left() + rect.width() * 0.42, rect.center().y),
                rect.height() * 0.27,
                Color32::WHITE,
            );
            painter.circle_filled(
                Pos2::new(rect.left() + rect.width() * 0.48, rect.center().y),
                rect.height() * 0.21,
                Color32::from_rgb(227, 10, 23),
            );
        }
        "IR" => h3(
            Color32::from_rgb(35, 159, 64),
            Color32::from_rgb(245, 245, 245),
            Color32::from_rgb(218, 0, 0),
        ),
        _ => {
            painter.rect_filled(rect, r, Color32::from_rgb(48, 44, 38));
            draw_icon(painter, Icon::Globe, rect.center(), rect.height() * 0.78, Color32::from_rgb(190, 178, 156));
        }
    }
    painter.rect_stroke(rect, r, Stroke::new(0.8, alpha(edge, 0.7)), StrokeKind::Inside);
}

// ---------------------------------------------------------------- cards ----

fn rounded_gradient_v_shape(rect: Rect, radius: f32, top: Color32, bottom: Color32) -> Shape {
    let r = radius.min(rect.width() * 0.5).min(rect.height() * 0.5).max(0.0);
    let mut ring: Vec<Pos2> = Vec::with_capacity(28);
    let segs = 6usize;
    let corners = [
        (Pos2::new(rect.right() - r, rect.top() + r), -std::f32::consts::FRAC_PI_2, 0.0),
        (Pos2::new(rect.right() - r, rect.bottom() - r), 0.0, std::f32::consts::FRAC_PI_2),
        (
            Pos2::new(rect.left() + r, rect.bottom() - r),
            std::f32::consts::FRAC_PI_2,
            std::f32::consts::PI,
        ),
        (
            Pos2::new(rect.left() + r, rect.top() + r),
            std::f32::consts::PI,
            std::f32::consts::PI * 1.5,
        ),
    ];
    for (c, a0, a1) in corners {
        for i in 0..=segs {
            let t = i as f32 / segs as f32;
            let a = a0 + (a1 - a0) * t;
            ring.push(Pos2::new(c.x + a.cos() * r, c.y + a.sin() * r));
        }
    }
    let h = rect.height().max(1.0);
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(rect.center(), mix(top, bottom, 0.5));
    for p in &ring {
        let t = ((p.y - rect.top()) / h).clamp(0.0, 1.0);
        mesh.colored_vertex(*p, mix(top, bottom, t));
    }
    let n = ring.len() as u32;
    for i in 0..n {
        mesh.add_triangle(0, i + 1, (i + 1) % n + 1);
    }
    Shape::mesh(mesh)
}

fn card_chrome_shapes(rect: Rect, tokens: &Tokens, radius: f32) -> Vec<Shape> {
    let mut shapes = Vec::with_capacity(3);
    shapes.push(rounded_gradient_v_shape(
        rect,
        radius,
        tokens.surface_top,
        tokens.surface,
    ));
    if tokens.is_dark {
        shapes.push(Shape::line_segment(
            [
                Pos2::new(rect.left() + radius, rect.top() + 0.75),
                Pos2::new(rect.right() - radius, rect.top() + 0.75),
            ],
            Stroke::new(1.0, alpha(Color32::WHITE, 0.06)),
        ));
    }
    shapes.push(Shape::rect_stroke(
        rect,
        CornerRadius::same(radius as u8),
        tokens.frame(),
        StrokeKind::Inside,
    ));
    shapes
}

fn paint_card_chrome(painter: &egui::Painter, rect: Rect, tokens: &Tokens, radius: f32) {
    for shape in card_chrome_shapes(rect, tokens, radius) {
        painter.add(shape);
    }
}

/// A sleek rounded card with a small-caps header and optional right note or pill badge.
pub fn card(ui: &mut Ui, tokens: &Tokens, title: &str, note: &str, add: impl FnOnce(&mut Ui)) {
    card_inner(ui, tokens, title, note, false, add);
}

/// Same card chrome, rendering `note` as an outlined rounded pill badge.
pub fn card_pill(
    ui: &mut Ui,
    tokens: &Tokens,
    title: &str,
    note: &str,
    add: impl FnOnce(&mut Ui),
) {
    card_inner(ui, tokens, title, note, true, add);
}

/// Same card chrome with an optional minimum height for aligned rows.
pub fn card_min_h(
    ui: &mut Ui,
    tokens: &Tokens,
    title: &str,
    note: &str,
    note_is_pill: bool,
    min_h: f32,
    add: impl FnOnce(&mut Ui),
) {
    let bg_slot = ui.painter().add(Shape::Noop);
    let resp = egui::Frame::new()
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(14))
        .inner_margin(egui::Margin::symmetric(18, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if min_h > 0.0 {
                ui.set_min_height((min_h - 28.0).max(0.0));
            }
            if !title.is_empty() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(title.to_uppercase())
                            .font(theme::label())
                            .color(tokens.muted),
                    );
                    if !note.is_empty() {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if note_is_pill {
                                status_pill(
                                    ui,
                                    note,
                                    if tokens.is_dark {
                                        tokens.accent_bright
                                    } else {
                                        tokens.accent
                                    },
                                    alpha(tokens.accent, if tokens.is_dark { 0.13 } else { 0.12 }),
                                    alpha(tokens.accent, if tokens.is_dark { 0.42 } else { 0.36 }),
                                );
                            } else {
                                ui.label(
                                    RichText::new(note)
                                        .font(theme::mono(10.0))
                                        .color(alpha(tokens.muted, 0.85)),
                                );
                            }
                        });
                    }
                });
                ui.add_space(8.0);
            }
            add(ui);
        });
    ui.painter().set(
        bg_slot,
        Shape::Vec(card_chrome_shapes(resp.response.rect, tokens, 14.0)),
    );
}

fn card_inner(
    ui: &mut Ui,
    tokens: &Tokens,
    title: &str,
    note: &str,
    note_is_pill: bool,
    add: impl FnOnce(&mut Ui),
) {
    card_min_h(ui, tokens, title, note, note_is_pill, 0.0, add);
}

/// Fixed-height instrument plate with the same crisp chrome as `card`.
pub fn plate_height(
    ui: &mut Ui,
    tokens: &Tokens,
    title: &str,
    note: &str,
    height: f32,
    add: impl FnOnce(&mut Ui),
) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    paint_card_chrome(painter, rect, tokens, 14.0);
    painter.text(
        rect.min + Vec2::new(18.0, 14.0),
        Align2::LEFT_TOP,
        title.to_uppercase(),
        theme::label(),
        tokens.muted,
    );
    if !note.is_empty() {
        painter.text(
            Pos2::new(rect.max.x - 18.0, rect.min.y + 14.0),
            Align2::RIGHT_TOP,
            note,
            theme::mono(10.0),
            alpha(tokens.muted, 0.82),
        );
    }
    let inner = Rect::from_min_max(
        rect.min + Vec2::new(18.0, 34.0),
        rect.max - Vec2::new(18.0, 14.0),
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(inner)
            .layout(Layout::top_down(Align::Min)),
    );
    add(&mut child);
}

// ---------------------------------------------------------------- pills ----

/// A pill of text centred in the given box (painter-only).
pub fn pill(
    painter: &egui::Painter,
    rect: Rect,
    fill: Color32,
    edge: Color32,
    text: &str,
    color: Color32,
) {
    let radius = CornerRadius::same(((rect.height() * 0.5).min(7.0)) as u8);
    painter.rect_filled(rect, radius, fill);
    painter.rect_stroke(rect, radius, Stroke::new(1.0, edge), StrokeKind::Inside);
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        theme::mono(10.0),
        color,
    );
}

/// Inline status pill badge with subtle fill and crisp 1px border.
pub fn status_pill(ui: &mut Ui, text: &str, color: Color32, fill: Color32, edge: Color32) {
    let font = theme::display(10.5);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), font.clone(), color);
    let size = Vec2::new(galley.size().x + 16.0, 22.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter();
    let radius = CornerRadius::same(11);
    painter.rect_filled(rect, radius, fill);
    painter.rect_stroke(rect, radius, Stroke::new(1.0, edge), StrokeKind::Inside);
    painter.text(rect.center(), Align2::CENTER_CENTER, text, font, color);
}

/// Compact clickable pill button with optional leading icon.
pub fn header_pill_btn(
    ui: &mut Ui,
    tokens: &Tokens,
    icon: Option<Icon>,
    label: &str,
) -> egui::Response {
    let font = theme::display(11.5);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), tokens.text_soft);
    let icon_w = if icon.is_some() { 18.0 } else { 0.0 };
    let size = Vec2::new(galley.size().x + icon_w + 22.0, 30.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let hot = resp.hovered();
    if hot {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let fill = if hot {
        mix(tokens.surface_hi, tokens.accent, 0.12)
    } else {
        tokens.surface_top
    };
    let edge = if hot {
        alpha(tokens.accent, 0.65)
    } else {
        tokens.border
    };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(8), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0, edge),
        StrokeKind::Inside,
    );
    let mut x = rect.left() + 11.0;
    if let Some(ic) = icon {
        draw_icon(
            painter,
            ic,
            Pos2::new(x + 6.0, rect.center().y),
            12.0,
            if hot { tokens.accent_bright } else { tokens.muted },
        );
        x += icon_w;
    }
    painter.text(
        Pos2::new(x, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font,
        if hot { tokens.text } else { tokens.text_soft },
    );
    resp
}

/// Square icon button (for header refresh, etc.).
pub fn icon_btn(ui: &mut Ui, tokens: &Tokens, icon: Icon, tooltip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::click());
    let hot = resp.hovered();
    if hot {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let fill = if hot {
        mix(tokens.surface_hi, tokens.accent, 0.12)
    } else {
        tokens.surface_top
    };
    let edge = if hot {
        alpha(tokens.accent, 0.65)
    } else {
        tokens.border
    };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(8), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0, edge),
        StrokeKind::Inside,
    );
    draw_icon(
        painter,
        icon,
        rect.center(),
        13.0,
        if hot { tokens.accent_bright } else { tokens.muted },
    );
    resp.on_hover_text(tooltip)
}

/// Small inline status pill with leading dot (e.g. `● Disconnected`).
pub fn dot_pill(ui: &mut Ui, text: &str, dot_color: Color32, fill: Color32, edge: Color32) {
    let font = theme::display(11.5);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), font.clone(), dot_color);
    let size = Vec2::new(galley.size().x + 34.0, 30.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(15), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(15),
        Stroke::new(1.0, edge),
        StrokeKind::Inside,
    );
    painter.circle_filled(Pos2::new(rect.left() + 13.0, rect.center().y), 3.4, dot_color);
    painter.text(
        Pos2::new(rect.left() + 23.0, rect.center().y),
        Align2::LEFT_CENTER,
        text,
        font,
        dot_color,
    );
}

// --------------------------------------------------------- detail rows -----

/// Icon + title + sub-note on the left, status pill (or clickable action pill) on the right.
pub fn detail_row(
    ui: &mut Ui,
    tokens: &Tokens,
    icon: Icon,
    title: &str,
    note: &str,
    badge: &str,
    badge_fg: Color32,
    badge_bg: Color32,
    badge_edge: Color32,
    mono_badge: bool,
    divider_below: bool,
) {
    let width = ui.available_width();
    let row_h = if note.is_empty() { 36.0 } else { 46.0 };
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, row_h), Sense::hover());
    let painter = ui.painter();
    draw_icon(
        painter,
        icon,
        Pos2::new(rect.left() + 9.0, rect.top() + 15.0),
        14.0,
        alpha(tokens.muted, 0.9),
    );
    painter.text(
        Pos2::new(rect.left() + 28.0, rect.top() + 15.0),
        Align2::LEFT_CENTER,
        title,
        theme::display(12.5),
        tokens.text,
    );
    let badge_font = if mono_badge {
        theme::mono(10.0)
    } else {
        theme::display(10.5)
    };
    let galley = painter.layout_no_wrap(badge.to_string(), badge_font.clone(), badge_fg);
    let pill_w = galley.size().x + 16.0;
    let pill_rect = Rect::from_min_size(
        Pos2::new(rect.right() - pill_w, rect.top() + 4.0),
        Vec2::new(pill_w, 22.0),
    );
    let radius = CornerRadius::same(if mono_badge { 6 } else { 11 });
    painter.rect_filled(pill_rect, radius, badge_bg);
    painter.rect_stroke(
        pill_rect,
        radius,
        Stroke::new(1.0, badge_edge),
        StrokeKind::Inside,
    );
    painter.text(
        pill_rect.center(),
        Align2::CENTER_CENTER,
        badge,
        badge_font,
        badge_fg,
    );
    if !note.is_empty() {
        let max_w = (rect.width() - 32.0).max(60.0);
        let mut g = painter.layout_no_wrap(note.to_string(), theme::display(10.2), alpha(tokens.muted, 0.78));
        if g.size().x > max_w {
            let mut cut = note.to_string();
            while !cut.is_empty() {
                cut.pop();
                g = painter.layout_no_wrap(
                    format!("{cut}..."),
                    theme::display(10.2),
                    alpha(tokens.muted, 0.78),
                );
                if g.size().x <= max_w {
                    break;
                }
            }
        }
        painter.galley(
            Pos2::new(rect.left() + 28.0, rect.top() + 27.0),
            g,
            alpha(tokens.muted, 0.78),
        );
    }
    if divider_below {
        painter.line_segment(
            [
                Pos2::new(rect.left(), rect.bottom() - 0.5),
                Pos2::new(rect.right(), rect.bottom() - 0.5),
            ],
            Stroke::new(1.0, tokens.hairline),
        );
    }
}

/// Same as `detail_row`, but the right-hand pill is clickable (returns true on click).
pub fn detail_row_action(
    ui: &mut Ui,
    tokens: &Tokens,
    icon: Icon,
    title: &str,
    note: &str,
    action_label: &str,
    id_salt: &str,
    divider_below: bool,
) -> bool {
    let width = ui.available_width();
    let row_h = if note.is_empty() { 36.0 } else { 46.0 };
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, row_h), Sense::hover());
    let font = theme::display(10.5);
    let galley = ui
        .painter()
        .layout_no_wrap(action_label.to_string(), font.clone(), tokens.text);
    let pill_w = galley.size().x + 18.0;
    let pill_rect = Rect::from_min_size(
        Pos2::new(rect.right() - pill_w, rect.top() + 4.0),
        Vec2::new(pill_w, 22.0),
    );
    let resp = ui.interact(pill_rect, egui::Id::unique(("detail-action", id_salt)), Sense::click());
    let hot = resp.hovered();
    if hot {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let painter = ui.painter();
    draw_icon(
        painter,
        icon,
        Pos2::new(rect.left() + 9.0, rect.top() + 15.0),
        14.0,
        alpha(tokens.muted, 0.9),
    );
    painter.text(
        Pos2::new(rect.left() + 28.0, rect.top() + 15.0),
        Align2::LEFT_CENTER,
        title,
        theme::display(12.5),
        tokens.text,
    );
    let fill = if hot {
        mix(tokens.surface_hi, tokens.accent, 0.22)
    } else {
        tokens.surface_hi
    };
    let edge = if hot {
        alpha(tokens.accent, 0.72)
    } else {
        tokens.border
    };
    painter.rect_filled(pill_rect, CornerRadius::same(11), fill);
    painter.rect_stroke(
        pill_rect,
        CornerRadius::same(11),
        Stroke::new(1.0, edge),
        StrokeKind::Inside,
    );
    painter.text(
        pill_rect.center(),
        Align2::CENTER_CENTER,
        action_label,
        font,
        if hot { tokens.accent_bright } else { tokens.text },
    );
    if !note.is_empty() {
        painter.text(
            Pos2::new(rect.left() + 28.0, rect.top() + 27.0),
            Align2::LEFT_TOP,
            note,
            theme::display(10.2),
            alpha(tokens.muted, 0.78),
        );
    }
    if divider_below {
        painter.line_segment(
            [
                Pos2::new(rect.left(), rect.bottom() - 0.5),
                Pos2::new(rect.right(), rect.bottom() - 0.5),
            ],
            Stroke::new(1.0, tokens.hairline),
        );
    }
    resp.clicked()
}

// ------------------------------------------------------------ controls -----

/// A row of options, one chosen. Returns true when it changed.
pub fn segmented_width<T>(
    ui: &mut Ui,
    tokens: &Tokens,
    id_salt: &str,
    current: &mut T,
    options: &[(&str, T)],
    max_width: f32,
) -> bool
where
    T: PartialEq + Copy,
{
    let height = 34.0;
    let width = ui.available_width().min(max_width);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(9), tokens.stage);
    painter.rect_stroke(
        rect,
        CornerRadius::same(9),
        tokens.frame_soft(),
        StrokeKind::Inside,
    );
    let mut changed = false;
    let step = rect.width() / options.len() as f32;
    for (index, (label, value)) in options.iter().enumerate() {
        let cell = Rect::from_min_size(
            Pos2::new(rect.left() + step * index as f32, rect.top()),
            Vec2::new(step, rect.height()),
        );
        let selected = current == value;
        let response = ui.interact(cell, egui::Id::unique((id_salt, index)), Sense::click());
        let hot = response.hovered();
        if hot {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if selected {
            let inner = cell.shrink(3.0);
            rounded_gradient_v(
                ui.painter(),
                inner,
                7.0,
                tokens.surface_hi,
                mix(tokens.surface, tokens.accent, 0.14),
            );
            ui.painter().rect_stroke(
                inner,
                CornerRadius::same(7),
                Stroke::new(1.0, alpha(tokens.accent, 0.55)),
                StrokeKind::Inside,
            );
        }
        ui.painter().text(
            cell.center(),
            Align2::CENTER_CENTER,
            *label,
            theme::display(12.0),
            if selected {
                tokens.accent_bright
            } else if hot {
                tokens.text
            } else {
                tokens.muted
            },
        );
        if response.clicked() && !selected {
            *current = *value;
            changed = true;
        }
    }
    changed
}

pub fn segmented<T>(
    ui: &mut Ui,
    tokens: &Tokens,
    id_salt: &str,
    current: &mut T,
    options: &[(&str, T)],
) -> bool
where
    T: PartialEq + Copy,
{
    segmented_width(ui, tokens, id_salt, current, options, 440.0)
}

/// Compact Dark / Light toggle with Moon & Sun vector icons for the sidebar footer.
pub fn theme_toggle(ui: &mut Ui, tokens: &Tokens, mode: &mut theme::Mode) -> bool {
    let height = 34.0;
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(9), tokens.stage);
    painter.rect_stroke(
        rect,
        CornerRadius::same(9),
        tokens.frame_soft(),
        StrokeKind::Inside,
    );
    let half = rect.width() * 0.5;
    let mut changed = false;
    for (idx, (label, val, icon)) in [
        ("Dark", theme::Mode::Dark, Icon::Moon),
        ("Light", theme::Mode::Light, Icon::Sun),
    ]
    .iter()
    .enumerate()
    {
        let cell = Rect::from_min_size(
            Pos2::new(rect.left() + half * idx as f32, rect.top()),
            Vec2::new(half, height),
        );
        let selected = mode == val;
        let resp = ui.interact(cell, egui::Id::unique(("sidebar-mode", idx)), Sense::click());
        let hot = resp.hovered();
        if hot {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let painter = ui.painter();
        if selected {
            let inner = cell.shrink(3.0);
            painter.rect_filled(inner, CornerRadius::same(6), tokens.surface_hi);
            painter.rect_stroke(
                inner,
                CornerRadius::same(6),
                Stroke::new(1.0, tokens.border),
                StrokeKind::Inside,
            );
        }
        let fg = if selected {
            tokens.text
        } else if hot {
            tokens.text_soft
        } else {
            tokens.muted
        };
        let galley = painter.layout_no_wrap(label.to_string(), theme::display(11.5), fg);
        let total_w = 16.0 + galley.size().x;
        let start_x = cell.center().x - total_w * 0.5;
        draw_icon(
            painter,
            *icon,
            Pos2::new(start_x + 6.0, cell.center().y),
            12.0,
            if selected { tokens.accent_bright } else { fg },
        );
        painter.text(
            Pos2::new(start_x + 17.0, cell.center().y),
            Align2::LEFT_CENTER,
            *label,
            theme::display(11.5),
            fg,
        );
        if resp.clicked() && !selected {
            *mode = *val;
            changed = true;
        }
    }
    changed
}

/// Primary amber-gold gradient button.
pub fn primary(ui: &mut Ui, tokens: &Tokens, label: &str) -> egui::Response {
    let font = theme::display(13.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), tokens.on_accent);
    let size = Vec2::new((galley.size().x + 32.0).max(96.0), 36.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let hot = resp.hovered();
    let down = resp.is_pointer_button_down_on();
    if hot {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let painter = ui.painter();
    let (top, bot) = if down {
        (tokens.accent, tokens.accent_dim)
    } else if hot {
        (mix(tokens.accent_bright, Color32::WHITE, 0.14), tokens.accent)
    } else {
        (tokens.accent_bright, tokens.accent_dim)
    };
    rounded_gradient_v(painter, rect, 9.0, top, bot);
    painter.rect_stroke(
        rect,
        CornerRadius::same(9),
        Stroke::new(1.0, alpha(Color32::WHITE, if tokens.is_dark { 0.22 } else { 0.35 })),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        font,
        tokens.on_accent,
    );
    resp
}

/// Full-width luminous amber-gold gradient CTA with leading arrow icon.
pub fn primary_full(ui: &mut Ui, tokens: &Tokens, label: &str) -> egui::Response {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 46.0), Sense::click());
    let hot = resp.hovered();
    let down = resp.is_pointer_button_down_on();
    if hot {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let painter = ui.painter();
    // Soft ambient amber outer halo.
    if tokens.is_dark {
        painter.rect_filled(
            rect.expand(3.0),
            CornerRadius::same(13),
            alpha(tokens.accent, if hot { 0.18 } else { 0.11 }),
        );
    }
    let (top, bot) = if down {
        (tokens.accent, tokens.accent_dim)
    } else if hot {
        (
            mix(tokens.accent_bright, Color32::WHITE, 0.14),
            mix(tokens.accent_dim, tokens.accent, 0.35),
        )
    } else {
        (tokens.accent_bright, tokens.accent_dim)
    };
    rounded_gradient_v(painter, rect, 10.0, top, bot);
    // Crisp top specular highlight line.
    painter.line_segment(
        [
            Pos2::new(rect.left() + 10.0, rect.top() + 1.0),
            Pos2::new(rect.right() - 10.0, rect.top() + 1.0),
        ],
        Stroke::new(1.0, alpha(Color32::WHITE, 0.32)),
    );
    painter.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0, alpha(tokens.on_accent, 0.25)),
        StrokeKind::Inside,
    );
    let font = theme::display(14.5);
    let galley = painter.layout_no_wrap(label.to_string(), font.clone(), tokens.on_accent);
    let total_w = 22.0 + galley.size().x;
    let x0 = rect.center().x - total_w * 0.5;
    draw_icon(
        painter,
        Icon::ArrowRight,
        Pos2::new(x0 + 6.0, rect.center().y),
        14.0,
        tokens.on_accent,
    );
    painter.text(
        Pos2::new(x0 + 21.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font,
        tokens.on_accent,
    );
    resp
}

/// Secondary bordered surface button.
pub fn secondary(ui: &mut Ui, tokens: &Tokens, label: &str) -> egui::Response {
    let text = RichText::new(label)
        .font(theme::display(12.5))
        .color(tokens.text);
    ui.add(
        Button::new(text)
            .fill(tokens.surface_hi)
            .stroke(tokens.frame())
            .corner_radius(CornerRadius::same(8))
            .min_size(Vec2::new(0.0, 32.0)),
    )
}

/// Full-width secondary button (used for Disconnect).
pub fn secondary_full(ui: &mut Ui, tokens: &Tokens, label: &str) -> egui::Response {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 46.0), Sense::click());
    let hot = resp.hovered();
    if hot {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        CornerRadius::same(10),
        if hot {
            mix(tokens.surface_hi, tokens.err, 0.14)
        } else {
            tokens.surface_hi
        },
    );
    painter.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0, if hot { alpha(tokens.err, 0.6) } else { tokens.border }),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        theme::display(14.0),
        tokens.text,
    );
    resp
}

/// Borderless button for low-stakes actions.
pub fn ghost(ui: &mut Ui, tokens: &Tokens, label: &str) -> egui::Response {
    let text = RichText::new(label)
        .font(theme::display(12.5))
        .color(tokens.muted);
    ui.add(
        Button::new(text)
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(8))
            .min_size(Vec2::new(0.0, 30.0)),
    )
}

/// Pill switch with smooth animated thumb.
pub fn switch(ui: &mut Ui, tokens: &Tokens, id_salt: &str, current: &mut bool) -> bool {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(46.0, 26.0), Sense::click());
    let on = *current;
    let t = ui
        .ctx()
        .animate_bool(egui::Id::unique(("switch", id_salt)), on);
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        CornerRadius::same(13),
        mix(tokens.surface_hi, tokens.accent, t),
    );
    painter.rect_stroke(
        rect,
        CornerRadius::same(13),
        Stroke::new(1.0, mix(tokens.border, tokens.accent_bright, t * 0.5)),
        StrokeKind::Inside,
    );
    let x0 = rect.left() + 13.0;
    let x1 = rect.right() - 13.0;
    let center = Pos2::new(x0 + (x1 - x0) * t, rect.center().y);
    painter.circle_filled(center, 8.5 + 1.0 * t, mix(tokens.muted, tokens.on_accent, t));
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if response.clicked() {
        *current = !on;
        true
    } else {
        false
    }
}

pub fn icon_image(ui: &mut Ui, id: egui::TextureId, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(size, size), Sense::hover());
    ui.painter().image(
        id,
        rect,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        Color32::WHITE,
    );
}

/// Crisp bordered key cap badge.
pub fn key_hint(ui: &mut Ui, tokens: &Tokens, label: &str) {
    let font = theme::mono(10.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), tokens.muted);
    let size = Vec2::new((galley.size().x + 10.0).max(20.0), 20.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(5), tokens.surface_hi);
    painter.rect_stroke(
        rect,
        CornerRadius::same(5),
        tokens.frame_soft(),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        font,
        tokens.muted,
    );
}

pub fn fact_row(
    ui: &mut Ui,
    tokens: &Tokens,
    label: &str,
    value: &str,
    value_color: Color32,
    note: &str,
) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(label)
                .font(theme::display(12.5))
                .color(tokens.muted),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new(value)
                    .font(theme::mono(12.0))
                    .color(value_color),
            );
        });
    });
    if !note.is_empty() {
        ui.label(
            RichText::new(note)
                .font(theme::display(10.8))
                .color(alpha(tokens.muted, 0.8)),
        );
    }
}

pub fn caption(ui: &mut Ui, tokens: &Tokens, text: &str) {
    ui.add(
        Label::new(
            RichText::new(text)
                .font(theme::display(12.0))
                .color(tokens.muted),
        )
        .wrap_mode(TextWrapMode::Wrap),
    );
}

pub fn heading(ui: &mut Ui, tokens: &Tokens, text: &str) {
    ui.label(
        RichText::new(text)
            .strong()
            .font(theme::display(24.0))
            .color(tokens.text),
    );
}

// ---------------------------------------------------------------- traffic ---

/// Upload above the axis, download below, crisp grid, rounded empty pill,
/// dashed p50/p95 lines, and hover crosshair readout.
pub fn traffic_strip(
    ui: &mut Ui,
    tokens: &Tokens,
    strip: &TrafficStrip,
    height: f32,
    _clock: f32,
    _reduced: bool,
) {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(10), tokens.stage);
    painter.rect_stroke(
        rect,
        CornerRadius::same(10),
        tokens.frame_soft(),
        StrokeKind::Inside,
    );
    let plot = rect.shrink2(Vec2::new(1.0, 1.0));
    let axis = strip.axis();
    let ceiling = axis.ceiling_bps.max(1);
    let mid = plot.center().y;
    let band = (plot.height() * 0.5 - 10.0).max(6.0);

    // Subtle vertical grid lines for chart structure.
    for k in 1..6 {
        let x = plot.left() + plot.width() * k as f32 / 6.0;
        painter.line_segment(
            [Pos2::new(x, plot.top()), Pos2::new(x, plot.bottom())],
            Stroke::new(1.0, alpha(tokens.hairline, 0.9)),
        );
    }
    // Horizontal grid lines.
    for k in 1..4 {
        let y = plot.top() + plot.height() * k as f32 / 4.0;
        if k == 2 {
            for s in Shape::dashed_line(
                &[Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
                Stroke::new(1.0, alpha(tokens.border, 0.72)),
                4.0,
                4.0,
            ) {
                painter.add(s);
            }
        } else {
            painter.line_segment(
                [Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
                Stroke::new(1.0, alpha(tokens.hairline, 0.85)),
            );
        }
    }

    let columns = strip.columns(plot.width().max(24.0) as usize);
    let step = plot.width() / columns.len().max(1) as f32;
    let bar_w = (step - 0.5).max(1.0);
    if !strip.has_data() {
        let empty = "No samples yet — Connect to start measuring traffic";
        let galley = painter.layout_no_wrap(empty.to_string(), theme::display(11.5), tokens.muted);
        let size = galley.size() + Vec2::new(26.0, 14.0);
        let plate = Rect::from_center_size(plot.center(), size);
        painter.rect_filled(plate, CornerRadius::same(8), tokens.surface_top);
        painter.rect_stroke(
            plate,
            CornerRadius::same(8),
            tokens.frame(),
            StrokeKind::Inside,
        );
        painter.text(
            plate.center(),
            Align2::CENTER_CENTER,
            empty,
            theme::display(11.5),
            tokens.muted,
        );
    }
    for (index, column) in columns.iter().enumerate() {
        if !column.has_sample {
            continue;
        }
        let x = plot.left() + step * index as f32;
        let up_h = column.up_bps as f32 / ceiling as f32 * band;
        let down_h = column.down_bps as f32 / ceiling as f32 * band;
        if up_h > 0.6 {
            painter.rect_filled(
                Rect::from_min_max(Pos2::new(x, mid - up_h), Pos2::new(x + bar_w, mid - 1.0)),
                CornerRadius::ZERO,
                alpha(tokens.accent, 0.78),
            );
        }
        if down_h > 0.6 {
            painter.rect_filled(
                Rect::from_min_max(Pos2::new(x, mid + 1.0), Pos2::new(x + bar_w, mid + down_h)),
                CornerRadius::ZERO,
                alpha(tokens.info, 0.70),
            );
        }
    }
    for (direction, color, sign) in [
        (Direction::Up, tokens.accent, -1.0),
        (Direction::Down, tokens.info, 1.0),
    ] {
        for (label, value) in [("p50", strip.p50(direction)), ("p95", strip.p95(direction))] {
            let Some(value) = value else { continue };
            if value == 0 {
                continue;
            }
            let h = value as f32 / ceiling as f32 * band;
            let y = mid + sign * h;
            for shape in Shape::dashed_line(
                &[Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
                Stroke::new(1.0, alpha(color, 0.55)),
                4.0,
                4.0,
            ) {
                painter.add(shape);
            }
            painter.text(
                Pos2::new(plot.right() - 6.0, y),
                if sign.is_sign_negative() {
                    Align2::RIGHT_BOTTOM
                } else {
                    Align2::RIGHT_TOP
                },
                format!("{label} {}", zeronet_tui::tokens::Metric::rate(value)),
                theme::mono(8.5),
                alpha(color, 0.92),
            );
        }
    }
    if ceiling > 1 {
        painter.text(
            plot.left_top() + Vec2::new(8.0, 5.0),
            Align2::LEFT_TOP,
            format!("up {}", zeronet_tui::tokens::Metric::rate(ceiling)),
            theme::mono(8.5),
            alpha(tokens.muted, 0.8),
        );
    }
    if axis.samples > 0 {
        painter.text(
            plot.left_bottom() + Vec2::new(8.0, -5.0),
            Align2::LEFT_BOTTOM,
            format!("{}s window", axis.span.as_secs()),
            theme::mono(8.5),
            alpha(tokens.muted, 0.8),
        );
    }
    if let Some(pointer) = response.hover_pos() {
        if strip.has_data() && plot.contains(pointer) {
            painter.line_segment(
                [
                    Pos2::new(pointer.x, plot.top()),
                    Pos2::new(pointer.x, plot.bottom()),
                ],
                Stroke::new(1.0, alpha(tokens.accent_bright, 0.45)),
            );
        }
    }
}

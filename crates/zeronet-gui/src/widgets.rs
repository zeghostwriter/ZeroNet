//! The window's primitives: instrument plates, segmented controls, the
//! traffic strip. Everything here takes the token set; none of it owns a
//! colour.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Pos2, Rect, Response, Sense, Stroke,
    StrokeKind, Ui, UiBuilder, Vec2,
};

use zeronet_tui::traffic::{Direction, TrafficStrip};

use crate::theme::{self, alpha, mix, Tokens};

/// A plate: a hairline box with corner ticks, a label, and room for content.
pub fn plate<R>(
    ui: &mut Ui,
    tokens: &Tokens,
    title: &str,
    note: &str,
    height: f32,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(2), tokens.surface);
    painter.rect_stroke(rect, CornerRadius::same(2), tokens.frame(), StrokeKind::Inside);
    corner_ticks(painter, rect, alpha(tokens.border, 0.9));
    painter.text(
        rect.min + Vec2::new(13.0, 10.0),
        Align2::LEFT_TOP,
        title,
        theme::label(),
        tokens.muted,
    );
    if !note.is_empty() {
        painter.text(
            Pos2::new(rect.max.x - 13.0, rect.min.y + 10.0),
            Align2::RIGHT_TOP,
            note,
            theme::label(),
            alpha(tokens.muted, 0.75),
        );
    }
    let inner = Rect::from_min_max(
        rect.min + Vec2::new(13.0, 26.0),
        rect.max - Vec2::new(13.0, 10.0),
    );
    let mut child = ui.new_child(
        UiBuilder::new()
            .max_rect(inner)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    add(&mut child)
}

/// Corner ticks: four short strokes, the mark of a drawn instrument.
pub fn corner_ticks(painter: &egui::Painter, rect: Rect, color: Color32) {
    let len = 6.0;
    let stroke = Stroke::new(1.0, color);
    for (corner, dx, dy) in [
        (rect.left_top(), 1.0, 1.0),
        (rect.right_top(), -1.0, 1.0),
        (rect.left_bottom(), 1.0, -1.0),
        (rect.right_bottom(), -1.0, -1.0),
    ] {
        painter.line_segment([corner, corner + Vec2::new(len * dx, 0.0)], stroke);
        painter.line_segment([corner, corner + Vec2::new(0.0, len * dy)], stroke);
    }
}

/// A pill of text, centred in the given box.
pub fn pill(painter: &egui::Painter, rect: Rect, fill: Color32, edge: Color32, text: &str, color: Color32) {
    painter.rect_filled(rect, CornerRadius::same((rect.height() * 0.5) as u8), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same((rect.height() * 0.5) as u8),
        Stroke::new(1.0, edge),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        theme::mono(10.5),
        color,
    );
}

/// A row of options, one of which is chosen. Returns true when it changed.
pub fn segmented<T: PartialEq + Copy>(
    ui: &mut Ui,
    tokens: &Tokens,
    id_salt: &str,
    current: &mut T,
    options: &[(&str, T)],
) -> bool {
    let height = 26.0;
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(2), tokens.bg);
    painter.rect_stroke(rect, CornerRadius::same(2), tokens.rule(), StrokeKind::Inside);
    let mut changed = false;
    let step = rect.width() / options.len() as f32;
    for (index, (label, value)) in options.iter().enumerate() {
        let cell = Rect::from_min_size(
            Pos2::new(rect.left() + step * index as f32, rect.top()),
            Vec2::new(step, rect.height()),
        );
        let selected = current == value;
        let response = ui.interact(
            cell,
            egui::Id::unique((id_salt, index)),
            Sense::click(),
        );
        let hot = response.hovered();
        if hot {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if selected {
            ui.painter().rect_filled(
                cell.shrink(3.0),
                CornerRadius::same(2),
                mix(tokens.surface, tokens.accent, if tokens.is_dark { 0.22 } else { 0.18 }),
            );
            ui.painter().rect_stroke(
                cell.shrink(3.0),
                CornerRadius::same(2),
                Stroke::new(1.0, alpha(tokens.accent, 0.7)),
                StrokeKind::Inside,
            );
        }
        ui.painter().text(
            cell.center(),
            Align2::CENTER_CENTER,
            label,
            theme::mono(10.0),
            if selected {
                tokens.text
            } else if hot {
                mix(tokens.muted, tokens.text, 0.5)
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

/// A text button that names an outcome. Returns the click.
pub fn action(
    ui: &mut Ui,
    tokens: &Tokens,
    label: &str,
    emphasis: bool,
) -> Response {
    let font = theme::mono(11.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), tokens.text);
    let size = Vec2::new(galley.size().x + 26.0, 30.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let hot = response.hovered();
    let fill = if emphasis {
        if hot {
            mix(tokens.accent, Color32::WHITE, 0.12)
        } else {
            tokens.accent
        }
    } else if hot {
        tokens.surface_hi
    } else {
        tokens.surface
    };
    let edge = if emphasis {
        tokens.accent_bright
    } else if hot {
        tokens.accent_dim
    } else {
        tokens.border
    };
    let text = if emphasis { tokens.on_accent } else { tokens.text };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(2), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(2),
        Stroke::new(1.0, edge),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        font,
        text,
    );
    if hot {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response
}

/// A key cap, drawn but not interactive.
pub fn key_hint(ui: &mut Ui, tokens: &Tokens, label: &str) {
    let font = theme::mono(9.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), tokens.muted);
    let size = Vec2::new(galley.size().x + 10.0, 16.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(2), tokens.bg);
    painter.rect_stroke(rect, CornerRadius::same(2), tokens.rule(), StrokeKind::Inside);
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        font,
        tokens.muted,
    );
}

/// The traffic strip: upload above the axis, download below it, peak per
/// column, percentile markers, and a hover readout that names the sample.
pub fn traffic_strip(
    ui: &mut Ui,
    tokens: &Tokens,
    strip: &TrafficStrip,
    height: f32,
    _clock: f32,
    _reduced: bool,
) -> Option<usize> {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(2), tokens.bg);
    painter.rect_stroke(rect, CornerRadius::same(2), tokens.rule(), StrokeKind::Inside);
    let plot = rect.shrink2(Vec2::new(1.0, 1.0));
    let axis = strip.axis();
    let ceiling = axis.ceiling_bps.max(1);
    let mid = plot.center().y;
    let band = (plot.height() * 0.5 - 12.0).max(6.0);

    // Grid: quarter marks and the axis itself.
    for k in 1..4 {
        let y = plot.top() + plot.height() * k as f32 / 4.0;
        painter.line_segment(
            [Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
            Stroke::new(1.0, alpha(tokens.border, 0.35)),
        );
    }
    painter.line_segment(
        [Pos2::new(plot.left(), mid), Pos2::new(plot.right(), mid)],
        Stroke::new(1.0, alpha(tokens.border, 0.8)),
    );

    let columns = strip.columns(plot.width().max(24.0) as usize);
    let step = plot.width() / columns.len().max(1) as f32;
    let bar_w = (step - 1.0).max(1.0);
    let mut hovered_sample = None;

    if !strip.has_data() {
        painter.text(
            Pos2::new(plot.center().x, mid - 10.0),
            Align2::CENTER_CENTER,
            "no samples yet · the axis is drawn, not a spinner",
            theme::mono(9.5),
            alpha(tokens.muted, 0.8),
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
                Rect::from_min_max(
                    Pos2::new(x, mid - up_h),
                    Pos2::new(x + bar_w, mid - 1.0),
                ),
                CornerRadius::same(0),
                alpha(tokens.accent, 0.75),
            );
        }
        if down_h > 0.6 {
            painter.rect_filled(
                Rect::from_min_max(
                    Pos2::new(x, mid + 1.0),
                    Pos2::new(x + bar_w, mid + down_h),
                ),
                CornerRadius::same(0),
                alpha(tokens.info, 0.65),
            );
        }
    }

    // Percentiles, drawn as markers rather than claimed as bars.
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
            for shape in egui::Shape::dashed_line(
                &[Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
                Stroke::new(1.0, alpha(color, 0.55)),
                4.0,
                4.0,
            ) {
                painter.add(shape);
            }
            painter.text(
                Pos2::new(plot.right() - 3.0, y + if sign < 0.0 { -2.0 } else { 2.0 }),
                if sign < 0.0 {
                    Align2::RIGHT_BOTTOM
                } else {
                    Align2::RIGHT_TOP
                },
                format!("{label} {}", zeronet_tui::tokens::Metric::rate(value)),
                theme::mono(8.0),
                alpha(color, 0.85),
            );
        }
    }

    // Ceiling and the span, in the corners.
    if ceiling > 1 {
        painter.text(
            plot.left_top() + Vec2::new(4.0, 3.0),
            Align2::LEFT_TOP,
            format!("↑ {}", zeronet_tui::tokens::Metric::rate(ceiling)),
            theme::mono(8.0),
            alpha(tokens.muted, 0.8),
        );
    }
    painter.text(
        plot.left_bottom() + Vec2::new(4.0, -3.0),
        Align2::LEFT_BOTTOM,
        if axis.samples == 0 {
            "no window yet".to_string()
        } else {
            format!("{}s window", axis.span.as_secs())
        },
        theme::mono(8.0),
        alpha(tokens.muted, 0.8),
    );

    if let Some(pointer) = response.hover_pos() {
        if plot.contains(pointer) {
            let index = ((pointer.x - plot.left()) / step).floor().max(0.0) as usize;
            let index = index.min(columns.len().saturating_sub(1));
            if let Some(column) = columns.get(index) {
                if column.has_sample {
                    hovered_sample = Some(column.first);
                }
            }
            painter.line_segment(
                [
                    Pos2::new(pointer.x, plot.top()),
                    Pos2::new(pointer.x, plot.bottom()),
                ],
                Stroke::new(1.0, alpha(tokens.text, 0.35)),
            );
        }
    }

    hovered_sample
}

/// Text along a vertical axis, rotated about its anchor. Used for the stage's
/// edge readouts: an instrument label, not decoration.
pub fn vertical(
    painter: &egui::Painter,
    anchor: Pos2,
    text: &str,
    font: FontId,
    color: Color32,
    angle: f32,
) {
    let galley = painter.layout_no_wrap(text.to_string(), font, color);
    painter.add(egui::Shape::Text(egui::epaint::TextShape {
        pos: anchor,
        galley,
        underline: Stroke::NONE,
        fallback_color: color,
        override_text_color: Some(color),
        opacity_factor: 1.0,
        angle,
    }));
}

/// A label-and-value pair, stacked, for a rail tile.
pub fn readout(ui: &mut Ui, tokens: &Tokens, label: &str, value: &str, color: Color32, note: &str) {
    ui.label(
        egui::RichText::new(label)
            .font(theme::label())
            .color(alpha(tokens.muted, 0.9)),
    );
    ui.add_space(2.0);
    ui.label(
        egui::RichText::new(value)
            .font(theme::mono(15.0))
            .color(color),
    );
    if !note.is_empty() {
        ui.add_space(1.0);
        ui.label(
            egui::RichText::new(note)
                .font(theme::mono(9.0))
                .color(alpha(tokens.muted, 0.85)),
        );
    }
}

pub fn hairline(ui: &mut Ui, tokens: &Tokens) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 1.0), Sense::hover());
    ui.painter().line_segment(
        [rect.left_center(), rect.right_center()],
        Stroke::new(1.0, tokens.hairline),
    );
}

pub fn caption(ui: &mut Ui, tokens: &Tokens, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .font(theme::mono(10.0))
            .color(tokens.muted),
    );
}

pub fn heading(ui: &mut Ui, tokens: &Tokens, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .font(FontId::proportional(21.0))
            .color(tokens.text),
    );
}

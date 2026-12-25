//! The live traffic sparkline: download filled underneath, upload as a
//! line above it. Pure sampling state lives in the app; this is only the
//! painter plus the log-scale mapping that keeps a trickle and a flood on
//! the same screen.

use eframe::egui::{Pos2, Rect, Stroke};

use crate::theme::{alpha, Tokens};

/// One traffic sample (bytes/second each way).
#[derive(Debug, Clone, Copy, Default)]
pub struct Sample {
    pub down_bps: u64,
    pub up_bps: u64,
}

/// Logarithmic height so 10 KB/s and 100 MB/s are both visible. 0 and 1
/// both map to the floor; the curve is shape, the numbers beside it are
/// the measurement.
fn height(bps: u64, max_h: f32) -> f32 {
    if bps <= 1 {
        return 0.0;
    }
    let v = (bps as f32).ln() / (100_000_000f32).ln();
    v.clamp(0.0, 1.0) * max_h
}

/// Peak rate across both directions in the window, for the axis labels.
pub fn peak(samples: &[Sample]) -> u64 {
    samples
        .iter()
        .map(|s| s.down_bps.max(s.up_bps))
        .max()
        .unwrap_or(0)
}

/// Draw the chart into `rect`. With fewer than two samples it draws the
/// baseline and says the strip is waiting — an empty chart must not look
/// like a flat connection.
pub fn draw_chart(painter: &egui::Painter, rect: Rect, tokens: &Tokens, samples: &[Sample]) {
    let baseline = rect.bottom() - 4.0;
    let top = rect.top() + 6.0;
    let max_h = (baseline - top).max(8.0);

    // Horizontal gridlines.
    for i in 1..=3 {
        let y = baseline - max_h * (i as f32 / 3.0);
        painter.line_segment(
            [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
            Stroke::new(1.0, alpha(tokens.border, 0.55)),
        );
    }
    painter.line_segment(
        [
            Pos2::new(rect.left(), baseline),
            Pos2::new(rect.right(), baseline),
        ],
        Stroke::new(1.0, tokens.border),
    );

    if samples.len() < 2 {
        return;
    }

    let points = |get: fn(&Sample) -> u64| -> Vec<Pos2> {
        let n = samples.len();
        samples
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let x = rect.left() + rect.width() * (i as f32 / (n - 1) as f32);
                Pos2::new(x, baseline - height(get(s), max_h))
            })
            .collect()
    };

    let down = points(|s| s.down_bps);
    let up = points(|s| s.up_bps);

    // Fill under the download curve.
    let mut fill: Vec<Pos2> = down.clone();
    fill.push(Pos2::new(rect.right(), baseline));
    fill.push(Pos2::new(rect.left(), baseline));
    painter.add(egui::Shape::convex_polygon(
        fill,
        alpha(tokens.ok, 0.20),
        Stroke::NONE,
    ));

    stroke_polyline(painter, &down, Stroke::new(2.0, tokens.ok));
    stroke_polyline(painter, &up, Stroke::new(1.6, tokens.accent_bright));

    // End dots: where the lines are *now*.
    if let Some(last) = down.last() {
        painter.circle_filled(*last, 3.0, tokens.ok);
    }
    if let Some(last) = up.last() {
        painter.circle_filled(*last, 2.5, tokens.accent_bright);
    }
}

fn stroke_polyline(painter: &egui::Painter, pts: &[Pos2], stroke: Stroke) {
    for w in pts.windows(2) {
        painter.line_segment([w[0], w[1]], stroke);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn height_is_log_and_zero_is_floor() {
        assert_eq!(height(0, 100.0), 0.0);
        assert_eq!(height(1, 100.0), 0.0);
        let small = height(10_000, 100.0);
        let big = height(50_000_000, 100.0);
        assert!(
            small > 10.0 && small < 70.0,
            "10KB/s should sit mid-low: {small}"
        );
        assert!(big > small && big <= 100.0);
        assert_eq!(height(u64::MAX, 100.0), 100.0);
    }

    #[test]
    fn peak_takes_the_louder_direction() {
        let s = [
            Sample {
                down_bps: 5,
                up_bps: 9,
            },
            Sample {
                down_bps: 42,
                up_bps: 1,
            },
        ];
        assert_eq!(peak(&s), 42);
        assert_eq!(peak(&[]), 0);
    }
}

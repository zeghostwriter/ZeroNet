//! The traffic strip: a sampled, decimated view of bytes per second.
//!
//! The strip never interpolates. It receives one sample per daemon tick and
//! stores exactly what arrived. When the width cannot show every sample it
//! keeps the **peak** of each column rather than an average, so a spike is
//! never smoothed out of the picture, and the legend says `peak per column`
//! so nobody has to guess which it is.
//!
//! When a session stops the last frame is frozen instead of cleared. A stopped
//! tunnel that shows its own shape is more useful than an empty panel, and it
//! is not a lie as long as the strip is labelled `frozen` with the sample
//! count and the moment it stopped.
//!
//! Samples carry an [`Instant`], not wall-clock time, so the readout is
//! expressed as an age relative to the newest sample. That keeps snapshots
//! byte-stable and avoids implying a timestamp the daemon did not send.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::tokens::Metric;

/// Columns the strip needs before it stops being a shape and starts being a
/// smear.
pub const MIN_COLUMNS: usize = 12;

/// One daemon sample. Rates, not totals: the strip draws speed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    pub at: Instant,
    pub up_bps: u64,
    pub down_bps: u64,
}

/// Why the strip is showing a stopped frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frozen {
    pub reason: String,
    pub at: Instant,
    pub samples: Vec<Sample>,
}

/// One decimated column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Column {
    /// Peak upload rate in this column's bucket.
    pub up_bps: u64,
    /// Peak download rate in this column's bucket.
    pub down_bps: u64,
    /// Index of the first sample in the bucket, so hover can name it.
    pub first: usize,
    /// Whether any sample landed in this column. Empty columns are drawn as
    /// absence, not as zero traffic.
    pub has_sample: bool,
}

/// What the strip currently represents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StripState {
    /// No sample has arrived. The axis and a flat baseline are drawn.
    Empty,
    /// Samples are arriving.
    Live,
    /// The tunnel stopped; this is the final frame.
    Frozen { reason: String, at: Instant },
}

#[derive(Debug, Clone)]
pub struct TrafficStrip {
    capacity: usize,
    samples: VecDeque<Sample>,
    frozen: Option<Frozen>,
    state: StripState,
}

impl TrafficStrip {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(MIN_COLUMNS),
            samples: VecDeque::with_capacity(capacity.max(MIN_COLUMNS)),
            frozen: None,
            state: StripState::Empty,
        }
    }

    pub fn state(&self) -> &StripState {
        &self.state
    }

    pub fn has_data(&self) -> bool {
        !self.samples.is_empty()
    }

    /// Samples currently drawn, oldest first.
    pub fn samples(&self) -> Vec<Sample> {
        self.samples.iter().copied().collect()
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Add one live sample. A sample that arrives while frozen unfreezes the
    /// strip: new data outranks the keepsake.
    pub fn push(&mut self, sample: Sample) {
        if let StripState::Frozen { .. } = self.state {
            self.frozen = None;
            self.samples.clear();
        }
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
        self.state = StripState::Live;
    }

    /// Freeze the current frame. Does nothing when there is no data: an empty
    /// strip has nothing to keep and must stay empty.
    pub fn freeze(&mut self, reason: impl Into<String>, at: Instant) -> bool {
        if self.samples.is_empty() {
            self.state = StripState::Empty;
            return false;
        }
        let reason = reason.into();
        let samples: Vec<Sample> = self.samples.iter().copied().collect();
        self.frozen = Some(Frozen {
            reason: reason.clone(),
            at,
            samples,
        });
        self.state = StripState::Frozen { reason, at };
        true
    }

    /// Go back to the empty state. Used when a new profile is chosen, so the
    /// previous profile's shape is never mistaken for this one's.
    pub fn clear(&mut self) {
        self.samples.clear();
        self.frozen = None;
        self.state = StripState::Empty;
    }

    /// Peak upload over the current frame.
    pub fn peak_up(&self) -> u64 {
        self.samples.iter().map(|s| s.up_bps).max().unwrap_or(0)
    }

    /// Peak download over the current frame.
    pub fn peak_down(&self) -> u64 {
        self.samples.iter().map(|s| s.down_bps).max().unwrap_or(0)
    }

    /// The 50th percentile of one direction, nearest rank. `None` when there
    /// is no data: a percentile of nothing is not zero, it is unknown.
    pub fn p50(&self, direction: Direction) -> Option<u64> {
        self.quantile(direction, 0.50)
    }

    /// The 95th percentile, nearest rank.
    pub fn p95(&self, direction: Direction) -> Option<u64> {
        self.quantile(direction, 0.95)
    }

    fn quantile(&self, direction: Direction, q: f64) -> Option<u64> {
        if self.samples.is_empty() {
            return None;
        }
        let mut values: Vec<u64> = self
            .samples
            .iter()
            .map(|s| match direction {
                Direction::Up => s.up_bps,
                Direction::Down => s.down_bps,
            })
            .collect();
        values.sort_unstable();
        // Nearest rank: ceil(q * n), clamped into the array.
        let rank = (q * values.len() as f64).ceil() as usize;
        let index = rank.saturating_sub(1).min(values.len() - 1);
        Some(values[index])
    }

    /// Decimate into `width` columns, keeping each bucket's peak.
    ///
    /// The newest sample is always in the last column, because the right edge
    /// of a traffic graph is "now". When there are more columns than samples
    /// the leftmost columns stay empty rather than repeating the first sample.
    pub fn columns(&self, width: usize) -> Vec<Column> {
        let width = width.max(1);
        let count = self.samples.len();
        let mut out = Vec::with_capacity(width);
        if count == 0 {
            for _ in 0..width {
                out.push(Column {
                    up_bps: 0,
                    down_bps: 0,
                    first: 0,
                    has_sample: false,
                });
            }
            return out;
        }
        if count <= width {
            // Fewer samples than columns: draw them at the right edge, where
            // "now" is, and leave the earlier columns genuinely empty.
            for column in 0..width {
                if column + count < width {
                    out.push(Column {
                        up_bps: 0,
                        down_bps: 0,
                        first: 0,
                        has_sample: false,
                    });
                    continue;
                }
                let index = column + count - width;
                let sample = self.samples[index];
                out.push(Column {
                    up_bps: sample.up_bps,
                    down_bps: sample.down_bps,
                    first: index,
                    has_sample: true,
                });
            }
            return out;
        }
        // More samples than columns: each column keeps the peak of its bucket.
        for column in 0..width {
            let start = column * count / width;
            let end = ((column + 1) * count / width).max(start + 1).min(count);
            let mut up = 0;
            let mut down = 0;
            for i in start..end {
                if let Some(sample) = self.samples.get(i) {
                    up = up.max(sample.up_bps);
                    down = down.max(sample.down_bps);
                }
            }
            out.push(Column {
                up_bps: up,
                down_bps: down,
                first: start,
                has_sample: true,
            });
        }
        out
    }

    /// One row of block glyphs, scaled against `ceiling`. Zero draws the
    /// baseline block, so absence of traffic is a line, not a gap.
    pub fn row(&self, width: usize, direction: Direction, ceiling: u64) -> String {
        const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
        let ceiling = ceiling.max(1);
        let mut out = String::with_capacity(width);
        for column in self.columns(width) {
            if !column.has_sample {
                out.push('·');
                continue;
            }
            let value = match direction {
                Direction::Up => column.up_bps,
                Direction::Down => column.down_bps,
            };
            if value == 0 {
                out.push('▁');
                continue;
            }
            let scaled = ((value as f64 / ceiling as f64) * 7.0).round() as usize;
            out.push(BARS[scaled.min(7)]);
        }
        out
    }

    /// Axis labels for the strip, always with units.
    ///
    /// The first label is the frame's own age, not a wall-clock time, because
    /// the daemon sends an instant and not a timestamp.
    pub fn axis(&self) -> Axis {
        let count = self.samples.len();
        let (newest, oldest) = match (self.samples.back(), self.samples.front()) {
            (Some(newest), Some(oldest)) => (*newest, *oldest),
            _ => {
                return Axis {
                    span: Duration::ZERO,
                    samples: 0,
                    ceiling_bps: 0,
                    ceiling_label: "0 B/s".into(),
                }
            }
        };
        let span = newest.at.saturating_duration_since(oldest.at);
        let ceiling = self.peak_up().max(self.peak_down());
        Axis {
            span,
            samples: count,
            ceiling_bps: ceiling,
            ceiling_label: Metric::rate(ceiling),
        }
    }

    /// The readout for a column under the pointer. `None` when the column
    /// holds no sample: hovering an honest gap must not invent one.
    pub fn readout(&self, column: &Column, age_of_column: Duration) -> Option<String> {
        if !column.has_sample {
            return None;
        }
        self.samples.get(column.first)?;
        let seconds = age_of_column.as_secs();
        Some(format!(
            "{seconds}s ago  in {}  out {}  peak",
            Metric::rate(column.up_bps),
            Metric::rate(column.down_bps)
        ))
    }
}

/// Which direction a row draws.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Up,
    Down,
}

/// The strip's own labels. Every number carries a unit or a count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Axis {
    pub span: Duration,
    pub samples: usize,
    pub ceiling_bps: u64,
    pub ceiling_label: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(base: Instant, ms: u64, up: u64, down: u64) -> Sample {
        Sample {
            at: base + Duration::from_millis(ms),
            up_bps: up,
            down_bps: down,
        }
    }

    #[test]
    fn an_empty_strip_reports_no_percentile_rather_than_zero() {
        let strip = TrafficStrip::new(32);
        assert_eq!(strip.state(), &StripState::Empty);
        assert_eq!(strip.p50(Direction::Down), None);
        assert_eq!(strip.p95(Direction::Up), None);
        assert_eq!(strip.axis().samples, 0);
        assert_eq!(strip.axis().ceiling_label, "0 B/s");
    }

    #[test]
    fn percentiles_use_nearest_rank_on_the_real_samples() {
        let base = Instant::now();
        let mut strip = TrafficStrip::new(32);
        for (i, value) in [10u64, 20, 30, 40, 50, 60, 70, 80, 90, 100]
            .into_iter()
            .enumerate()
        {
            strip.push(sample(base, i as u64 * 500, value, value * 2));
        }
        assert_eq!(strip.p50(Direction::Down), Some(100));
        assert_eq!(strip.p95(Direction::Down), Some(200));
        assert_eq!(strip.p95(Direction::Up), Some(100));
    }

    #[test]
    fn decimation_keeps_the_peak_not_the_average() {
        let base = Instant::now();
        let mut strip = TrafficStrip::new(64);
        for i in 0..20u64 {
            strip.push(sample(base, i * 500, if i == 7 { 9000 } else { 10 }, 0));
        }
        let columns = strip.columns(10);
        assert_eq!(columns.len(), 10);
        assert!(
            columns.iter().any(|c| c.up_bps == 9000),
            "the spike must survive decimation: {columns:?}"
        );
    }

    #[test]
    fn more_columns_than_samples_leaves_the_left_side_empty() {
        let base = Instant::now();
        let mut strip = TrafficStrip::new(16);
        strip.push(sample(base, 0, 100, 100));
        let columns = strip.columns(8);
        assert!(columns.iter().take(7).all(|c| c.up_bps == 0));
        assert_eq!(columns.last().unwrap().up_bps, 100);
    }

    #[test]
    fn freezing_keeps_the_final_frame_and_its_reason() {
        let base = Instant::now();
        let mut strip = TrafficStrip::new(16);
        strip.push(sample(base, 0, 5, 10));
        assert!(strip.freeze("engine stopped", base + Duration::from_secs(1)));
        match strip.state() {
            StripState::Frozen { reason, .. } => assert_eq!(reason, "engine stopped"),
            other => panic!("expected frozen, got {other:?}"),
        }
        assert_eq!(strip.len(), 1);
        assert_eq!(strip.p50(Direction::Down), Some(10));

        strip.push(sample(base, 2000, 1, 1));
        assert_eq!(strip.state(), &StripState::Live);
        assert_eq!(strip.len(), 1);
    }

    #[test]
    fn freezing_an_empty_strip_does_nothing() {
        let mut strip = TrafficStrip::new(16);
        assert!(!strip.freeze("engine stopped", Instant::now()));
        assert_eq!(strip.state(), &StripState::Empty);
    }

    #[test]
    fn zero_is_drawn_as_a_baseline_not_a_gap() {
        let base = Instant::now();
        let mut strip = TrafficStrip::new(16);
        strip.push(sample(base, 0, 0, 0));
        let row: Vec<char> = strip.row(6, Direction::Down, 1024).chars().collect();
        assert_eq!(row.len(), 6);
        // Five columns have no sample at all; the newest column has one, and
        // that sample is zero traffic.
        assert!(row[..5].iter().all(|c| *c == '·'));
        assert_eq!(row[5], '▁');
    }

    #[test]
    fn the_row_never_exceeds_its_width() {
        let base = Instant::now();
        let mut strip = TrafficStrip::new(64);
        for i in 0..50u64 {
            strip.push(sample(base, i * 500, i, i * 3));
        }
        for width in [1usize, 7, 12, 40, 120] {
            assert_eq!(strip.row(width, Direction::Up, 50).chars().count(), width);
        }
    }
}

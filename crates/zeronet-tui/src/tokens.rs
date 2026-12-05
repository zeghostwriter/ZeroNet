//! Design tokens, in one place.
//!
//! Every screen composes from these values. Colours live in [`crate::theme`]
//! because they are quantised per terminal; everything else lives here so a
//! spacing or motion decision is made once.
//!
//! The rules the numbers encode:
//!
//! * UI transitions never exceed 240 ms. Ambient animation runs at 900 ms
//!   because it is the globe breathing, not a response to the user.
//! * A state change is readable without motion. Motion underlines a change
//!   that the text and glyph already state.
//! * Numbers are the only thing allowed tabular alignment. [`Metric`] is the
//!   single formatter for them, so a byte count in the ledger and a byte count
//!   in the traffic strip cannot disagree about units or decimals.

use std::time::Duration;

// ---------------------------------------------------------------- spacing

/// Vertical rhythm for stacked rows.
pub const SPACE_ROW: u16 = 1;
/// Gap between a panel's border and its first line of content.
pub const SPACE_PANEL_PAD: u16 = 1;
/// Gap between two panels side by side.
pub const SPACE_COLUMN_GAP: u16 = 1;
/// Default sidebar width. Numbered labels need one more column than icons.
pub const SIDEBAR_WIDTH: u16 = 26;

// ---------------------------------------------------------------- motion

/// A state chip settling into place.
pub const MOTION_STATE: Duration = Duration::from_millis(120);
/// The longest a UI response may take before it is a bug.
pub const MOTION_UI_MAX: Duration = Duration::from_millis(240);
/// Ambient animation: the globe, the carrier pulse.
pub const MOTION_AMBIENT: Duration = Duration::from_millis(900);
/// How long a revealed secret stays readable. Three seconds, then masked.
pub const SECRET_REVEAL: Duration = Duration::from_secs(3);
/// How often the traffic strip accepts a sample. The daemon samples at 500 ms
/// while live and 5 s while idle; the strip never invents points between them.
pub const TRAFFIC_SAMPLE: Duration = Duration::from_millis(500);

/// The three named easings. TUI animation is discrete, so these map a linear
/// progress in `0.0..=1.0` onto a shaped one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Easing {
    /// Fast start, long settle. State chips and panel reveals.
    Settle,
    /// Symmetric. Progress bars and a draining tunnel.
    Even,
    /// Slow start, linear finish. Ambient drift only.
    Drift,
}

impl Easing {
    pub const ALL: [Easing; 3] = [Easing::Settle, Easing::Even, Easing::Drift];

    pub fn name(self) -> &'static str {
        match self {
            Easing::Settle => "settle",
            Easing::Even => "even",
            Easing::Drift => "drift",
        }
    }

    /// Shape a linear progress value. Always returns `0.0..=1.0`.
    pub fn apply(self, t: f32) -> f32 {
        let t = t.clamp(0.0, 1.0);
        match self {
            // cubic-out
            Easing::Settle => 1.0 - (1.0 - t).powi(3),
            Easing::Even => t,
            // sine-in
            Easing::Drift => 1.0 - (t * std::f32::consts::FRAC_PI_2).cos(),
        }
    }
}

// ---------------------------------------------------------------- data type

/// Fixed-decimals policy for every number the interface prints.
///
/// Bytes use binary units and one decimal below 10, none above, so a strip
/// label does not change width as traffic rises. Times use one decimal below
/// 10 ms and none above.
pub struct Metric;

impl Metric {
    /// `1536` becomes `1.5 KiB/s`.
    pub fn rate(bytes_per_second: u64) -> String {
        Self::bytes(bytes_per_second, "/s")
    }

    /// A byte count with binary units. Exact zero prints `0 B`.
    pub fn bytes(value: u64, suffix: &str) -> String {
        const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
        if value == 0 {
            return format!("0 B{suffix}");
        }
        let mut scaled = value as f64;
        let mut unit = 0;
        while scaled >= 1024.0 && unit + 1 < UNITS.len() {
            scaled /= 1024.0;
            unit += 1;
        }
        let number = if scaled < 10.0 && unit > 0 {
            format!("{scaled:.1}")
        } else {
            format!("{scaled:.0}")
        };
        format!("{number} {}{suffix}", UNITS[unit])
    }

    /// A duration in milliseconds, with the unit always present.
    pub fn millis(ms: f64) -> String {
        if !ms.is_finite() || ms < 0.0 {
            return "unavailable".into();
        }
        if ms < 10.0 {
            format!("{ms:.1} ms")
        } else {
            format!("{ms:.0} ms")
        }
    }

    /// A count with no unit, tabular padding left to the caller's column.
    pub fn count(value: u64) -> String {
        value.to_string()
    }

    /// A percentage, one decimal, unit present.
    pub fn percent(value: f64) -> String {
        if !value.is_finite() {
            return "unavailable".into();
        }
        format!("{value:.1}%")
    }

    /// A coarse relative age such as `3 s ago`, used only where the exact
    /// timestamp is also available on hover or in the next column.
    pub fn age(seconds: u64) -> String {
        match seconds {
            0..=1 => "just now".into(),
            2..=59 => format!("{seconds} s ago"),
            60..=3599 => format!("{} min ago", seconds / 60),
            3600..=86_399 => format!("{} h ago", seconds / 3600),
            _ => format!("{} d ago", seconds / 86_400),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_use_binary_units_and_a_fixed_width_number() {
        assert_eq!(Metric::bytes(0, ""), "0 B");
        assert_eq!(Metric::bytes(999, ""), "999 B");
        assert_eq!(Metric::bytes(1536, ""), "1.5 KiB");
        assert_eq!(Metric::bytes(10 * 1024, ""), "10 KiB");
        assert_eq!(Metric::bytes(1024 * 1024 * 1024, ""), "1.0 GiB");
        assert_eq!(Metric::rate(1536), "1.5 KiB/s");
    }

    #[test]
    fn millis_always_carry_a_unit_even_when_unknown() {
        assert_eq!(Metric::millis(4.25), "4.2 ms");
        assert_eq!(Metric::millis(42.4), "42 ms");
        assert_eq!(Metric::millis(f64::NAN), "unavailable");
        assert_eq!(Metric::millis(-1.0), "unavailable");
    }

    #[test]
    fn easings_are_clamped_and_monotonic() {
        for easing in Easing::ALL {
            assert_eq!(easing.apply(-1.0), 0.0);
            assert_eq!(easing.apply(2.0), 1.0);
            let mut last = 0.0;
            for step in 0..=20 {
                let value = easing.apply(step as f32 / 20.0);
                assert!(value >= last, "{} must not go backwards", easing.name());
                last = value;
            }
        }
    }

    #[test]
    fn ui_motion_stays_under_the_ceiling() {
        assert!(MOTION_STATE <= MOTION_UI_MAX);
        assert_eq!(MOTION_UI_MAX, Duration::from_millis(240));
        assert_eq!(MOTION_AMBIENT, Duration::from_millis(900));
    }
}

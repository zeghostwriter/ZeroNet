//! The desktop window's design tokens.
//!
//! Every colour, easing and duration the window draws with is declared here;
//! the widgets below never carry a literal colour. The dark palette is the one
//! the terminal app and the phone app share; light is derived for AA contrast
//! on paper, not by inverting the dark one.

use eframe::egui::{self, Color32, Stroke};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Dark,
    Light,
}

impl Mode {
    pub fn other(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }
}

/// The window's palette, by role.
#[derive(Clone, Copy)]
pub struct Tokens {
    pub is_dark: bool,
    pub bg: Color32,
    pub stage: Color32,
    pub surface: Color32,
    pub surface_hi: Color32,
    pub border: Color32,
    pub hairline: Color32,
    pub muted: Color32,
    pub text: Color32,
    pub accent: Color32,
    pub accent_bright: Color32,
    pub accent_dim: Color32,
    pub on_accent: Color32,
    pub ok: Color32,
    pub ok_bright: Color32,
    pub warn: Color32,
    pub err: Color32,
    pub info: Color32,
}

impl Tokens {
    pub const fn dark() -> Self {
        Self {
            is_dark: true,
            bg: Color32::from_rgb(11, 13, 16),
            stage: Color32::from_rgb(15, 18, 23),
            surface: Color32::from_rgb(22, 25, 32),
            surface_hi: Color32::from_rgb(36, 41, 52),
            border: Color32::from_rgb(45, 52, 66),
            hairline: Color32::from_rgb(30, 36, 44),
            muted: Color32::from_rgb(128, 141, 163),
            text: Color32::from_rgb(230, 236, 243),
            accent: Color32::from_rgb(245, 158, 11),
            accent_bright: Color32::from_rgb(251, 191, 36),
            accent_dim: Color32::from_rgb(146, 92, 12),
            on_accent: Color32::from_rgb(20, 14, 4),
            ok: Color32::from_rgb(16, 185, 129),
            ok_bright: Color32::from_rgb(110, 231, 183),
            warn: Color32::from_rgb(249, 115, 22),
            err: Color32::from_rgb(239, 68, 68),
            info: Color32::from_rgb(56, 152, 233),
        }
    }

    pub const fn light() -> Self {
        Self {
            is_dark: false,
            bg: Color32::from_rgb(244, 241, 234),
            stage: Color32::from_rgb(251, 249, 244),
            surface: Color32::from_rgb(252, 250, 246),
            surface_hi: Color32::from_rgb(232, 227, 216),
            border: Color32::from_rgb(203, 195, 181),
            hairline: Color32::from_rgb(222, 216, 205),
            muted: Color32::from_rgb(107, 101, 92),
            text: Color32::from_rgb(28, 26, 23),
            accent: Color32::from_rgb(166, 90, 6),
            accent_bright: Color32::from_rgb(191, 108, 8),
            accent_dim: Color32::from_rgb(214, 176, 116),
            on_accent: Color32::from_rgb(255, 250, 240),
            ok: Color32::from_rgb(4, 120, 87),
            ok_bright: Color32::from_rgb(6, 148, 106),
            warn: Color32::from_rgb(194, 65, 12),
            err: Color32::from_rgb(185, 28, 28),
            info: Color32::from_rgb(29, 78, 137),
        }
    }

    pub fn of(mode: Mode) -> Self {
        match mode {
            Mode::Dark => Self::dark(),
            Mode::Light => Self::light(),
        }
    }

    /// The colour a connection phase is drawn in.
    pub fn phase(&self, phase: zeronet_tui::machine::Phase) -> Color32 {
        use zeronet_tui::machine::Phase;
        match phase {
            Phase::Idle | Phase::Parsing | Phase::Arming | Phase::Listening => self.accent,
            Phase::Carrying => self.ok,
            Phase::Draining => self.warn,
            Phase::Stopped => self.muted,
            Phase::Failed => self.err,
        }
    }

    /// A hairline that reads as a divider, not a border.
    pub fn rule(&self) -> Stroke {
        Stroke::new(1.0, self.hairline)
    }

    pub fn frame(&self) -> Stroke {
        Stroke::new(1.0, self.border)
    }

    pub fn visuals(&self) -> egui::Visuals {
        let mut visuals = if self.is_dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.panel_fill = self.bg;
        visuals.window_fill = self.surface;
        visuals.extreme_bg_color = if self.is_dark {
            Color32::from_rgb(8, 9, 12)
        } else {
            Color32::from_rgb(255, 255, 255)
        };
        visuals.faint_bg_color = self.surface;
        visuals.override_text_color = Some(self.text);
        visuals.hyperlink_color = self.accent;
        visuals.widgets.noninteractive.bg_stroke = self.rule();
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, self.text);
        visuals.widgets.inactive.bg_fill = self.surface;
        visuals.widgets.inactive.weak_bg_fill = self.surface;
        visuals.widgets.inactive.bg_stroke = self.frame();
        visuals.widgets.hovered.bg_fill = self.surface_hi;
        visuals.widgets.hovered.weak_bg_fill = self.surface_hi;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, self.accent_dim);
        visuals.widgets.active.bg_fill = self.surface_hi;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0, self.accent);
        visuals.selection.bg_fill = if self.is_dark {
            Color32::from_rgb(74, 53, 12)
        } else {
            Color32::from_rgb(240, 214, 160)
        };
        visuals.selection.stroke = Stroke::new(1.0, self.accent);
        visuals.window_stroke = self.frame();
        visuals.window_corner_radius = egui::CornerRadius::same(3);
        visuals
    }
}

// ---------------------------------------------------------------- motion ---

/// The longest a control may take to change state.
pub const T_UI: f32 = 0.24;
/// Feedback on a press or a hover.
pub const T_FAST: f32 = 0.14;
/// Ambient movement: the globe's sway, a breath.
pub const T_AMBIENT: f32 = 0.90;

pub fn ease_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

pub fn ease_in_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    if t < 0.5 {
        4.0 * t * t * t
    } else {
        1.0 - (-2.0 * t + 2.0).powi(3) / 2.0
    }
}

pub fn ease_out_expo(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    if t >= 1.0 {
        1.0
    } else {
        1.0 - 2.0f32.powf(-10.0 * t)
    }
}

/// A frame-rate independent approach to a target: an exponential ease, so a
/// transition interrupted mid-way keeps its velocity instead of restarting.
#[derive(Clone, Copy)]
pub struct Smooth {
    value: f32,
    tau: f32,
}

impl Smooth {
    pub fn new(value: f32, tau: f32) -> Self {
        Self { value, tau }
    }

    pub fn snap(&mut self, value: f32) {
        self.value = value;
    }

    pub fn get(&self) -> f32 {
        self.value
    }

    pub fn step(&mut self, target: f32, dt: f32) -> f32 {
        let alpha = 1.0 - (-dt / self.tau.max(1.0e-4)).exp();
        self.value += (target - self.value) * alpha.clamp(0.0, 1.0);
        self.value
    }
}

/// The same easing for a colour, kept in linear-ish f32 so a phase change does
/// not flash through black.
#[derive(Clone, Copy)]
pub struct Paint {
    cur: [f32; 3],
    tau: f32,
}

impl Paint {
    pub fn new(color: Color32, tau: f32) -> Self {
        Self {
            cur: [color.r() as f32, color.g() as f32, color.b() as f32],
            tau,
        }
    }

    pub fn snap(&mut self, color: Color32) {
        self.cur = [color.r() as f32, color.g() as f32, color.b() as f32];
    }

    pub fn get(&self) -> Color32 {
        Color32::from_rgb(
            self.cur[0].clamp(0.0, 255.0) as u8,
            self.cur[1].clamp(0.0, 255.0) as u8,
            self.cur[2].clamp(0.0, 255.0) as u8,
        )
    }

    pub fn step(&mut self, target: Color32, dt: f32) -> Color32 {
        let to = [target.r() as f32, target.g() as f32, target.b() as f32];
        let alpha = 1.0 - (-dt / self.tau.max(1.0e-4)).exp();
        for i in 0..3 {
            self.cur[i] += (to[i] - self.cur[i]) * alpha.clamp(0.0, 1.0);
        }
        self.get()
    }
}

/// Mix two colours in sRGB. Good enough for tinting lines and fills.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_unmultiplied(
        f(a.r(), b.r()),
        f(a.g(), b.g()),
        f(a.b(), b.b()),
        f(a.a(), b.a()),
    )
}

pub fn alpha(color: Color32, a: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), (a.clamp(0.0, 1.0) * 255.0) as u8)
}

// --------------------------------------------------------------- type -----

pub fn label() -> egui::FontId {
    egui::FontId::monospace(9.5)
}

pub fn mono(size: f32) -> egui::FontId {
    egui::FontId::monospace(size)
}

pub fn display(size: f32) -> egui::FontId {
    egui::FontId::proportional(size)
}

pub const TRACK: &str = " ";

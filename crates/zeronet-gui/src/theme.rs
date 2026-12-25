//! The desktop window's design tokens.
//!
//! Deep obsidian charcoal paired with warm amber-gold. Every colour is assigned
//! by role: amber (`accent`) means "you can act here" or an idle/arming state.
//! Green (`ok`) is strictly reserved for measured facts — a `Carrying` phase,
//! a measured ledger row, or a passing leak check — and is never used for a
//! saved preference, a hover state, or an idle connect affordance.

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

#[derive(Clone, Copy)]
pub struct Tokens {
    pub is_dark: bool,
    pub bg: Color32,
    pub sidebar: Color32,
    pub stage: Color32,
    pub surface: Color32,
    pub surface_top: Color32,
    pub surface_hi: Color32,
    pub border: Color32,
    pub border_soft: Color32,
    pub hairline: Color32,
    pub muted: Color32,
    pub text: Color32,
    pub text_soft: Color32,
    pub accent: Color32,
    pub accent_bright: Color32,
    pub accent_dim: Color32,
    pub accent_tint: Color32,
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
            bg: Color32::from_rgb(11, 11, 10),
            sidebar: Color32::from_rgb(14, 13, 12),
            stage: Color32::from_rgb(14, 13, 11),
            surface: Color32::from_rgb(20, 18, 15),
            surface_top: Color32::from_rgb(27, 24, 20),
            surface_hi: Color32::from_rgb(33, 29, 24),
            border: Color32::from_rgb(58, 50, 36),
            border_soft: Color32::from_rgb(42, 37, 29),
            hairline: Color32::from_rgb(34, 30, 24),
            muted: Color32::from_rgb(148, 140, 126),
            text: Color32::from_rgb(244, 239, 230),
            text_soft: Color32::from_rgb(206, 198, 184),
            accent: Color32::from_rgb(242, 163, 38),
            accent_bright: Color32::from_rgb(255, 204, 88),
            accent_dim: Color32::from_rgb(196, 118, 18),
            accent_tint: Color32::from_rgb(44, 31, 14),
            on_accent: Color32::from_rgb(24, 15, 2),
            ok: Color32::from_rgb(58, 206, 114),
            ok_bright: Color32::from_rgb(122, 234, 162),
            warn: Color32::from_rgb(255, 156, 72),
            err: Color32::from_rgb(248, 98, 88),
            info: Color32::from_rgb(112, 178, 240),
        }
    }

    pub const fn light() -> Self {
        Self {
            is_dark: false,
            bg: Color32::from_rgb(245, 243, 238),
            sidebar: Color32::from_rgb(239, 236, 229),
            stage: Color32::from_rgb(237, 233, 225),
            surface: Color32::from_rgb(254, 253, 250),
            surface_top: Color32::from_rgb(255, 255, 253),
            surface_hi: Color32::from_rgb(241, 236, 226),
            border: Color32::from_rgb(214, 204, 186),
            border_soft: Color32::from_rgb(228, 220, 206),
            hairline: Color32::from_rgb(232, 226, 214),
            muted: Color32::from_rgb(108, 100, 86),
            text: Color32::from_rgb(26, 22, 16),
            text_soft: Color32::from_rgb(66, 58, 46),
            accent: Color32::from_rgb(198, 122, 10),
            accent_bright: Color32::from_rgb(236, 162, 34),
            accent_dim: Color32::from_rgb(156, 88, 0),
            accent_tint: Color32::from_rgb(251, 239, 212),
            on_accent: Color32::from_rgb(255, 252, 245),
            ok: Color32::from_rgb(16, 140, 68),
            ok_bright: Color32::from_rgb(12, 166, 78),
            warn: Color32::from_rgb(192, 92, 12),
            err: Color32::from_rgb(196, 42, 32),
            info: Color32::from_rgb(36, 106, 178),
        }
    }

    pub fn of(mode: Mode) -> Self {
        match mode {
            Mode::Dark => Self::dark(),
            Mode::Light => Self::light(),
        }
    }

    /// The colour a connection phase is drawn in. Only `Carrying` — the
    /// engine's counters moved — is green.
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

    pub fn rule(&self) -> Stroke {
        Stroke::new(1.0, self.hairline)
    }

    pub fn frame(&self) -> Stroke {
        Stroke::new(1.0, self.border)
    }

    pub fn frame_soft(&self) -> Stroke {
        Stroke::new(1.0, self.border_soft)
    }

    pub fn visuals(&self) -> egui::Visuals {
        let mut visuals = if self.is_dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.panel_fill = self.bg;
        visuals.window_fill = self.surface;
        visuals.extreme_bg_color = self.stage;
        visuals.faint_bg_color = self.surface;
        visuals.override_text_color = Some(self.text);
        visuals.hyperlink_color = self.accent_bright;
        visuals.widgets.noninteractive.bg_stroke = self.rule();
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, self.text);
        visuals.widgets.inactive.bg_fill = self.surface_hi;
        visuals.widgets.inactive.weak_bg_fill = self.surface_hi;
        visuals.widgets.inactive.bg_stroke = self.frame_soft();
        visuals.widgets.hovered.bg_fill = mix(self.surface_hi, self.accent, 0.08);
        visuals.widgets.hovered.weak_bg_fill = mix(self.surface_hi, self.accent, 0.08);
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, alpha(self.accent, 0.55));
        visuals.widgets.active.bg_fill = self.surface_hi;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0, self.accent);
        visuals.selection.bg_fill = if self.is_dark {
            Color32::from_rgb(104, 72, 16)
        } else {
            Color32::from_rgb(252, 224, 154)
        };
        visuals.selection.stroke = Stroke::new(1.0, self.accent);
        visuals.window_stroke = self.frame();
        visuals.window_corner_radius = egui::CornerRadius::same(12);
        let radius = egui::CornerRadius::same(8);
        for widget in [
            &mut visuals.widgets.inactive,
            &mut visuals.widgets.hovered,
            &mut visuals.widgets.active,
            &mut visuals.widgets.open,
            &mut visuals.widgets.noninteractive,
        ] {
            widget.corner_radius = radius;
        }
        visuals
    }
}

// ---------------------------------------------------------------- motion ---

/// An exponential ease: a transition interrupted mid-way keeps its velocity
/// instead of restarting. `tau` is the time constant in seconds.
#[derive(Clone, Copy)]
pub struct Smooth {
    value: f32,
    tau: f32,
}

impl Smooth {
    pub fn new(value: f32, tau: f32) -> Self {
        Self { value, tau }
    }

    pub fn get(&self) -> f32 {
        self.value
    }

    pub fn snap(&mut self, target: f32) {
        self.value = target;
    }

    pub fn step(&mut self, target: f32, dt: f32) -> f32 {
        let k = 1.0 - (-dt / self.tau.max(0.001)).exp();
        self.value += (target - self.value) * k;
        self.value
    }
}

/// The same easing for a colour, kept in f32 channels so a phase change
/// settles smoothly instead of snapping.
#[derive(Clone, Copy)]
pub struct Paint {
    r: f32,
    g: f32,
    b: f32,
    a: f32,
    tau: f32,
}

impl Paint {
    pub fn new(color: Color32, tau: f32) -> Self {
        Self {
            r: color.r() as f32,
            g: color.g() as f32,
            b: color.b() as f32,
            a: color.a() as f32,
            tau,
        }
    }

    pub fn get(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(
            self.r.clamp(0.0, 255.0) as u8,
            self.g.clamp(0.0, 255.0) as u8,
            self.b.clamp(0.0, 255.0) as u8,
            self.a.clamp(0.0, 255.0) as u8,
        )
    }

    pub fn step(&mut self, target: Color32, dt: f32) {
        let k = 1.0 - (-dt / self.tau.max(0.001)).exp();
        self.r += (target.r() as f32 - self.r) * k;
        self.g += (target.g() as f32 - self.g) * k;
        self.b += (target.b() as f32 - self.b) * k;
        self.a += (target.a() as f32 - self.a) * k;
    }
}

/// Mix two colours in sRGB.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    Color32::from_rgba_unmultiplied(
        (a.r() as f32 + (b.r() as f32 - a.r() as f32) * t) as u8,
        (a.g() as f32 + (b.g() as f32 - a.g() as f32) * t) as u8,
        (a.b() as f32 + (b.b() as f32 - a.b() as f32) * t) as u8,
        (a.a() as f32 + (b.a() as f32 - a.a() as f32) * t) as u8,
    )
}

pub fn alpha(color: Color32, a: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(
        color.r(),
        color.g(),
        color.b(),
        (a.clamp(0.0, 1.0) * 255.0) as u8,
    )
}

// ---------------------------------------------------------------- type -----

/// Micro-labels: section titles, breadcrumbs, card headings.
pub fn label() -> egui::FontId {
    egui::FontId::proportional(10.0)
}

/// Data text: addresses, ports, byte counts, timestamps, config bodies.
pub fn mono(size: f32) -> egui::FontId {
    egui::FontId::monospace(size)
}

/// Prose: body copy, headings, button labels.
pub fn display(size: f32) -> egui::FontId {
    egui::FontId::proportional(size)
}

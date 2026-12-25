//! Colour and type tokens.
//!
//! The palettes are the family's own: the dark ones are taken verbatim from
//! the mobile app's `ZeroPalettes` (which mirrors the terminal themes), and
//! `paper` is the terminal's light palette. One set of semantic roles, so a
//! theme is a row of values, never a scatter of literals through the views.
//!
//! The discipline the terminal taught applies here too: the accent is what
//! you can act on, green (`ok`) is reserved for things actually measured
//! (a live tunnel, a passing check), and amber/red mean what they say.

use eframe::egui::{self, Color32, FontId};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tokens {
    pub is_dark: bool,
    pub bg: Color32,
    pub surface: Color32,
    pub surface_hi: Color32,
    pub border: Color32,
    pub muted: Color32,
    pub text: Color32,
    pub accent: Color32,
    pub accent_bright: Color32,
    pub accent_dim: Color32,
    pub accent_hot: Color32,
    pub on_accent: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub err: Color32,
    pub info: Color32,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

/// Every palette the family ships, as `(settings key, display name, blurb)`.
/// The key is what `AppSettings::theme` stores, shared with the terminal.
pub const PALETTES: [(&str, &str, &str); 7] = [
    ("golden-dark", "Golden Dark", "amber on charcoal"),
    ("nightshade", "Nightshade", "violet, late-night"),
    ("arctic", "Arctic", "cool blue, calm"),
    ("sakura", "Sakura", "pink, soft"),
    ("paper", "Paper", "light theme"),
    ("contrast", "Contrast", "maximum legibility"),
    ("phosphor", "Phosphor", "green CRT, 1983"),
];

impl Tokens {
    pub fn of(key: &str) -> Self {
        match key {
            "nightshade" => Self {
                is_dark: true,
                bg: rgb(17, 15, 26),
                surface: rgb(27, 24, 40),
                surface_hi: rgb(42, 37, 62),
                border: rgb(56, 50, 84),
                muted: rgb(146, 140, 176),
                text: rgb(236, 233, 248),
                accent: rgb(139, 110, 255),
                accent_bright: rgb(176, 156, 255),
                accent_dim: rgb(84, 62, 176),
                accent_hot: rgb(214, 92, 255),
                on_accent: rgb(255, 255, 255),
                ok: rgb(29, 196, 137),
                warn: rgb(240, 164, 64),
                err: rgb(237, 85, 101),
                info: rgb(96, 170, 255),
            },
            "arctic" => Self {
                is_dark: true,
                bg: rgb(12, 17, 25),
                surface: rgb(19, 28, 40),
                surface_hi: rgb(30, 44, 62),
                border: rgb(42, 60, 84),
                muted: rgb(124, 148, 176),
                text: rgb(226, 236, 246),
                accent: rgb(56, 152, 233),
                accent_bright: rgb(125, 196, 255),
                accent_dim: rgb(30, 88, 146),
                accent_hot: rgb(45, 212, 191),
                on_accent: rgb(4, 16, 30),
                ok: rgb(34, 197, 94),
                warn: rgb(245, 158, 11),
                err: rgb(239, 68, 68),
                info: rgb(45, 212, 191),
            },
            "sakura" => Self {
                is_dark: true,
                bg: rgb(21, 15, 19),
                surface: rgb(32, 23, 29),
                surface_hi: rgb(48, 34, 44),
                border: rgb(70, 48, 62),
                muted: rgb(172, 142, 160),
                text: rgb(250, 236, 244),
                accent: rgb(244, 114, 182),
                accent_bright: rgb(251, 168, 212),
                accent_dim: rgb(150, 58, 108),
                accent_hot: rgb(255, 88, 140),
                on_accent: rgb(36, 8, 22),
                ok: rgb(52, 211, 153),
                warn: rgb(251, 146, 60),
                err: rgb(248, 80, 80),
                info: rgb(129, 140, 248),
            },
            "paper" => Self {
                is_dark: false,
                bg: rgb(244, 241, 234),
                surface: rgb(252, 250, 246),
                surface_hi: rgb(230, 225, 214),
                border: rgb(200, 193, 180),
                muted: rgb(112, 104, 94),
                text: rgb(32, 30, 28),
                accent: rgb(166, 90, 6),
                accent_bright: rgb(206, 120, 14),
                accent_dim: rgb(214, 184, 140),
                accent_hot: rgb(190, 68, 10),
                on_accent: rgb(255, 255, 255),
                ok: rgb(3, 124, 80),
                warn: rgb(172, 72, 6),
                err: rgb(196, 40, 40),
                info: rgb(28, 100, 182),
            },
            "contrast" => Self {
                is_dark: true,
                bg: rgb(0, 0, 0),
                surface: rgb(10, 10, 10),
                surface_hi: rgb(44, 44, 44),
                border: rgb(128, 128, 128),
                muted: rgb(190, 190, 190),
                text: rgb(255, 255, 255),
                accent: rgb(255, 214, 0),
                accent_bright: rgb(255, 240, 110),
                accent_dim: rgb(150, 126, 0),
                accent_hot: rgb(255, 160, 0),
                on_accent: rgb(0, 0, 0),
                ok: rgb(0, 230, 118),
                warn: rgb(255, 160, 0),
                err: rgb(255, 82, 82),
                info: rgb(64, 196, 255),
            },
            "phosphor" => Self {
                is_dark: true,
                bg: rgb(4, 12, 6),
                surface: rgb(8, 22, 11),
                surface_hi: rgb(14, 38, 19),
                border: rgb(28, 66, 36),
                muted: rgb(96, 168, 116),
                text: rgb(196, 255, 210),
                accent: rgb(52, 230, 120),
                accent_bright: rgb(110, 255, 165),
                accent_dim: rgb(26, 110, 60),
                accent_hot: rgb(70, 255, 190),
                on_accent: rgb(2, 16, 5),
                ok: rgb(64, 230, 140),
                warn: rgb(230, 180, 52),
                err: rgb(255, 92, 80),
                info: rgb(80, 200, 230),
            },
            // "golden-dark" and anything unrecognised.
            _ => Self {
                is_dark: true,
                bg: rgb(9, 12, 17),
                surface: rgb(17, 23, 31),
                surface_hi: rgb(27, 36, 47),
                border: rgb(42, 54, 68),
                muted: rgb(157, 171, 188),
                text: rgb(239, 244, 249),
                accent: rgb(238, 181, 74),
                accent_bright: rgb(255, 211, 128),
                accent_dim: rgb(119, 83, 28),
                accent_hot: rgb(239, 132, 83),
                on_accent: rgb(27, 20, 9),
                ok: rgb(54, 211, 161),
                warn: rgb(240, 174, 77),
                err: rgb(255, 105, 116),
                info: rgb(92, 177, 245),
            },
        }
    }

    /// Hand these tokens to egui so built-in widgets (scrollbars, text
    /// fields, sliders) dress themselves in the same colours.
    pub fn visuals(&self) -> egui::Visuals {
        let mut v = if self.is_dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        v.panel_fill = self.bg;
        v.window_fill = self.surface;
        v.faint_bg_color = self.surface;
        v.extreme_bg_color = self.surface_hi;
        v.selection.bg_fill = self.accent;
        v.selection.stroke = egui::Stroke::new(1.0, self.on_accent);
        v.hyperlink_color = self.accent_bright;
        v.widgets.noninteractive.bg_fill = self.surface;
        v.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, self.muted);
        v.widgets.inactive.bg_fill = self.surface_hi;
        v.widgets.inactive.weak_bg_fill = self.surface_hi;
        v.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, self.text);
        v.widgets.hovered.bg_fill = self.surface_hi;
        v.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, self.text);
        v.widgets.active.bg_fill = self.accent_dim;
        v.widgets.active.fg_stroke = egui::Stroke::new(1.0, self.text);
        v.widgets.open.bg_fill = self.surface_hi;
        v.widgets.open.fg_stroke = egui::Stroke::new(1.0, self.text);
        v
    }
}

/// Blend two colours, `t` of the way from `a` to `b`.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let lerp = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_unmultiplied(
        lerp(a.r(), b.r()),
        lerp(a.g(), b.g()),
        lerp(a.b(), b.b()),
        lerp(a.a(), b.a()),
    )
}

/// `color` at `alpha` (0..1), replacing its stored alpha.
pub fn alpha(c: Color32, a: f32) -> Color32 {
    let a = (a.clamp(0.0, 1.0) * 255.0).round() as u8;
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

pub fn display(size: f32) -> FontId {
    FontId::proportional(size)
}

pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}

pub fn label() -> FontId {
    FontId::proportional(10.5)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_named_palette_resolves() {
        for (key, _, _) in PALETTES {
            let t = Tokens::of(key);
            assert_ne!(t.bg, t.text, "{key} bg must differ from text");
            assert_ne!(t.accent, t.bg, "{key} accent must differ from bg");
        }
        // Unknown keys fall back to golden-dark rather than panicking: a
        // hand-edited settings row must not brick the window.
        assert_eq!(
            Tokens::of("nonsense").accent,
            Tokens::of("golden-dark").accent
        );
        assert!(!Tokens::of("paper").is_dark);
    }

    #[test]
    fn mix_and_alpha_stay_in_bounds() {
        let a = rgb(0, 0, 0);
        let b = rgb(255, 255, 255);
        assert_eq!(mix(a, b, 0.0), a);
        assert_eq!(mix(a, b, 1.0), b);
        assert_eq!(mix(a, b, 5.0), b);
        assert_eq!(alpha(b, 0.5).a(), 128);
        assert_eq!(alpha(b, 2.0).a(), 255);
    }
}

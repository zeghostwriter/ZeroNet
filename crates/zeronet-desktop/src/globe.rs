//! Interactive 3D orthographic globe connect button for ZeroNet Desktop.
//!
//! Renders Natural Earth coastlines, a 15° graticule, a great-circle route
//! arc toward the active profile's inferred country, state-coded telemetry
//! rings, and a centered glassy power hub so the whole globe acts as the
//! primary connect button.

use std::collections::HashMap;
use std::sync::OnceLock;

use eframe::egui::{self, Align2, Color32, CornerRadius, Pos2, Rect, Shape, Stroke, StrokeKind, Vec2};

use crate::orb::{self, OrbState};
use crate::theme::{self, alpha, mix, Tokens};

const LAND: &[u8] = include_bytes!("../assets/globe/land.bin");
const COUNTRIES: &str = include_str!("../assets/globe/countries.txt");
const DEG: f32 = std::f32::consts::PI / 180.0;

/// Origin point on the globe (public constant, never reads host location).
pub const HOME: (f32, f32) = (35.7, 51.4);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobeStyle {
    Wireframe,
    Ink,
    Orb,
}

impl GlobeStyle {
    pub const ALL: [(GlobeStyle, &'static str); 3] = [
        (GlobeStyle::Wireframe, "3D Wireframe"),
        (GlobeStyle::Ink, "3D Atlas"),
        (GlobeStyle::Orb, "Kinetic Shield"),
    ];

    pub fn from_key(key: &str) -> Self {
        match key.trim().to_ascii_lowercase().as_str() {
            "ink" => GlobeStyle::Ink,
            "orb" => GlobeStyle::Orb,
            _ => GlobeStyle::Wireframe,
        }
    }

    pub fn as_key(self) -> &'static str {
        match self {
            GlobeStyle::Wireframe => "wireframe",
            GlobeStyle::Ink => "ink",
            GlobeStyle::Orb => "orb",
        }
    }
}

pub struct Polylines {
    pub xyz: Vec<[f32; 3]>,
    pub starts: Vec<usize>,
}

impl Polylines {
    pub fn lines(&self) -> impl Iterator<Item = &[[f32; 3]]> + '_ {
        (0..self.starts.len().saturating_sub(1))
            .map(move |k| &self.xyz[self.starts[k]..self.starts[k + 1]])
    }
}

pub struct GlobeData {
    pub coast: Polylines,
    pub graticule: Polylines,
    countries: HashMap<&'static str, (f32, f32)>,
}

impl GlobeData {
    pub fn load() -> &'static Self {
        static DATA: OnceLock<GlobeData> = OnceLock::new();
        DATA.get_or_init(|| GlobeData {
            coast: decode_land(LAND),
            graticule: graticule(),
            countries: decode_countries(COUNTRIES),
        })
    }

    pub fn country(&self, code: &str) -> Option<(f32, f32)> {
        let key = code.trim().to_ascii_uppercase();
        self.countries.get(key.as_str()).copied()
    }
}

fn decode_countries(text: &str) -> HashMap<&'static str, (f32, f32)> {
    let leaked: &'static str = Box::leak(text.to_string().into_boxed_str());
    let mut map = HashMap::new();
    for line in leaked.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(code), Some(lat), Some(lon)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(lat), Ok(lon)) = (lat.parse::<f32>(), lon.parse::<f32>()) else {
            continue;
        };
        map.insert(code, (lat, lon));
    }
    map
}

fn decode_land(bytes: &[u8]) -> Polylines {
    let mut xyz = Vec::with_capacity(4096);
    let mut starts = Vec::with_capacity(256);
    let mut at = 0usize;
    let read_u16 = |at: &mut usize| -> u16 {
        let v = u16::from_le_bytes([bytes[*at], bytes[*at + 1]]);
        *at += 2;
        v
    };
    let read_i16 = |at: &mut usize| -> i16 {
        let v = i16::from_le_bytes([bytes[*at], bytes[*at + 1]]);
        *at += 2;
        v
    };
    if bytes.len() < 2 {
        starts.push(0);
        return Polylines { xyz, starts };
    }
    let rings = read_u16(&mut at) as usize;
    for _ in 0..rings {
        if at + 2 > bytes.len() {
            break;
        }
        starts.push(xyz.len());
        let n = read_u16(&mut at) as usize;
        if at + n * 4 > bytes.len() {
            break;
        }
        for _ in 0..n {
            let lat = read_i16(&mut at) as f32 / 100.0;
            let lon = read_i16(&mut at) as f32 / 100.0;
            xyz.push(unit(lat, lon));
        }
    }
    starts.push(xyz.len());
    Polylines { xyz, starts }
}

fn graticule() -> Polylines {
    let mut xyz = Vec::with_capacity(8000);
    let mut starts = Vec::new();
    for lon in (-180..180).step_by(15) {
        starts.push(xyz.len());
        for lat in (-84..=84).step_by(3) {
            xyz.push(unit(lat as f32, lon as f32));
        }
    }
    for lat in (-75..=75).step_by(15) {
        starts.push(xyz.len());
        for lon in (-180..=180).step_by(3) {
            xyz.push(unit(lat as f32, lon as f32));
        }
    }
    starts.push(xyz.len());
    Polylines { xyz, starts }
}

pub fn unit(lat: f32, lon: f32) -> [f32; 3] {
    let phi = lat * DEG;
    let lambda = lon * DEG;
    [
        phi.cos() * lambda.cos(),
        phi.cos() * lambda.sin(),
        phi.sin(),
    ]
}

#[derive(Clone, Copy, Debug)]
pub struct Camera {
    pub lat: f32,
    pub lon: f32,
}

impl Camera {
    pub fn new(lat: f32, lon: f32) -> Self {
        Self { lat, lon }
    }

    pub fn basis(&self) -> Basis {
        let phi = self.lat * DEG;
        let lambda = self.lon * DEG;
        let (sl, cl) = (lambda.sin(), lambda.cos());
        let (sp, cp) = (phi.sin(), phi.cos());
        Basis {
            east: [-sl, cl, 0.0],
            north: [-sp * cl, -sp * sl, cp],
            forward: [cp * cl, cp * sl, sp],
        }
    }
}

pub struct Basis {
    pub east: [f32; 3],
    pub north: [f32; 3],
    pub forward: [f32; 3],
}

impl Basis {
    pub fn project(&self, v: [f32; 3], center: Pos2, radius: f32) -> (Pos2, f32) {
        let x = dot(v, self.east);
        let y = dot(v, self.north);
        let depth = dot(v, self.forward);
        (
            Pos2::new(center.x + x * radius, center.y - y * radius),
            depth,
        )
    }
}

fn dot(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

/// Shortest-way interpolation between two longitudes, in degrees.
pub fn lerp_longitude(from: f32, to: f32, t: f32) -> f32 {
    let mut delta = (to - from) % 360.0;
    if delta > 180.0 {
        delta -= 360.0;
    }
    if delta < -180.0 {
        delta += 360.0;
    }
    from + delta * t
}

/// Great-circle route between two coordinates on the unit sphere.
pub fn route(from: (f32, f32), to: (f32, f32)) -> Vec<[f32; 3]> {
    const POINTS: usize = 64;
    let a = unit(from.0, from.1);
    let b = unit(to.0, to.1);
    let omega = dot(a, b).clamp(-1.0, 1.0).acos();
    if omega < 1.0e-4 {
        return vec![a; POINTS];
    }
    let sin_omega = omega.sin();
    (0..POINTS)
        .map(|k| {
            let t = k as f32 / (POINTS - 1) as f32;
            let wa = ((1.0 - t) * omega).sin() / sin_omega;
            let wb = (t * omega).sin() / sin_omega;
            [
                a[0] * wa + b[0] * wb,
                a[1] * wa + b[1] * wb,
                a[2] * wa + b[2] * wb,
            ]
        })
        .collect()
}

/// Best-effort country code inference from a profile remark or endpoint host.
pub fn infer_country_code(remark: &str, address: &str) -> Option<String> {
    let data = GlobeData::load();

    // 1. Flag emoji pairs (Regional Indicator Symbols U+1F1E6..=U+1F1FF).
    let mut chars = remark.chars().peekable();
    while let Some(c) = chars.next() {
        if ('\u{1F1E6}'..='\u{1F1FF}').contains(&c) {
            if let Some(&next) = chars.peek() {
                if ('\u{1F1E6}'..='\u{1F1FF}').contains(&next) {
                    let a = ((c as u32 - 0x1F1E6) as u8 + b'A') as char;
                    let b = ((next as u32 - 0x1F1E6) as u8 + b'A') as char;
                    let code = format!("{a}{b}");
                    if data.country(&code).is_some() {
                        return Some(code);
                    }
                }
            }
        }
    }

    // 2. Common country names in remark.
    let lower = remark.to_ascii_lowercase();
    for (needle, code) in [
        ("germany", "DE"),
        ("frankfurt", "DE"),
        ("netherlands", "NL"),
        ("amsterdam", "NL"),
        ("united states", "US"),
        ("usa", "US"),
        ("new york", "US"),
        ("los angeles", "US"),
        ("united kingdom", "GB"),
        ("london", "GB"),
        ("france", "FR"),
        ("paris", "FR"),
        ("finland", "FI"),
        ("helsinki", "FI"),
        ("turkey", "TR"),
        ("istanbul", "TR"),
        ("sweden", "SE"),
        ("stockholm", "SE"),
        ("switzerland", "CH"),
        ("zurich", "CH"),
        ("canada", "CA"),
        ("toronto", "CA"),
        ("singapore", "SG"),
        ("japan", "JP"),
        ("tokyo", "JP"),
        ("emirates", "AE"),
        ("dubai", "AE"),
        ("poland", "PL"),
        ("austria", "AT"),
        ("vienna", "AT"),
    ] {
        if lower.contains(needle) && data.country(code).is_some() {
            return Some(code.into());
        }
    }

    // 3. Explicit 2-letter tokens like `[DE]`, `DE-01`, `NL`, `.de`.
    for token in remark
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        let upper = token.to_ascii_uppercase();
        if upper.len() == 2 && data.country(&upper).is_some() {
            return Some(upper);
        }
        if upper.len() > 2 && upper.chars().nth(2).is_some_and(|c| c.is_ascii_digit()) {
            let prefix = &upper[..2];
            if data.country(prefix).is_some() {
                return Some(prefix.into());
            }
        }
    }

    if let Some(tld) = address.rsplit('.').next() {
        let upper = tld.to_ascii_uppercase();
        if upper.len() == 2 && data.country(&upper).is_some() {
            return Some(upper);
        }
    }

    None
}

#[derive(Debug, Clone)]
pub struct GlobeNode {
    pub code: String,
    pub label: String,
    pub ping_ms: Option<f64>,
    pub active: bool,
}

/// Full-bleed living 3D observatory canvas for the ZeroNet Home screen.
#[allow(clippy::too_many_arguments)]
pub fn draw_hero_stage(
    painter: &egui::Painter,
    stage: Rect,
    tokens: &Tokens,
    style: GlobeStyle,
    state: OrbState,
    clock: f32,
    flow: f32,
    animated: bool,
    yaw_offset: f32,
    pitch_offset: f32,
    exit_code: Option<&str>,
    exit_label: Option<&str>,
    exit_ping: Option<f64>,
    nodes: &[GlobeNode],
    hovered: bool,
) {
    let stage_painter = painter.with_clip_rect(stage);
    let data = GlobeData::load();
    let t = if animated { clock } else { 0.0 };

    let center = Pos2::new(stage.center().x, stage.top() + stage.height() * 0.45);
    let radius = (stage.width().min(stage.height()) * 0.34).clamp(112.0, 208.0);

    let tint = match state {
        OrbState::Connected => tokens.ok,
        OrbState::Failed => tokens.err,
        OrbState::Connecting => tokens.accent_bright,
        OrbState::Idle => tokens.accent,
    };
    let arc_color = match state {
        OrbState::Connected => tokens.ok,
        OrbState::Failed => tokens.err,
        _ => tokens.accent_bright,
    };

    // 1. Atmospheric stage backdrop + radial aurora + subtle starfield.
    draw_stage_atmosphere(&stage_painter, stage, center, radius, tokens, state, tint, t, animated);

    // 2. Camera framing toward active exit country + interactive user drag offsets.
    let dest = exit_code.and_then(|c| data.country(c));
    let (base_lat, base_lon) = if let Some((d_lat, d_lon)) = dest {
        let mid_lat = ((HOME.0 + d_lat) * 0.48).clamp(-50.0, 62.0);
        let mid_lon = lerp_longitude(HOME.1, d_lon, 0.58);
        let sway = if animated { (t * 0.16).sin() * 3.5 } else { 0.0 };
        (mid_lat, mid_lon + sway)
    } else {
        let spin = if animated {
            t * if state == OrbState::Connecting { 16.0 } else { 4.5 }
        } else {
            0.0
        };
        (26.0, HOME.1 + spin)
    };
    let camera = Camera::new(
        (base_lat + pitch_offset * 42.0).clamp(-72.0, 72.0),
        base_lon + yaw_offset * 68.0,
    );
    let basis = camera.basis();

    // Subtle observatory coordinate watermark in upper-right below top HUD.
    if let Some((lat, lon)) = dest {
        let ns = if lat >= 0.0 { "N" } else { "S" };
        let ew = if lon >= 0.0 { "E" } else { "W" };
        let cc = exit_code.unwrap_or("ZN");
        stage_painter.text(
            Pos2::new(stage.right() - 22.0, stage.top() + 72.0),
            Align2::RIGHT_TOP,
            format!("{:.1}°{ns} · {:.1}°{ew} · {cc}", lat.abs(), lon.abs()),
            theme::mono(9.5),
            alpha(tokens.muted, 0.52),
        );
    }

    // Technical corner reticles framing the observatory canvas.
    draw_corner_reticles(&stage_painter, stage.shrink(14.0), alpha(tint, 0.20));

    if style == GlobeStyle::Orb {
        draw_kinetic_shield_sphere(
            &stage_painter,
            center,
            radius,
            tokens,
            state,
            tint,
            arc_color,
            t,
            animated,
            hovered,
        );
        return;
    }

    // 4. Off-axis shaded 3D sphere + Fresnel atmosphere rim.
    let (lit_c, dark_c, rim_c) = if style == GlobeStyle::Ink {
        if tokens.is_dark {
            (
                mix(tokens.surface_hi, Color32::from_rgb(36, 74, 88), 0.42),
                mix(tokens.bg, Color32::from_rgb(8, 16, 26), 0.72),
                mix(tokens.accent_bright, tokens.info, 0.35),
            )
        } else {
            (
                mix(tokens.surface, Color32::from_rgb(228, 222, 206), 0.45),
                mix(tokens.surface_hi, Color32::from_rgb(186, 178, 158), 0.40),
                tokens.accent,
            )
        }
    } else if tokens.is_dark {
        (
            mix(tokens.surface_hi, tokens.info, 0.16),
            mix(tokens.bg, tokens.surface, 0.45),
            tint,
        )
    } else {
        (tokens.surface, mix(tokens.surface, tokens.bg, 0.42), tint)
    };
    draw_shaded_sphere(&stage_painter, center, radius, lit_c, dark_c, rim_c, hovered);

    // 5. Globe landmass & style-specific cartography.
    match style {
        GlobeStyle::Wireframe => {
            if tokens.is_dark {
                draw_hemisphere(
                    &stage_painter,
                    &data.graticule,
                    &basis,
                    center,
                    radius,
                    Stroke::new(0.85, alpha(tint, 0.045)),
                    true,
                );
                draw_hemisphere(
                    &stage_painter,
                    &data.coast,
                    &basis,
                    center,
                    radius,
                    Stroke::new(0.95, alpha(tint, 0.085)),
                    true,
                );
            }
            draw_hemisphere(
                &stage_painter,
                &data.graticule,
                &basis,
                center,
                radius,
                Stroke::new(0.95, alpha(tint, 0.17)),
                false,
            );
            let coast_core = if tokens.is_dark {
                mix(tint, tokens.text, 0.34)
            } else {
                mix(tokens.text, tint, 0.25)
            };
            draw_hemisphere(
                &stage_painter,
                &data.coast,
                &basis,
                center,
                radius,
                Stroke::new(2.8, alpha(tint, 0.14)),
                false,
            );
            draw_hemisphere(
                &stage_painter,
                &data.coast,
                &basis,
                center,
                radius,
                Stroke::new(1.25, coast_core),
                false,
            );
            draw_compass_bezel(&stage_painter, center, radius * 1.11, camera.lon, tint, false);
        }
        GlobeStyle::Ink => {
            // Editorial Atlas mode: soft coastal shelf halo + bold parchment/gold
            // coastlines, no noisy wireframe mesh, full cardinal compass bezel.
            let shelf = if tokens.is_dark {
                alpha(tokens.accent, 0.20)
            } else {
                alpha(tokens.accent, 0.14)
            };
            let ink = if tokens.is_dark {
                mix(Color32::from_rgb(245, 224, 178), tint, 0.24)
            } else {
                mix(tokens.text, tokens.accent, 0.22)
            };
            draw_hemisphere(
                &stage_painter,
                &data.coast,
                &basis,
                center,
                radius,
                Stroke::new(4.4, shelf),
                false,
            );
            draw_hemisphere(
                &stage_painter,
                &data.coast,
                &basis,
                center,
                radius,
                Stroke::new(1.9, ink),
                false,
            );
            draw_compass_bezel(&stage_painter, center, radius * 1.13, camera.lon, ink, true);
        }
        GlobeStyle::Orb => {}
    }

    // 6. Plot other server countries as glowing beacons on the front hemisphere.
    for node in nodes {
        if Some(node.code.as_str()) == exit_code {
            continue;
        }
        if let Some(coords) = data.country(&node.code) {
            let (p, depth) = basis.project(unit(coords.0, coords.1), center, radius);
            if depth >= 0.12 {
                let c = if node.active { arc_color } else { alpha(tokens.accent_bright, 0.78) };
                stage_painter.circle_filled(p, 5.5, alpha(c, 0.20));
                stage_painter.circle_filled(p, 2.4, c);
                let out_dir = (p - center).normalized();
                let pill_c = p + out_dir * 14.0;
                let pill_r = Rect::from_center_size(pill_c, Vec2::new(22.0, 14.0));
                stage_painter.rect_filled(pill_r, CornerRadius::same(4), alpha(tokens.bg, 0.72));
                stage_painter.rect_stroke(
                    pill_r,
                    CornerRadius::same(4),
                    Stroke::new(0.8, alpha(c, 0.45)),
                    StrokeKind::Inside,
                );
                stage_painter.text(
                    pill_c,
                    Align2::CENTER_CENTER,
                    &node.code,
                    theme::mono(8.5),
                    alpha(tokens.text, 0.85),
                );
            }
        }
    }

    // 7. Elevated 3D great-circle route arc + animated telemetry packets + glass callout.
    if let Some(to) = dest {
        let points = route(HOME, to);
        let lifted_runs = elevated_runs(&points, &basis, center, radius);
        for run in lifted_runs {
            if run.len() < 2 {
                continue;
            }
            if state == OrbState::Connected {
                stage_painter.add(Shape::line(run.clone(), Stroke::new(5.5, alpha(arc_color, 0.20))));
                stage_painter.add(Shape::line(run, Stroke::new(2.1, arc_color)));
            } else {
                stage_painter.add(Shape::line(run.clone(), Stroke::new(3.6, alpha(arc_color, 0.14))));
                for shape in
                    Shape::dashed_line(&run, Stroke::new(1.6, alpha(arc_color, 0.82)), 5.0, 4.0)
                {
                    stage_painter.add(shape);
                }
            }
        }
        if animated && (state == OrbState::Connected || state == OrbState::Connecting || state == OrbState::Idle) {
            let count = match state {
                OrbState::Connected => 3,
                OrbState::Connecting => 2,
                _ => 1,
            };
            let speed = match state {
                OrbState::Connected => 0.30 + flow * 0.45,
                OrbState::Connecting => 0.48,
                _ => 0.16,
            };
            for k in 0..count {
                let norm = (t * speed + k as f32 / count as f32) % 1.0;
                let frac = norm * (points.len() - 1) as f32;
                let idx = frac.floor() as usize;
                let next = (idx + 1).min(points.len() - 1);
                let l = frac - idx as f32;
                let v = [
                    points[idx][0] + (points[next][0] - points[idx][0]) * l,
                    points[idx][1] + (points[next][1] - points[idx][1]) * l,
                    points[idx][2] + (points[next][2] - points[idx][2]) * l,
                ];
                let lift = 1.0 + 0.14 * (std::f32::consts::PI * norm).sin();
                let (p, depth) = basis.project(v, center, radius * lift);
                if depth >= 0.0 {
                    stage_painter.circle_filled(p, 4.5, alpha(arc_color, 0.28));
                    stage_painter.circle_filled(p, 2.0, Color32::WHITE);
                }
            }
        }
        let (orig, d_orig) = basis.project(unit(HOME.0, HOME.1), center, radius);
        if d_orig >= 0.0 {
            stage_painter.circle_filled(orig, 5.0, alpha(tint, 0.22));
            stage_painter.circle_filled(orig, 2.8, mix(tint, tokens.text, 0.5));
        }
        let (dest_p, d_dest) = basis.project(unit(to.0, to.1), center, radius);
        if d_dest >= 0.0 {
            let pulse = if animated { (t * 2.1).sin() * 0.5 + 0.5 } else { 0.5 };
            stage_painter.circle_stroke(
                dest_p,
                6.0 + pulse * 7.0,
                Stroke::new(1.2, alpha(arc_color, 0.55 - pulse * 0.35)),
            );
            stage_painter.circle_filled(dest_p, 4.2, arc_color);
            stage_painter.circle_filled(dest_p, 1.8, Color32::WHITE);

            if let Some(lbl) = exit_label {
                let cc = exit_code.unwrap_or("EXIT");
                let cleaned = lbl
                    .trim()
                    .strip_prefix(&format!("[{cc}]"))
                    .unwrap_or(lbl)
                    .trim();
                let city = cleaned
                    .split(['—', '-', '|'])
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(cleaned);
                let ping_part = exit_ping
                    .filter(|p| *p >= 0.0)
                    .map(|p| format!(" · {p:.0} ms"))
                    .unwrap_or_default();
                let short_name: String = city.chars().take(16).collect();
                let tag = format!("{cc} · {short_name}{ping_part}");
                let offset = if dest_p.x >= center.x {
                    Vec2::new(16.0, -24.0)
                } else {
                    Vec2::new(-16.0, -24.0)
                };
                let anchor = dest_p + offset;
                let pill_w = (tag.len() as f32 * 6.4 + 18.0).clamp(96.0, 210.0);
                let pill_x = if dest_p.x >= center.x {
                    (anchor.x).min(stage.right() - pill_w - 16.0)
                } else {
                    (anchor.x - pill_w).max(stage.left() + 16.0)
                };
                let pill_rect = Rect::from_min_size(
                    Pos2::new(pill_x, anchor.y.clamp(stage.top() + 68.0, stage.bottom() - 128.0)),
                    Vec2::new(pill_w, 24.0),
                );
                stage_painter.line_segment(
                    [dest_p, Pos2::new(pill_rect.center().x, pill_rect.bottom())],
                    Stroke::new(1.0, alpha(arc_color, 0.55)),
                );
                stage_painter.rect_filled(
                    pill_rect,
                    CornerRadius::same(7),
                    alpha(mix(tokens.bg, tokens.surface, 0.55), 0.90),
                );
                stage_painter.rect_stroke(
                    pill_rect,
                    CornerRadius::same(7),
                    Stroke::new(1.0, alpha(arc_color, 0.65)),
                    StrokeKind::Inside,
                );
                stage_painter.text(
                    pill_rect.center(),
                    Align2::CENTER_CENTER,
                    tag,
                    theme::mono(10.0),
                    tokens.text,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_stage_atmosphere(
    painter: &egui::Painter,
    stage: Rect,
    center: Pos2,
    radius: f32,
    tokens: &Tokens,
    state: OrbState,
    tint: Color32,
    t: f32,
    animated: bool,
) {
    // Deep ambient canvas base.
    let canvas_bg = if tokens.is_dark {
        mix(tokens.bg, Color32::from_rgb(6, 10, 18), 0.45)
    } else {
        mix(tokens.bg, tokens.surface, 0.25)
    };
    painter.rect_filled(stage, CornerRadius::ZERO, canvas_bg);

    // Multi-step smooth radial aurora mesh.
    let max_r = stage.width().max(stage.height()) * 0.68;
    let core_alpha = match state {
        OrbState::Connected => 0.19,
        OrbState::Connecting => 0.15,
        OrbState::Failed => 0.12,
        OrbState::Idle => 0.11,
    };
    draw_radial_glow(painter, center, max_r, alpha(tint, core_alpha), Color32::TRANSPARENT);
    if tokens.is_dark {
        let secondary = if state == OrbState::Connected {
            tokens.accent_bright
        } else {
            tokens.info
        };
        draw_radial_glow(
            painter,
            center + Vec2::new(radius * 0.65, -radius * 0.45),
            radius * 1.9,
            alpha(secondary, 0.08),
            Color32::TRANSPARENT,
        );
    }

    // Subtle deterministic observatory starfield in dark themes.
    if tokens.is_dark {
        let mut seed: u32 = 0x9E37_79B9;
        for i in 0..46 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let fx = ((seed >> 8) & 0xFFFF) as f32 / 65535.0;
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let fy = ((seed >> 8) & 0xFFFF) as f32 / 65535.0;
            let p = Pos2::new(
                stage.left() + fx * stage.width(),
                stage.top() + fy * stage.height(),
            );
            let d = p.distance(center);
            if d > radius * 1.15 && d < max_r * 0.95 {
                let twinkle = if animated {
                    0.35 + 0.35 * (t * 1.2 + i as f32 * 0.7).sin()
                } else {
                    0.45
                };
                painter.circle_filled(p, if i % 5 == 0 { 1.4 } else { 0.9 }, alpha(tokens.text, twinkle * 0.25));
            }
        }
    }
}

fn draw_radial_glow(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    inner: Color32,
    outer: Color32,
) {
    let steps = 36u32;
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(center, inner);
    for i in 0..=steps {
        let a = i as f32 / steps as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(center + Vec2::new(a.cos(), a.sin()) * radius, outer);
    }
    for i in 0..steps {
        mesh.add_triangle(0, i + 1, i + 2);
    }
    painter.add(Shape::mesh(mesh));
}

fn draw_shaded_sphere(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    lit: Color32,
    rim: Color32,
    fresnel: Color32,
    hovered: bool,
) {
    // Fresnel atmospheric outer aura.
    for (scale, a) in [(1.09, 0.06), (1.045, 0.11), (1.015, 0.18)] {
        painter.circle_filled(center, radius * scale, alpha(fresnel, a));
    }
    let lit_center = center + Vec2::new(-radius * 0.28, -radius * 0.30);
    let steps = 56u32;
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(lit_center, lit);
    for i in 0..=steps {
        let a = i as f32 / steps as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(center + Vec2::new(a.cos(), a.sin()) * radius, rim);
    }
    for i in 0..steps {
        mesh.add_triangle(0, i + 1, i + 2);
    }
    painter.add(Shape::mesh(mesh));
    painter.circle_stroke(
        center,
        radius,
        Stroke::new(if hovered { 2.0 } else { 1.3 }, alpha(fresnel, if hovered { 0.78 } else { 0.55 })),
    );
}

fn draw_corner_reticles(painter: &egui::Painter, rect: Rect, color: Color32) {
    let arm = 14.0;
    let stroke = Stroke::new(1.0, color);
    let corners = [
        (rect.left_top(), Vec2::new(arm, 0.0), Vec2::new(0.0, arm)),
        (rect.right_top(), Vec2::new(-arm, 0.0), Vec2::new(0.0, arm)),
        (rect.left_bottom(), Vec2::new(arm, 0.0), Vec2::new(0.0, -arm)),
        (rect.right_bottom(), Vec2::new(-arm, 0.0), Vec2::new(0.0, -arm)),
    ];
    for (p, dx, dy) in corners {
        painter.line_segment([p, p + dx], stroke);
        painter.line_segment([p, p + dy], stroke);
    }
}

fn draw_compass_bezel(
    painter: &egui::Painter,
    center: Pos2,
    bezel_r: f32,
    lon_deg: f32,
    color: Color32,
    show_cardinals: bool,
) {
    for k in 0..72 {
        let angle = k as f32 * 5.0 * DEG - lon_deg * DEG;
        let long = k % 6 == 0;
        let inner = bezel_r - if long { 7.5 } else { 3.2 };
        let (sin, cos) = angle.sin_cos();
        painter.line_segment(
            [
                Pos2::new(center.x + cos * inner, center.y + sin * inner),
                Pos2::new(center.x + cos * bezel_r, center.y + sin * bezel_r),
            ],
            Stroke::new(if long { 1.2 } else { 0.9 }, alpha(color, if long { 0.44 } else { 0.16 })),
        );
    }
    if show_cardinals {
        for (idx, lbl) in [(0, "N"), (1, "E"), (2, "S"), (3, "W")] {
            let a = -std::f32::consts::FRAC_PI_2 + idx as f32 * std::f32::consts::FRAC_PI_2;
            let p = center + Vec2::new(a.cos(), a.sin()) * (bezel_r + 12.0);
            painter.text(p, Align2::CENTER_CENTER, lbl, theme::mono(9.5), alpha(color, 0.72));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_kinetic_shield_sphere(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    tokens: &Tokens,
    state: OrbState,
    tint: Color32,
    arc_color: Color32,
    t: f32,
    animated: bool,
    hovered: bool,
) {
    let body_r = radius * 0.72;
    draw_shaded_sphere(
        painter,
        center,
        body_r,
        mix(tokens.surface_hi, tint, 0.22),
        mix(tokens.bg, tokens.surface, 0.45),
        arc_color,
        hovered,
    );
    let a1 = if animated { t * 0.55 } else { 0.3 };
    let a2 = if animated { -t * 0.38 + 1.4 } else { -1.2 };
    orb::arc_ring(painter, center, body_r * 1.22, alpha(arc_color, 0.85), 2.4, a1, 2.3);
    orb::arc_ring(painter, center, body_r * 1.22, alpha(arc_color, 0.45), 1.6, a1 + std::f32::consts::PI, 1.8);
    orb::arc_ring(painter, center, body_r * 1.38, alpha(tint, 0.55), 1.5, a2, 2.8);
    let hub_r = (body_r * 0.48).clamp(24.0, 38.0);
    painter.circle_filled(center, hub_r, alpha(tokens.bg, 0.78));
    painter.circle_stroke(center, hub_r, Stroke::new(1.5, arc_color));
    orb::power_glyph(painter, center, hub_r * 0.8, arc_color, state);
}

fn elevated_runs(
    points: &[[f32; 3]],
    basis: &Basis,
    center: Pos2,
    radius: f32,
) -> Vec<Vec<Pos2>> {
    let mut runs = Vec::new();
    let mut run = Vec::new();
    let total = (points.len().saturating_sub(1)).max(1) as f32;
    for (idx, v) in points.iter().enumerate() {
        let frac = idx as f32 / total;
        let lift = 1.0 + 0.14 * (std::f32::consts::PI * frac).sin();
        let (p, depth) = basis.project(*v, center, radius * lift);
        if depth < -0.002 {
            if run.len() > 1 {
                runs.push(std::mem::take(&mut run));
            } else {
                run.clear();
            }
        } else {
            run.push(p);
        }
    }
    if run.len() > 1 {
        runs.push(run);
    }
    runs
}

/// Draw the interactive connect globe (or orb) centered in `rect`.
#[allow(clippy::too_many_arguments)]
pub fn draw_globe_button(
    painter: &egui::Painter,
    rect: Rect,
    tokens: &Tokens,
    style: GlobeStyle,
    state: OrbState,
    clock: f32,
    flow: f32,
    animated: bool,
    exit_country: Option<&str>,
    hovered: bool,
) {
    if style == GlobeStyle::Orb {
        orb::draw_orb(painter, rect, tokens, state, clock, flow, animated);
        return;
    }

    let data = GlobeData::load();
    let t = if animated { clock } else { 0.0 };
    let center = rect.center();
    let radius = (rect.width().min(rect.height()) * 0.5 * 0.72).clamp(44.0, 96.0);

    let tint = match state {
        OrbState::Connected => tokens.ok,
        OrbState::Failed => tokens.err,
        _ => tokens.accent,
    };
    let arc_color = match state {
        OrbState::Connected => tokens.ok,
        OrbState::Failed => tokens.err,
        _ => tokens.accent_bright,
    };

    // Ambient halo behind the sphere.
    let glow_alpha = match state {
        OrbState::Connected => 0.09,
        OrbState::Connecting => 0.075,
        OrbState::Failed => 0.06,
        OrbState::Idle => {
            if hovered {
                0.065
            } else {
                0.04
            }
        }
    };
    for i in (1..=4).rev() {
        let r = radius * (1.0 + i as f32 * 0.14);
        painter.circle_filled(center, r, alpha(tint, glow_alpha / (i as f32 * 1.4)));
    }

    // Choose camera target: exit country when known, else gentle rotation.
    let dest = exit_country.and_then(|c| data.country(c));
    let camera = if let Some((d_lat, d_lon)) = dest {
        let mid_lat = (HOME.0 + d_lat) * 0.45;
        let mid_lon = lerp_longitude(HOME.1, d_lon, 0.55);
        let sway = if animated { (t * 0.18).sin() * 4.0 } else { 0.0 };
        Camera::new(mid_lat.clamp(-55.0, 62.0), mid_lon + sway)
    } else {
        let spin = if animated {
            t * if state == OrbState::Connecting {
                18.0
            } else {
                6.0
            }
        } else {
            0.0
        };
        Camera::new(26.0, HOME.1 + spin)
    };
    let basis = camera.basis();

    // Compass bezel.
    let bezel_r = radius * 1.13;
    for k in 0..72 {
        let angle = k as f32 * 5.0 * DEG - camera.lon * DEG;
        let long = k % 6 == 0;
        let inner = bezel_r - if long { 6.5 } else { 3.0 };
        let (sin, cos) = angle.sin_cos();
        painter.line_segment(
            [
                Pos2::new(center.x + cos * inner, center.y + sin * inner),
                Pos2::new(center.x + cos * bezel_r, center.y + sin * bezel_r),
            ],
            Stroke::new(1.0, alpha(tint, if long { 0.34 } else { 0.15 })),
        );
    }

    // Sphere gradient body.
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(center, mix(tokens.surface_hi, tokens.bg, 0.25));
    let steps = 48;
    let rim = if tokens.is_dark {
        mix(tokens.bg, tokens.surface, 0.55)
    } else {
        mix(tokens.surface, tokens.bg, 0.35)
    };
    for k in 0..=steps {
        let angle = k as f32 / steps as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(
            Pos2::new(
                center.x + angle.cos() * radius,
                center.y + angle.sin() * radius,
            ),
            rim,
        );
    }
    for k in 0..steps as u32 {
        mesh.add_triangle(0, k + 1, k + 2);
    }
    painter.add(Shape::mesh(mesh));
    painter.circle_stroke(
        center,
        radius,
        Stroke::new(if hovered { 1.8 } else { 1.2 }, alpha(tint, 0.55)),
    );

    // Back and front graticule + Natural Earth coastlines.
    let grid_alpha = if style == GlobeStyle::Ink { 0.13 } else { 0.22 };
    if tokens.is_dark {
        draw_hemisphere(
            painter,
            &data.graticule,
            &basis,
            center,
            radius,
            Stroke::new(1.0, alpha(tint, 0.05)),
            true,
        );
        draw_hemisphere(
            painter,
            &data.coast,
            &basis,
            center,
            radius,
            Stroke::new(1.0, alpha(tint, 0.09)),
            true,
        );
    }
    draw_hemisphere(
        painter,
        &data.graticule,
        &basis,
        center,
        radius,
        Stroke::new(1.0, alpha(tint, grid_alpha)),
        false,
    );
    let ink = if tokens.is_dark {
        mix(tint, tokens.text, 0.28)
    } else {
        mix(tokens.text, tint, 0.25)
    };
    if style == GlobeStyle::Ink {
        draw_hemisphere(
            painter,
            &data.coast,
            &basis,
            center,
            radius,
            Stroke::new(3.0, alpha(tint, 0.18)),
            false,
        );
    }
    draw_hemisphere(
        painter,
        &data.coast,
        &basis,
        center,
        radius,
        Stroke::new(if style == GlobeStyle::Ink { 1.7 } else { 1.25 }, ink),
        false,
    );

    // Great-circle route arc from HOME to exit country.
    if let Some(to) = dest {
        let points = route(HOME, to);
        let runs = visible_runs(&points, &basis, center, radius);
        for run in runs {
            if run.len() < 2 {
                continue;
            }
            if state == OrbState::Connected {
                painter.add(Shape::line(run.clone(), Stroke::new(4.2, alpha(arc_color, 0.18))));
                painter.add(Shape::line(run, Stroke::new(1.8, arc_color)));
            } else {
                for shape in Shape::dashed_line(&run, Stroke::new(1.5, alpha(arc_color, 0.65)), 4.0, 4.0)
                {
                    painter.add(shape);
                }
            }
        }
        if animated && (state == OrbState::Connected || state == OrbState::Connecting) {
            let count = if state == OrbState::Connected { 3 } else { 1 };
            let speed = 0.25 + flow * 0.45;
            for k in 0..count {
                let frac = ((t * speed + k as f32 / count as f32) % 1.0) * (points.len() - 1) as f32;
                let idx = frac.floor() as usize;
                let next = (idx + 1).min(points.len() - 1);
                let l = frac - idx as f32;
                let v = [
                    points[idx][0] + (points[next][0] - points[idx][0]) * l,
                    points[idx][1] + (points[next][1] - points[idx][1]) * l,
                    points[idx][2] + (points[next][2] - points[idx][2]) * l,
                ];
                let (p, depth) = basis.project(v, center, radius);
                if depth >= 0.0 {
                    painter.circle_filled(p, 3.2, alpha(arc_color, 0.25));
                    painter.circle_filled(p, 1.5, mix(arc_color, Color32::WHITE, 0.55));
                }
            }
        }
        let (orig, d_orig) = basis.project(unit(HOME.0, HOME.1), center, radius);
        if d_orig >= 0.0 {
            painter.circle_filled(orig, 2.8, mix(tint, tokens.text, 0.4));
        }
        let (dest_p, d_dest) = basis.project(unit(to.0, to.1), center, radius);
        if d_dest >= 0.0 {
            painter.circle_filled(dest_p, 3.2, arc_color);
        }
    }
}

fn visible_runs(points: &[[f32; 3]], basis: &Basis, center: Pos2, radius: f32) -> Vec<Vec<Pos2>> {
    let mut runs = Vec::new();
    let mut run = Vec::new();
    for v in points {
        let (p, depth) = basis.project(*v, center, radius);
        if depth < -0.002 {
            if run.len() > 1 {
                runs.push(std::mem::take(&mut run));
            } else {
                run.clear();
            }
        } else {
            run.push(p);
        }
    }
    if run.len() > 1 {
        runs.push(run);
    }
    runs
}

fn draw_hemisphere(
    painter: &egui::Painter,
    lines: &Polylines,
    basis: &Basis,
    center: Pos2,
    radius: f32,
    stroke: Stroke,
    back: bool,
) {
    for line in lines.lines() {
        let mut run = Vec::new();
        let mut run_back = false;
        for v in line {
            let (p, depth) = basis.project(*v, center, radius);
            let is_back = depth < 0.0;
            if !run.is_empty() && is_back != run_back {
                if run.len() > 1 && run_back == back {
                    painter.add(Shape::line(std::mem::take(&mut run), stroke));
                } else {
                    run.clear();
                }
            }
            run_back = is_back;
            run.push(p);
        }
        if run.len() > 1 && run_back == back {
            painter.add(Shape::line(run, stroke));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_land_and_countries() {
        let data = GlobeData::load();
        assert!(data.coast.lines().count() > 50);
        assert!(data.graticule.lines().count() > 20);
        assert!(data.country("DE").is_some());
        assert!(data.country("nl").is_some());
    }

    #[test]
    fn route_interpolates_unit_sphere_great_circle() {
        let pts = route(HOME, (50.1, 8.7));
        assert_eq!(pts.len(), 64);
        for p in pts {
            let len = (p[0] * p[0] + p[1] * p[1] + p[2] * p[2]).sqrt();
            assert!((len - 1.0).abs() < 1e-4);
        }
    }

    #[test]
    fn camera_projection_separates_front_and_back_hemispheres() {
        let basis = Camera::new(0.0, 0.0).basis();
        let (_, front_depth) = basis.project(unit(0.0, 0.0), Pos2::ZERO, 100.0);
        let (_, back_depth) = basis.project(unit(0.0, 180.0), Pos2::ZERO, 100.0);
        assert!(front_depth > 0.9);
        assert!(back_depth < -0.9);
    }

    #[test]
    fn infers_country_codes_from_flags_tags_and_names() {
        assert_eq!(
            infer_country_code("🇩🇪 Frankfurt Vision", "1.2.3.4").as_deref(),
            Some("DE")
        );
        assert_eq!(
            infer_country_code("NL-01 Fast", "edge.example").as_deref(),
            Some("NL")
        );
        assert_eq!(
            infer_country_code("Amsterdam Relay", "1.1.1.1").as_deref(),
            Some("NL")
        );
        assert_eq!(
            infer_country_code("Custom", "node.de").as_deref(),
            Some("DE")
        );
    }

    #[test]
    fn globe_style_keys_round_trip() {
        for (style, _) in GlobeStyle::ALL {
            assert_eq!(GlobeStyle::from_key(style.as_key()), style);
        }
        assert_eq!(GlobeStyle::from_key("unknown"), GlobeStyle::Wireframe);
    }
}

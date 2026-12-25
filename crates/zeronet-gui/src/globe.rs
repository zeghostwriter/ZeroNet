//! The globe: coastlines, graticule, route and optical reticle, drawn orthographically.
//!
//! Uses Natural Earth's 1:110m land polygons, a 15° graticule, and one label
//! point per country. Nothing here looks anything up: the route is only an
//! illustration between a fixed origin constant and a user-declared country.

use std::collections::HashMap;
use std::sync::OnceLock;

use eframe::egui::{self, Align2, Color32, Pos2, Shape, Stroke};

use crate::theme::{self, alpha, mix};

const LAND: &[u8] = include_bytes!("../assets/globe/land.bin");
const COUNTRIES: &str = include_str!("../assets/globe/countries.txt");

/// Public origin constant for illustration only; never read from the machine.
pub const HOME: (f32, f32) = (35.7, 51.4);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Style {
    Wireframe,
    Ink,
    Off,
}

impl Style {
    pub const ALL: [(&'static str, Style); 3] = [
        ("wireframe", Style::Wireframe),
        ("ink", Style::Ink),
        ("off", Style::Off),
    ];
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
    let rings = read_u16(&mut at) as usize;
    for _ in 0..rings {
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
        for lon in (-180..180).step_by(3) {
            xyz.push(unit(lat as f32, lon as f32));
        }
    }
    starts.push(xyz.len());
    Polylines { xyz, starts }
}

const DEG: f32 = std::f32::consts::PI / 180.0;

pub fn unit(lat: f32, lon: f32) -> [f32; 3] {
    let phi = lat * DEG;
    let lambda = lon * DEG;
    [
        phi.cos() * lambda.cos(),
        phi.cos() * lambda.sin(),
        phi.sin(),
    ]
}

pub fn lat_lon_of(v: [f32; 3]) -> (f32, f32) {
    let len = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).max(1.0e-6);
    (
        (v[2] / len).clamp(-1.0, 1.0).asin() / DEG,
        v[1].atan2(v[0]) / DEG,
    )
}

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

#[derive(Clone, Copy)]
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

pub fn route(from: (f32, f32), to: (f32, f32)) -> Vec<[f32; 3]> {
    const POINTS: usize = 72;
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

fn visible_runs(points: &[[f32; 3]], basis: &Basis, center: Pos2, radius: f32) -> Vec<Vec<Pos2>> {
    let mut runs = Vec::new();
    let mut run: Vec<Pos2> = Vec::new();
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

/// Draw a smooth radial glow fan using vertex colors (zero band edges).
fn radial_glow(painter: &egui::Painter, center: Pos2, radius: f32, inner: Color32) {
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(center, inner);
    let outer = Color32::from_rgba_unmultiplied(inner.r(), inner.g(), inner.b(), 0);
    let steps = 48u32;
    for k in 0..=steps {
        let angle = k as f32 / steps as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(
            Pos2::new(
                center.x + angle.cos() * radius,
                center.y + angle.sin() * radius,
            ),
            outer,
        );
    }
    for k in 0..steps {
        mesh.add_triangle(0, k + 1, k + 2);
    }
    painter.add(Shape::mesh(mesh));
}

pub struct Frame<'a> {
    pub painter: &'a egui::Painter,
    pub rect: egui::Rect,
    pub camera: Camera,
    pub radius: f32,
    pub tokens: &'a crate::theme::Tokens,
    pub tint: Color32,
    pub arc: Color32,
    pub style: Style,
    pub route: Option<((f32, f32), (f32, f32))>,
    pub reveal: f32,
    pub live: bool,
    pub t: f32,
    pub orbit: f32,
    pub spin: f32,
    pub ripple: f32,
    pub flow: f32,
    pub reduced: bool,
    pub press: f32,
    pub reticle: bool,
}

pub fn render(f: &Frame<'_>) {
    let data = GlobeData::load();
    let center = f.rect.center();
    let radius = f.radius;
    let basis = f.camera.basis();
    let tokens = f.tokens;
    let painter = f.painter;

    // Atmospheric amber/phase radial glow behind the sphere.
    if tokens.is_dark {
        radial_glow(painter, center, radius * 1.48, alpha(f.tint, 0.14));
        radial_glow(painter, center, radius * 1.18, alpha(f.tint, 0.12));
    } else {
        radial_glow(painter, center, radius * 1.32, alpha(f.tint, 0.11));
    }

    // Optical instrument reticle: subtle corner crosshairs and framing brackets.
    if f.reticle {
        let frame_r = (radius * 1.16).min(f.rect.width() * 0.44);
        let mark_color = alpha(f.tint, if tokens.is_dark { 0.24 } else { 0.34 });
        let thin_mark = Stroke::new(1.0, mark_color);
        for (sx, sy) in [(-1.0f32, -1.0f32), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
            let p = Pos2::new(center.x + sx * frame_r, center.y + sy * frame_r);
            // Tiny '+' crosshair at each quadrant corner.
            painter.line_segment(
                [Pos2::new(p.x - 4.5, p.y), Pos2::new(p.x + 4.5, p.y)],
                thin_mark,
            );
            painter.line_segment(
                [Pos2::new(p.x, p.y - 4.5), Pos2::new(p.x, p.y + 4.5)],
                thin_mark,
            );
        }
        // Subtle outer framing brackets (top/bottom/left/right corners).
        let box_half = (radius * 1.34).min(f.rect.height() * 0.485);
        let box_w = (radius * 1.38).min(f.rect.width() * 0.48);
        let b = 12.0;
        let bs = Stroke::new(1.0, alpha(f.tint, if tokens.is_dark { 0.16 } else { 0.22 }));
        for (sx, sy) in [(-1.0f32, -1.0f32), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
            let c = Pos2::new(center.x + sx * box_w, center.y + sy * box_half);
            painter.line_segment([c, Pos2::new(c.x - sx * b, c.y)], bs);
            painter.line_segment([c, Pos2::new(c.x, c.y - sy * b)], bs);
        }
    }

    // Bezel rings with calibrated degree ticks.
    let bezel_r = radius * 1.12;
    let outer_r = radius * 1.19;
    painter.circle_stroke(
        center,
        bezel_r,
        Stroke::new(1.0, alpha(f.tint, if tokens.is_dark { 0.22 } else { 0.28 })),
    );
    painter.circle_stroke(
        center,
        outer_r,
        Stroke::new(1.0, alpha(f.tint, if tokens.is_dark { 0.08 } else { 0.12 })),
    );
    for k in 0..72 {
        let angle = k as f32 * 5.0 * DEG - f.camera.lon * DEG;
        let major = k % 6 == 0;
        let inner = bezel_r - if major { 6.5 } else { 3.0 };
        let (sin, cos) = angle.sin_cos();
        painter.line_segment(
            [
                Pos2::new(center.x + cos * inner, center.y + sin * inner),
                Pos2::new(center.x + cos * bezel_r, center.y + sin * bezel_r),
            ],
            Stroke::new(1.0, alpha(f.tint, if major { 0.36 } else { 0.14 })),
        );
    }

    // Cardinal labels (N / E / S / W) positioned cleanly outside the bezel.
    if f.reticle {
        let label_r = radius * 1.29;
        let label_col = alpha(tokens.muted, if tokens.is_dark { 0.72 } else { 0.85 });
        let font = theme::mono(9.5);
        for (text, dx, dy) in [
            ("N", 0.0, -label_r),
            ("S", 0.0, label_r),
            ("W", -label_r - 2.0, 0.0),
            ("E", label_r + 2.0, 0.0),
        ] {
            let p = Pos2::new(center.x + dx, center.y + dy);
            // Tiny tick connecting bezel toward cardinal letter.
            let tick_in = Pos2::new(
                center.x + dx.signum() * (bezel_r + 1.0),
                center.y + dy.signum() * (bezel_r + 1.0),
            );
            let tick_out = Pos2::new(
                center.x + dx.signum() * (outer_r + 1.0),
                center.y + dy.signum() * (outer_r + 1.0),
            );
            painter.line_segment([tick_in, tick_out], Stroke::new(1.0, alpha(f.tint, 0.32)));
            painter.text(p, Align2::CENTER_CENTER, text, font.clone(), label_col);
        }
    }

    // Slow sweep arc while idle so the instrument reads as awake.
    if !f.reduced {
        let base = f.t * 0.22;
        for k in 0..20 {
            let a = base - k as f32 * 0.013;
            let fade = 1.0 - k as f32 / 20.0;
            let (sin, cos) = a.sin_cos();
            painter.line_segment(
                [
                    Pos2::new(
                        center.x + cos * (bezel_r - 0.5),
                        center.y + sin * (bezel_r - 0.5),
                    ),
                    Pos2::new(
                        center.x + cos * (bezel_r + 5.5),
                        center.y + sin * (bezel_r + 5.5),
                    ),
                ],
                Stroke::new(1.5, alpha(f.tint, 0.36 * fade * (1.0 - f.orbit.min(1.0)))),
            );
        }
    }

    // Orbits, back halves (visible while arming/connected).
    let orbits = [
        Orbit {
            tilt: 74.0,
            yaw: 18.0,
            speed: 0.55,
            dotted: false,
            sparkles: 3,
            phase: 0.4,
        },
        Orbit {
            tilt: 62.0,
            yaw: -42.0,
            speed: -0.34,
            dotted: true,
            sparkles: 2,
            phase: 2.1,
        },
        Orbit {
            tilt: 88.0,
            yaw: 64.0,
            speed: 0.21,
            dotted: false,
            sparkles: 2,
            phase: 4.4,
        },
    ];
    let presence = f.orbit;
    if presence > 0.001 {
        for orbit in orbits.iter() {
            let (back, _) = orbit.split(center, radius * 1.26, f.spin);
            for run in back {
                add_ring(
                    painter,
                    run,
                    orbit.dotted,
                    Stroke::new(1.0, alpha(f.tint, 0.28 * presence)),
                );
            }
        }
    }

    // Sphere body: luminous warm-tinted core falling off into deep obsidian rim.
    let mut mesh = egui::Mesh::default();
    let core = if tokens.is_dark {
        mix(tokens.surface_top, f.tint, 0.14)
    } else {
        mix(tokens.surface, f.tint, 0.08)
    };
    let rim = if tokens.is_dark {
        mix(tokens.bg, f.tint, 0.04)
    } else {
        mix(tokens.stage, f.tint, 0.12)
    };
    mesh.colored_vertex(Pos2::new(center.x - radius * 0.12, center.y - radius * 0.14), core);
    let steps = 56;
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

    // Rim highlight + soft inner atmospheric ring.
    painter.circle_stroke(
        center,
        radius,
        Stroke::new(1.3, alpha(f.tint, if tokens.is_dark { 0.42 } else { 0.46 })),
    );
    painter.circle_stroke(
        center,
        radius - 1.5,
        Stroke::new(3.0, alpha(f.tint, if tokens.is_dark { 0.08 } else { 0.06 })),
    );

    // Subtle hotspot glow centered around the active region on the visible side.
    if tokens.is_dark {
        let focus = f
            .route
            .map(|(_, to)| to)
            .unwrap_or(HOME);
        let (fp, fd) = basis.project(unit(focus.0, focus.1), center, radius);
        if fd > 0.05 {
            radial_glow(painter, fp, radius * 0.42, alpha(f.tint, 0.18 * fd.min(1.0)));
        }
    }

    // Far-side faint grid & coastlines for authentic 3D transparency.
    let coastline = match f.style {
        Style::Off => None,
        _ => Some(&data.coast),
    };
    let grid_alpha = match f.style {
        Style::Off => 0.16,
        Style::Ink => 0.11,
        Style::Wireframe => 0.18,
    };
    if tokens.is_dark && f.style != Style::Off {
        draw_labeled(
            painter,
            &data.graticule,
            &basis,
            center,
            radius,
            Stroke::new(0.8, alpha(f.tint, 0.05)),
            true,
        );
        if let Some(coast) = coastline {
            draw_labeled(
                painter,
                coast,
                &basis,
                center,
                radius,
                Stroke::new(0.9, alpha(f.tint, 0.11)),
                true,
            );
        }
    }
    draw_labeled(
        painter,
        &data.graticule,
        &basis,
        center,
        radius,
        Stroke::new(0.9, alpha(f.tint, grid_alpha)),
        false,
    );
    if let Some(coast) = coastline {
        let ink = if tokens.is_dark {
            mix(f.tint, Color32::from_rgb(255, 240, 200), 0.35)
        } else {
            mix(tokens.text, f.tint, 0.38)
        };
        let glow_w = if f.style == Style::Ink { 5.2 } else { 4.0 };
        let glow_a = if f.style == Style::Ink { 0.22 } else { 0.13 };
        if tokens.is_dark {
            draw_labeled(
                painter,
                coast,
                &basis,
                center,
                radius,
                Stroke::new(glow_w, alpha(f.tint, glow_a)),
                false,
            );
        }
        draw_labeled(
            painter,
            coast,
            &basis,
            center,
            radius,
            Stroke::new(if f.style == Style::Ink { 1.75 } else { 1.25 }, ink),
            false,
        );
    }

    // Origin glowing beacon (always rendered as a quiet anchor if on front hemisphere).
    let (home_p, home_d) = basis.project(unit(HOME.0, HOME.1), center, radius);
    if f.route.is_none() && home_d >= 0.0 {
        let pulse = if f.reduced { 0.0 } else { (f.t * 0.55) % 1.0 };
        radial_glow(painter, home_p, 18.0, alpha(f.tint, 0.38));
        painter.circle_filled(home_p, 3.2, mix(f.tint, Color32::WHITE, 0.55));
        painter.circle_stroke(home_p, 6.0, Stroke::new(1.0, alpha(f.tint, 0.45)));
        if pulse < 0.96 {
            painter.circle_stroke(
                home_p,
                5.0 + pulse * 14.0,
                Stroke::new(1.0, alpha(f.tint, 0.42 * (1.0 - pulse))),
            );
        }
    }

    // Declared route arc & glowing endpoint beacons.
    if let Some((from, to)) = f.route {
        let points = route(from, to);
        let target = (0..points.len())
            .take(((points.len() - 1) as f32 * f.reveal.clamp(0.0, 1.0)).round() as usize + 1)
            .collect::<Vec<_>>();
        let head = target.last().copied().unwrap_or(0);
        let drawn: Vec<[f32; 3]> = target.iter().map(|k| points[*k]).collect();
        let runs = visible_runs(&drawn, &basis, center, radius);
        for run in &runs {
            if run.len() < 2 {
                continue;
            }
            if !f.live || f.reveal < 0.999 {
                let preview = if f.live { 0.78 } else { 0.62 };
                for shape in
                    Shape::dashed_line(run, Stroke::new(1.7, alpha(f.arc, preview)), 4.5, 4.0)
                {
                    painter.add(shape);
                }
            } else {
                painter.add(Shape::line(
                    run.clone(),
                    Stroke::new(5.5, alpha(f.arc, 0.16)),
                ));
                painter.add(Shape::line(run.clone(), Stroke::new(2.0, f.arc)));
            }
        }
        if f.flow > 0.01 && f.reveal > 0.99 {
            let count = 5;
            for k in 0..count {
                let frac = ((f.t * (0.12 + f.flow * 0.5) + k as f32 / count as f32) % 1.0)
                    * (points.len() - 1) as f32;
                let index = frac.floor() as usize;
                let next = (index + 1).min(points.len() - 1);
                let lerp = frac - index as f32;
                let v = [
                    points[index][0] + (points[next][0] - points[index][0]) * lerp,
                    points[index][1] + (points[next][1] - points[index][1]) * lerp,
                    points[index][2] + (points[next][2] - points[index][2]) * lerp,
                ];
                let (p, depth) = basis.project(v, center, radius);
                if depth < 0.0 && (p - center).length() < radius - 1.0 {
                    continue;
                }
                painter.circle_filled(p, 4.0, alpha(f.arc, 0.22));
                painter.circle_filled(p, 1.6, mix(f.arc, Color32::WHITE, 0.65));
            }
        }

        if f.reveal < 0.999 && !f.reduced {
            let (p, depth) = basis.project(points[head], center, radius);
            if depth >= 0.0 || (p - center).length() >= radius - 1.0 {
                radial_glow(painter, p, 10.0, alpha(f.arc, 0.4));
                painter.circle_filled(p, 2.2, mix(f.arc, Color32::WHITE, 0.6));
            }
        }

        if !f.live && !f.reduced {
            let length = (points.len() - 1) as f32;
            let head_frac = (f.t * 0.08) % 1.0;
            for k in 0..10 {
                let frac = head_frac - k as f32 * 0.009;
                if frac < 0.0 {
                    continue;
                }
                let index = (frac * length) as usize;
                let (p, depth) = basis.project(points[index], center, radius);
                if depth < 0.0 {
                    continue;
                }
                let fade = 1.0 - k as f32 / 10.0;
                painter.circle_filled(p, 1.2 + 2.4 * fade, alpha(f.arc, 0.34 * fade));
                if k == 0 {
                    painter.circle_filled(p, 2.0, mix(f.arc, Color32::WHITE, 0.78));
                }
            }
        }

        let (origin, origin_d) = basis.project(unit(from.0, from.1), center, radius);
        let pulse = if f.reduced { 0.0 } else { (f.t * 0.6) % 1.0 };
        if origin_d >= -0.05 {
            radial_glow(painter, origin, 10.0, alpha(f.tint, 0.28));
            painter.circle_filled(origin, 2.6, mix(f.tint, Color32::WHITE, 0.55));
            if pulse < 0.98 {
                painter.circle_stroke(
                    origin,
                    3.0 + pulse * 10.0,
                    Stroke::new(1.0, alpha(f.tint, 0.42 * (1.0 - pulse))),
                );
            }
        }
        let (destination, depth) = basis.project(unit(to.0, to.1), center, radius);
        if f.reveal > 0.02 && (depth >= 0.0 || (destination - center).length() >= radius - 1.0) {
            radial_glow(painter, destination, 19.0, alpha(f.arc, 0.42));
            painter.circle_filled(destination, 3.6, mix(f.arc, Color32::WHITE, 0.55));
            painter.circle_stroke(destination, 6.5, Stroke::new(1.1, alpha(f.arc, 0.55)));
            if pulse < 0.98 {
                painter.circle_stroke(
                    destination,
                    5.0 + pulse * 15.0,
                    Stroke::new(1.0, alpha(f.arc, 0.42 * (1.0 - pulse))),
                );
            }
        }
    }

    // Orbit front halves with sparkles.
    if presence > 0.001 {
        for orbit in orbits.iter() {
            let (_, front) = orbit.split(center, radius * 1.26, f.spin);
            for run in front {
                add_ring(
                    painter,
                    run,
                    orbit.dotted,
                    Stroke::new(1.1, alpha(f.tint, 0.34 * presence)),
                );
            }
            for k in 0..orbit.sparkles {
                let theta = orbit.phase
                    + k as f32 * (std::f32::consts::TAU / orbit.sparkles as f32)
                    + f.spin * orbit.speed * 2.0;
                let (p, depth) = orbit.sample(theta, center, radius * 1.26);
                if depth < 0.0 {
                    continue;
                }
                radial_glow(painter, p, 6.0, alpha(f.tint, 0.30 * presence));
                painter.circle_filled(p, 1.3, alpha(Color32::WHITE, 0.9 * presence));
            }
        }
    }

    if f.ripple < 1.0 {
        painter.circle_stroke(
            center,
            radius * (1.0 + 0.24 * f.ripple),
            Stroke::new(2.0, alpha(f.tint, 0.42 * (1.0 - f.ripple))),
        );
    }

    if f.press > 0.01 {
        painter.circle_stroke(
            center,
            radius + 2.0,
            Stroke::new(1.5, alpha(f.tint, 0.55 * f.press)),
        );
    }
}

fn add_ring(painter: &egui::Painter, run: Vec<Pos2>, dotted: bool, stroke: Stroke) {
    if dotted {
        for shape in Shape::dashed_line(&run, stroke, 2.0, 4.0) {
            painter.add(shape);
        }
    } else {
        painter.add(Shape::line(run, stroke));
    }
}

fn draw_labeled(
    painter: &egui::Painter,
    lines: &Polylines,
    basis: &Basis,
    center: Pos2,
    radius: f32,
    stroke: Stroke,
    back: bool,
) {
    for line in lines.lines() {
        let mut run: Vec<Pos2> = Vec::new();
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

struct Orbit {
    tilt: f32,
    yaw: f32,
    speed: f32,
    dotted: bool,
    sparkles: usize,
    phase: f32,
}

impl Orbit {
    fn sample(&self, theta: f32, center: Pos2, radius: f32) -> (Pos2, f32) {
        let (sin_t, cos_t) = theta.sin_cos();
        let tilt = self.tilt * DEG;
        let yaw = self.yaw * DEG;
        let x0 = cos_t;
        let y0 = sin_t * tilt.cos();
        let z0 = sin_t * tilt.sin();
        let x = x0 * yaw.cos() + z0 * yaw.sin();
        let depth = -x0 * yaw.sin() + z0 * yaw.cos();
        (
            Pos2::new(center.x + x * radius, center.y - y0 * radius * 0.88),
            depth,
        )
    }

    fn split(&self, center: Pos2, radius: f32, spin: f32) -> (Vec<Vec<Pos2>>, Vec<Vec<Pos2>>) {
        let mut back: Vec<Vec<Pos2>> = Vec::new();
        let mut front: Vec<Vec<Pos2>> = Vec::new();
        let mut run: Vec<Pos2> = Vec::new();
        let mut run_back = false;
        let steps = 120;
        for k in 0..=steps {
            let theta = k as f32 / steps as f32 * std::f32::consts::TAU + spin * self.speed;
            let (p, depth) = self.sample(theta, center, radius);
            let is_back = depth < 0.0;
            if !run.is_empty() && is_back != run_back {
                let target = if run_back { &mut back } else { &mut front };
                if run.len() > 1 {
                    target.push(std::mem::take(&mut run));
                } else {
                    run.clear();
                }
            }
            run_back = is_back;
            run.push(p);
        }
        if run.len() > 1 {
            if run_back {
                back.push(run);
            } else {
                front.push(run);
            }
        }
        (back, front)
    }
}

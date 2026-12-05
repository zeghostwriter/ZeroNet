//! The globe: coastlines, graticule, route and orbits, drawn orthographically.
//!
//! The data and the camera are the phone app's (`ZeroNet-Mobile`,
//! `ui/home/Globe.kt`): coastlines from Natural Earth's 1:110m land polygons,
//! a 15° graticule, and one label point per country. Nothing here looks
//! anything up: the route is the relationship between two places, drawn as an
//! illustration.
//!
//! A point is on the visible hemisphere when its depth toward the viewer is
//! positive. Lines that cross the silhouette are cut there, so the far side
//! never bleeds through the front.

use std::collections::HashMap;
use std::sync::OnceLock;

use eframe::egui::{self, Color32, Pos2, Shape, Stroke};

use crate::theme::{alpha, mix};

const LAND: &[u8] = include_bytes!("../assets/globe/land.bin");
const COUNTRIES: &str = include_str!("../assets/globe/countries.txt");

/// The fixed point the app draws as the origin. A public constant: the desktop
/// app never reads a location from the machine.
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

/// A set of polylines on the unit sphere: `xyz` holds three floats per point,
/// `starts` the first point of each line, with a final entry equal to the
/// point count.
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

    /// The label point for a country code, or `None` when unknown.
    pub fn country(&self, code: &str) -> Option<(f32, f32)> {
        let key = code.trim().to_ascii_uppercase();
        self.countries.get(key.as_str()).copied()
    }

    pub fn knows(&self, code: &str) -> bool {
        self.country(code).is_some()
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

/// `land.bin`: a u16 ring count, then per ring a u16 point count and i16
/// latitude and longitude in hundredths of a degree.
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

/// Meridians and parallels every 15°, sampled every 3°.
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

const DEG: f32 = std::f32::consts::PI / 180.0;

/// The unit vector for a latitude and longitude: x toward 0°E, z toward the
/// north pole.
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

/// An orthographic camera: a point on the sphere facing the viewer, with the
/// screen basis it implies.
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

/// The great-circle route between two places, 72 points apart.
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

/// Split a projected line where it passes behind the sphere, so the far side
/// is never drawn over the near side.
fn visible_runs(points: &[[f32; 3]], basis: &Basis, center: Pos2, radius: f32) -> Vec<Vec<Pos2>> {
    let mut runs = Vec::new();
    let mut run: Vec<Pos2> = Vec::new();
    for v in points {
        let (p, depth) = basis.project(*v, center, radius);
        let hidden = depth < -0.002;
        if hidden {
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

/// `render` draws a whole globe into `rect`. Every moving value is passed in;
/// this function reads no clock.
pub struct Frame<'a> {
    pub painter: &'a egui::Painter,
    pub rect: egui::Rect,
    pub camera: Camera,
    pub radius: f32,
    pub tokens: &'a crate::theme::Tokens,
    /// The phase colour, already eased.
    pub tint: Color32,
    /// The route colour, already eased.
    pub arc: Color32,
    pub style: Style,
    /// `(from, to)` in degrees, when the user declared a destination.
    pub route: Option<((f32, f32), (f32, f32))>,
    /// 0 = hidden, 1 = fully drawn.
    pub reveal: f32,
    /// True once the machine is running: the route stops being a preview.
    pub live: bool,
    /// Seconds; drives the ambient movement.
    pub t: f32,
    /// 0 = still, 1 = turning.
    pub orbit: f32,
    /// How far the orbits have turned, in radians, integrated by the caller.
    pub spin: f32,
    /// A one-shot ring, 0..1, or 2 for none.
    pub ripple: f32,
    /// 0..1: how much traffic is moving, which sets the particle pulse rate.
    pub flow: f32,
    pub reduced: bool,
    /// A press, 0..1, scaling the globe in.
    pub press: f32,
}

pub fn render(f: &Frame<'_>) {
    let data = GlobeData::load();
    let center = f.rect.center();
    let radius = f.radius;
    let basis = f.camera.basis();
    let tokens = f.tokens;
    let painter = f.painter;

    // Bezel: 72 ticks, longer every 15°, turning with the camera. An instrument
    // reads the sphere; it does not decorate it.
    let bezel_r = radius * 1.13;
    painter.circle_stroke(
        center,
        radius,
        Stroke::new(1.0, alpha(f.tint, if tokens.is_dark { 0.22 } else { 0.30 })),
    );
    for k in 0..72 {
        let angle = k as f32 * 5.0 * DEG - f.camera.lon * DEG;
        let long = k % 6 == 0;
        let inner = bezel_r - if long { 7.0 } else { 3.5 };
        let (sin, cos) = angle.sin_cos();
        painter.line_segment(
            [
                Pos2::new(center.x + cos * inner, center.y + sin * inner),
                Pos2::new(center.x + cos * bezel_r, center.y + sin * bezel_r),
            ],
            Stroke::new(
                1.0,
                alpha(f.tint, if long { 0.30 } else { 0.14 }),
            ),
        );
    }
    painter.circle_stroke(
        center,
        bezel_r,
        Stroke::new(1.0, alpha(f.tint, 0.10)),
    );

    // The sweep: one arm of the bezel turning slowly while nothing is running,
    // so a quiet screen still says the instrument is awake.
    if !f.reduced {
        let base = f.t * 0.18;
        for k in 0..16 {
            let a = base - k as f32 * 0.012;
            let fade = 1.0 - k as f32 / 16.0;
            let (sin, cos) = a.sin_cos();
            painter.line_segment(
                [
                    Pos2::new(center.x + cos * (bezel_r - 1.0), center.y + sin * (bezel_r - 1.0)),
                    Pos2::new(center.x + cos * (bezel_r + 5.0), center.y + sin * (bezel_r + 5.0)),
                ],
                Stroke::new(1.4, alpha(f.tint, 0.28 * fade * (1.0 - f.orbit.min(1.0)))),
            );
        }
    }

    // Orbits, back halves: drawn before the body so the sphere hides them.
    let orbits = [
        Orbit { tilt: 74.0, yaw: 18.0, speed: 0.55, dotted: false, sparkles: 3, phase: 0.4 },
        Orbit { tilt: 62.0, yaw: -42.0, speed: -0.34, dotted: true, sparkles: 2, phase: 2.1 },
        Orbit { tilt: 88.0, yaw: 64.0, speed: 0.21, dotted: false, sparkles: 2, phase: 4.4 },
    ];
    let presence = f.orbit;
    if presence > 0.001 {
        for orbit in orbits.iter() {
            let (back, _) = orbit.split(center, radius * 1.30, f.spin);
            for run in back {
                add_ring(painter, run, orbit.dotted, Stroke::new(1.0, alpha(f.tint, 0.26 * presence)));
            }
        }
    }

    // The body: a radial fan, lighter at the centre, so the sphere has depth.
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(center, mix(tokens.stage, tokens.surface, 1.0));
    let steps = 48;
    let rim = if tokens.is_dark {
        mix(tokens.bg, tokens.stage, 0.55)
    } else {
        mix(tokens.surface, tokens.bg, 0.35)
    };
    for k in 0..=steps {
        let angle = k as f32 / steps as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(
            Pos2::new(center.x + angle.cos() * radius, center.y + angle.sin() * radius),
            rim,
        );
    }
    for k in 0..steps as u32 {
        mesh.add_triangle(0, k + 1, k + 2);
    }
    painter.add(Shape::mesh(mesh));

    // A soft inner shadow at the rim, so the sphere sits in the page.
    for k in 0..3 {
        let inset = radius - 1.0 - k as f32 * 2.5;
        painter.circle_stroke(
            center,
            inset,
            Stroke::new(
                2.5,
                alpha(
                    if tokens.is_dark { Color32::BLACK } else { tokens.border },
                    0.10 - k as f32 * 0.03,
                ),
            ),
        );
    }

    // The wireframe: far side first, faintly, then the near side in ink.
    let coastline = match f.style {
        Style::Off => None,
        _ => Some(&data.coast),
    };
    let grid_alpha = match f.style {
        Style::Off => 0.16,
        Style::Ink => 0.14,
        Style::Wireframe => 0.24,
    };
    let far = if tokens.is_dark { 1.0 } else { 0.0 };
    if far > 0.0 && f.style != Style::Off {
        draw_labeled(
            painter,
            &data.graticule,
            &basis,
            center,
            radius,
            Stroke::new(1.0, alpha(f.tint, 0.06)),
            true,
        );
        if let Some(coast) = coastline {
            draw_labeled(
                painter,
                coast,
                &basis,
                center,
                radius,
                Stroke::new(1.0, alpha(f.tint, 0.10)),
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
        Stroke::new(1.0, alpha(f.tint, grid_alpha)),
        false,
    );
    if let Some(coast) = coastline {
        let ink = if tokens.is_dark {
            mix(f.tint, tokens.text, 0.28)
        } else {
            mix(tokens.text, f.tint, 0.25)
        };
        let glow = if f.style == Style::Ink { 0.20 } else { 0.10 };
        draw_labeled(
            painter,
            coast,
            &basis,
            center,
            radius,
            Stroke::new(3.4, alpha(f.tint, glow)),
            false,
        );
        draw_labeled(
            painter,
            coast,
            &basis,
            center,
            radius,
            Stroke::new(if f.style == Style::Ink { 1.8 } else { 1.35 }, ink),
            false,
        );
    }

    // The route.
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
                let preview = if f.live { 0.7 } else { 0.45 };
                for shape in Shape::dashed_line(
                    &run,
                    Stroke::new(1.6, alpha(f.arc, preview)),
                    5.0,
                    5.0,
                ) {
                    painter.add(shape);
                }
            } else {
                painter.add(Shape::line(
                    run.clone(),
                    Stroke::new(4.4, alpha(f.arc, 0.14)),
                ));
                painter.add(Shape::line(
                    run.clone(),
                    Stroke::new(1.8, f.arc),
                ));
            }
        }
        // A particle stream along the route while traffic is flowing: the
        // spacing is the phase and the speed is the model's own flow value.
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
                painter.circle_filled(p, 3.4, alpha(f.arc, 0.18));
                painter.circle_filled(p, 1.5, mix(f.arc, Color32::WHITE, 0.55));
            }
        }

        // The comet: the only thing that moves before a listener exists.
        if f.reveal < 0.999 && !f.reduced {
            let (p, depth) = basis.project(points[head], center, radius);
            if depth >= 0.0 || (p - center).length() >= radius - 1.0 {
                painter.circle_filled(p, 5.0, alpha(f.arc, 0.22));
                painter.circle_filled(p, 2.0, mix(f.arc, Color32::WHITE, 0.5));
            }
        }

        // Before the machine runs, one slow tracer walks the declared route:
        // proof the line is a route and not a drawn arc.
        if !f.reveal.is_finite() || f.reveal < 0.999 {
            let _ = &head;
        }
        if !f.live && !f.reduced {
            let length = (points.len() - 1) as f32;
            let head_frac = (f.t * 0.06) % 1.0;
            for k in 0..10 {
                let frac = head_frac - k as f32 * 0.008;
                if frac < 0.0 {
                    continue;
                }
                let index = (frac * length) as usize;
                let next = (index + 1).min(points.len() - 1);
                let (p, depth) = basis.project(points[index], center, radius);
                let _ = next;
                if depth < 0.0 {
                    continue;
                }
                let fade = 1.0 - k as f32 / 10.0;
                painter.circle_filled(p, 1.2 + 2.6 * fade, alpha(f.arc, 0.30 * fade));
                if k == 0 {
                    painter.circle_filled(p, 1.8, mix(f.arc, Color32::WHITE, 0.7));
                }
            }
        }

        // The two ends: the origin always, the destination once revealed.
        let (origin, _) = basis.project(unit(from.0, from.1), center, radius);
        let pulse = if f.reduced { 0.0 } else { (f.t * 0.6) % 1.0 };
        painter.circle_filled(origin, 2.6, mix(f.tint, tokens.text, 0.45));
        if pulse < 0.98 {
            painter.circle_stroke(
                origin,
                3.0 + pulse * 11.0,
                Stroke::new(1.0, alpha(f.tint, 0.45 * (1.0 - pulse))),
            );
        }
        let (destination, depth) = basis.project(unit(to.0, to.1), center, radius);
        if f.reveal > 0.02 && (depth >= 0.0 || (destination - center).length() >= radius - 1.0) {
            painter.circle_filled(destination, 3.2, f.arc);
            painter.circle_stroke(destination, 6.0, Stroke::new(1.0, alpha(f.arc, 0.45)));
            if pulse < 0.98 {
                painter.circle_stroke(
                    destination,
                    4.0 + pulse * 14.0,
                    Stroke::new(1.0, alpha(f.arc, 0.4 * (1.0 - pulse))),
                );
            }
        }
    }

    // Orbit front halves, with sparkles riding them.
    if presence > 0.001 {
        for orbit in orbits.iter() {
            let (_, front) = orbit.split(center, radius * 1.30, f.spin);
            for run in front {
                add_ring(painter, run, orbit.dotted, Stroke::new(1.0, alpha(f.tint, 0.30 * presence)));
            }
            for k in 0..orbit.sparkles {
                let theta = orbit.phase
                    + k as f32 * (std::f32::consts::TAU / orbit.sparkles as f32)
                    + f.spin * orbit.speed * 2.0;
                let (p, depth) = orbit.sample(theta, center, radius * 1.30);
                if depth < 0.0 {
                    continue;
                }
                painter.circle_filled(p, 3.2, alpha(f.tint, 0.20 * presence));
                painter.circle_filled(p, 1.2, alpha(Color32::WHITE, 0.85 * presence));
            }
        }
    }

    // A connected ripple leaving the sphere.
    if f.ripple < 1.0 {
        painter.circle_stroke(
            center,
            radius * (1.0 + 0.22 * f.ripple),
            Stroke::new(2.0, alpha(f.tint, 0.4 * (1.0 - f.ripple))),
        );
    }

    // Press feedback: the rim tightens.
    if f.press > 0.01 {
        painter.circle_stroke(
            center,
            radius + 2.0,
            Stroke::new(1.4, alpha(f.tint, 0.5 * f.press)),
        );
    }

    // The caption, permanently: this is an illustration.
    let caption = egui::Align2::CENTER_BOTTOM;
    painter.text(
        Pos2::new(center.x, f.rect.bottom()),
        caption,
        "ORTHOGRAPHIC · ILLUSTRATION, NOT A LOCATION LOOKUP",
        crate::theme::mono(8.5),
        alpha(tokens.muted, 0.85),
    );
}

/// A ring run, dotted or solid.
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
    /// A point on the ring and its depth: positive is toward the viewer.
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

    /// The ring split into the half behind the sphere and the half in front,
    /// with each half kept as consecutive runs so a broken ring stays broken.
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

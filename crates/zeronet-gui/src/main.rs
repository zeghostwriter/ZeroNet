//! ZeroNet's desktop window.
//!
//! This is the graphical counterpart to `zeronet-tui`: the same daemon, the
//! same database, the same state machine, ledger and traffic strip. It exists
//! because a terminal is not the product everyone wants; the logic underneath
//! is shared, so the two windows cannot disagree about what a connection is
//! doing.
//!
//! The rule from the terminal carries over: nothing on this screen is invented.
//! A listener is bound only after a real loopback connection accepts. A check
//! that has not run says so. A port the engine does not report says
//! `unavailable`, not zero.
//!
//! The globe is the control. It is the phone app's orthographic world, and it
//! draws the route between two declared places — never a location lookup.

mod globe;
mod screens;
mod theme;
mod widgets;

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, Key, Margin, Pos2, Rect, Sense, Stroke,
    StrokeKind, Vec2,
};
use egui::epaint::TextShape;

use zeronet_tui::daemon::{
    validate_profile, ConnectionStatus, DaemonStats, EngineOptions, ZeroNetDaemon,
};
use zeronet_tui::db::{AppSettings, ConfigRecord, Database};
use zeronet_tui::diagnostics::{Bundle, BundleSettings, Inputs, Report};
use zeronet_tui::evidence::{Claim, Ledger, Measurement, Observed, RowId};
use zeronet_tui::machine::{Event, Machine, Phase};
use zeronet_tui::traffic::{Sample, TrafficStrip};

use theme::{alpha, mix, Mode, Paint, Smooth, Tokens};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    Profiles,
    Ledger,
    Diagnostics,
    Settings,
}

impl Tab {
    pub const ALL: [(Tab, &'static str); 5] = [
        (Tab::Dashboard, "Dashboard"),
        (Tab::Profiles, "Profiles"),
        (Tab::Ledger, "Ledger"),
        (Tab::Diagnostics, "Diagnostics"),
        (Tab::Settings, "Settings"),
    ];
}

pub enum Probe {
    Listener { address: String, reachable: bool },
    Exit(Result<zeronet_tui::ping::ExitProbe, String>),
}

/// Everything that moves, in one place, stepped once per frame.
pub struct Anim {
    pub tint: Paint,
    pub arc: Paint,
    pub orbit: Smooth,
    pub reveal: Smooth,
    pub press: Smooth,
    pub ripple: f32,
    pub ripple_on: bool,
    pub spin: f32,
    /// The rail's selection, as an index that glides between rows.
    pub rail_marker: Smooth,
    pub rail_hover: [Smooth; 5],
    pub rail_select: [Smooth; 5],
}

impl Anim {
    fn new(tokens: &Tokens) -> Self {
        Self {
            tint: Paint::new(tokens.accent, 0.09),
            arc: Paint::new(tokens.accent_bright, 0.12),
            orbit: Smooth::new(0.0, 0.22),
            reveal: Smooth::new(0.0, 0.28),
            press: Smooth::new(0.0, 0.06),
            ripple: 2.0,
            ripple_on: false,
            spin: 0.0,
            rail_marker: Smooth::new(0.0, 0.18),
            rail_hover: [Smooth::new(0.0, 0.10); 5],
            rail_select: [Smooth::new(0.0, 0.16); 5],
        }
    }
}

/// A screenshot the window takes of itself, for the design docs. It is a
/// development aid: nothing in the running app uses it.
pub struct Capture {
    pub path: std::path::PathBuf,
    pub settle_ms: u128,
    pub requested: bool,
}

/// How the window was asked to open. Defaults are what a user gets.
#[derive(Clone)]
pub struct Launch {
    pub size: (f32, f32),
    pub mode: Mode,
    pub tab: Tab,
    pub calibrate: bool,
    pub route: String,
    pub capture: Option<std::path::PathBuf>,
    pub settle_ms: u128,
    /// Connect as soon as the window opens. Used by the screenshot runs and
    /// by anyone scripting the app; the control behaves exactly as if the
    /// globe had been clicked.
    pub connect: bool,
}

impl Default for Launch {
    fn default() -> Self {
        Self {
            size: (1440.0, 900.0),
            mode: Mode::Dark,
            tab: Tab::Dashboard,
            calibrate: false,
            route: String::new(),
            capture: None,
            settle_ms: 900,
            connect: false,
        }
    }
}

pub struct Gui {
    /// Kept alive for the daemon's tasks and the probes.
    pub runtime: tokio::runtime::Runtime,
    pub db: Database,
    pub daemon: Arc<ZeroNetDaemon>,
    pub status_rx: tokio::sync::watch::Receiver<DaemonStats>,
    pub stats: DaemonStats,
    pub settings: AppSettings,
    pub configs: Vec<ConfigRecord>,
    pub selected: usize,

    pub machine: Machine,
    pub traffic: TrafficStrip,
    pub ledger: Ledger,
    pub diagnostics: Option<Report>,

    pub tab: Tab,
    pub notice: Option<(String, bool)>,
    pub connected_since: Option<Instant>,

    pub next_sample: Instant,
    pub next_probe: Instant,
    pub probe_in_flight: bool,
    pub probe_failures: u8,
    pub probe_tx: tokio::sync::mpsc::UnboundedSender<Probe>,
    pub probe_rx: tokio::sync::mpsc::UnboundedReceiver<Probe>,
    pub exit_in_flight: bool,

    pub exit_ip: Option<String>,
    pub first_byte_ms: Option<f64>,

    // ---- presentation -----------------------------------------------------
    pub mode: Mode,
    pub tokens: Tokens,
    pub reduced: bool,
    pub style: globe::Style,
    pub compact: bool,
    pub clock: f32,
    pub last_clock: f32,
    pub dt: f32,
    pub frames: u64,
    pub started: Instant,
    pub anim: Anim,
    pub cam_lat: f32,
    pub cam_lon: f32,
    pub drag_until: f32,
    pub pressed: bool,
    pub country: String,
    pub declared: Option<(f32, f32)>,
    pub country_known: bool,
    pub title_clicks: u32,
    pub title_jolt_until: f32,
    pub calibration: bool,
    pub calibration_opened: f32,
    pub reveal_until: f32,
    pub search: String,
    pub last_phase: Phase,
    pub capture: Option<Capture>,
}

impl Gui {
    fn new(cc: &eframe::CreationContext<'_>, launch: Launch) -> Self {
        let tokens = Tokens::of(launch.mode);
        cc.egui_ctx.set_visuals(tokens.visuals());

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("a tokio runtime");
        let _guard = runtime.enter();

        let db = Database::open_default()
            .or_else(|_| Database::open_temporary("zeronet-gui"))
            .expect("a database");
        let settings = db.load_settings();
        let configs = db.get_configs().unwrap_or_default();
        let selected = configs
            .iter()
            .position(|config| config.is_active)
            .unwrap_or(0);

        let daemon = Arc::new(ZeroNetDaemon::spawn());
        let status_rx = daemon.status_receiver();
        let stats = status_rx.borrow().clone();

        let (probe_tx, probe_rx) = tokio::sync::mpsc::unbounded_channel();
        let now = Instant::now();
        let ledger = Ledger::build(&Claim::default(), &Observed::default(), now);

        let mut gui = Self {
            runtime,
            db,
            daemon,
            status_rx,
            stats,
            settings,
            configs,
            selected,
            machine: Machine::new(now),
            traffic: TrafficStrip::new(240),
            ledger,
            diagnostics: None,
            tab: launch.tab,
            notice: None,
            connected_since: None,
            next_sample: now,
            next_probe: now,
            probe_in_flight: false,
            probe_failures: 0,
            probe_tx,
            probe_rx,
            exit_in_flight: false,
            exit_ip: None,
            first_byte_ms: None,
            mode: launch.mode,
            tokens,
            reduced: false,
            style: globe::Style::Wireframe,
            compact: false,
            clock: 0.0,
            last_clock: 0.0,
            dt: 0.016,
            frames: 0,
            started: now,
            anim: Anim::new(&tokens),
            cam_lat: globe::HOME.0,
            cam_lon: globe::HOME.1,
            drag_until: 0.0,
            pressed: false,
            country: launch.route.clone(),
            declared: globe::GlobeData::load().country(&launch.route),
            country_known: true,
            title_clicks: 0,
            title_jolt_until: 0.0,
            calibration: launch.calibrate,
            calibration_opened: 0.0,
            reveal_until: 0.0,
            search: String::new(),
            last_phase: Phase::Idle,
            capture: launch.capture.map(|path| Capture {
                path,
                settle_ms: launch.settle_ms,
                requested: false,
            }),
        };
        gui.rebuild_ledger(now);
        if launch.connect {
            gui.connect();
        }
        gui
    }

    pub fn profile(&self) -> Option<&ConfigRecord> {
        self.configs.get(self.selected)
    }

    pub fn options(&self) -> EngineOptions {
        EngineOptions {
            socks_port: self.settings.socks_port,
            http_port: self.settings.http_port,
            tun_mtu: self.settings.tun_mtu,
            tun_mode: false,
            ..EngineOptions::default()
        }
    }

    /// The declared route, if both ends are known.
    pub fn route(&self) -> Option<((f32, f32), (f32, f32))> {
        self.declared.map(|to| (globe::HOME, to))
    }

    fn connect(&mut self) {
        let Some(profile) = self.profile().cloned() else {
            self.notice("No profile is stored. Import one first.", false);
            return;
        };
        let now = Instant::now();
        self.machine.apply(Event::ConnectRequested, now);
        let options = self.options();
        match validate_profile(&profile.raw_content, &options) {
            Ok(()) => {
                self.machine.apply(
                    Event::ParseSucceeded {
                        protocol: profile.protocol.clone(),
                    },
                    now,
                );
            }
            Err(reason) => {
                self.machine
                    .apply(Event::ParseFailed { reason: reason.clone() }, now);
                self.notice(reason, false);
                return;
            }
        }
        let result = self.runtime.block_on(self.daemon.connect(
            profile.raw_content.clone(),
            profile.remark.clone(),
            options,
        ));
        match result {
            Ok(()) => {
                self.machine.apply(Event::EngineStarting, Instant::now());
                self.notice(format!("Starting {}.", profile.remark), true);
            }
            Err(error) => {
                self.machine.apply(
                    Event::EngineFailed {
                        reason: error.to_string(),
                    },
                    Instant::now(),
                );
                self.notice(error.to_string(), false);
            }
        }
    }

    fn disconnect(&mut self) {
        self.machine
            .apply(Event::DisconnectRequested, Instant::now());
        if let Err(error) = self.runtime.block_on(self.daemon.disconnect()) {
            self.notice(error.to_string(), false);
        }
    }

    pub fn toggle(&mut self) {
        if self.machine.phase().is_live() {
            self.disconnect();
        } else {
            self.connect();
        }
    }

    pub fn notice(&mut self, text: impl Into<String>, good: bool) {
        self.notice = Some((text.into(), good));
    }

    fn poll(&mut self) {
        let next = self.status_rx.borrow().clone();
        let now = Instant::now();

        if next.revision != self.stats.revision || next.upload_bytes != self.stats.upload_bytes {
            match next.status {
                ConnectionStatus::Error => {
                    if let Some(reason) = next.error_msg.clone() {
                        self.machine.apply(Event::EngineFailed { reason }, now);
                    }
                }
                ConnectionStatus::Connecting => {
                    self.machine.apply(Event::EngineStarting, now);
                }
                ConnectionStatus::Disconnected if self.machine.phase().is_live() => {
                    self.traffic.freeze("engine stopped", now);
                    self.machine.apply(Event::EngineStopped, now);
                }
                _ => {}
            }
            self.machine.apply(
                Event::TrafficObserved {
                    up_bps: next.upload_speed_bps,
                    down_bps: next.download_speed_bps,
                },
                now,
            );
            if next.status == ConnectionStatus::Connected {
                self.connected_since.get_or_insert(now);
            } else if next.status == ConnectionStatus::Disconnected {
                self.connected_since = None;
            }
            self.stats = next.clone();
        }

        // Sample only while the machine is running: an idle strip has no
        // samples, and says so, rather than recording four hundred zeros.
        if now >= self.next_sample {
            if self.machine.phase().is_live() {
                self.traffic.push(Sample {
                    at: now,
                    up_bps: self.stats.upload_speed_bps,
                    down_bps: self.stats.download_speed_bps,
                });
            }
            self.next_sample = now + zeronet_tui::tokens::TRAFFIC_SAMPLE;
        }

        while let Ok(message) = self.probe_rx.try_recv() {
            match message {
                Probe::Listener { address, reachable } => {
                    self.probe_in_flight = false;
                    if reachable {
                        self.probe_failures = 0;
                        // Only report a bind when the address is new: the probe
                        // runs every second, and a machine that kept hearing
                        // "bound" would log a note each time and reset the
                        // phase clock, which would make the elapsed readout lie.
                        if self.machine.listener() != Some(address.as_str()) {
                            self.machine.apply(Event::ListenerBound { address }, now);
                        }
                    } else {
                        self.probe_failures = self.probe_failures.saturating_add(1);
                        match self.machine.phase() {
                            Phase::Arming
                                if self.machine.elapsed(now) > Duration::from_secs(10) =>
                            {
                                let waited = self.machine.elapsed(now);
                                self.machine
                                    .apply(Event::ListenerTimeout { address, waited }, now);
                            }
                            Phase::Listening | Phase::Carrying
                                if self.probe_failures >= 2 =>
                            {
                                self.machine
                                    .apply(Event::ListenerLost { address }, now);
                            }
                            _ => {}
                        }
                    }
                    self.rebuild_ledger(now);
                }
                Probe::Exit(result) => {
                    self.exit_in_flight = false;
                    match result {
                        Ok(probe) => {
                            self.exit_ip = Some(probe.ip.clone());
                            self.first_byte_ms = Some(probe.first_byte.as_secs_f64() * 1000.0);
                            self.notice(format!("Exit check: {}.", probe.ip), true);
                            self.ledger.record(
                                RowId::ExitIp,
                                Measurement::Measured {
                                    value: probe.ip.clone(),
                                    at: now,
                                    method: "user-requested exit check".into(),
                                },
                            );
                            self.ledger.record(
                                RowId::Egress,
                                Measurement::Measured {
                                    value: format!("one request exited as {}", probe.ip),
                                    at: now,
                                    method: "user-requested exit check".into(),
                                },
                            );
                            self.ledger.record(
                                RowId::FirstByte,
                                Measurement::Measured {
                                    value: zeronet_tui::tokens::Metric::millis(
                                        probe.first_byte.as_secs_f64() * 1000.0,
                                    ),
                                    at: now,
                                    method: "test request through the listener".into(),
                                },
                            );
                        }
                        Err(reason) => {
                            self.notice(format!("Exit check failed: {reason}"), false);
                            self.ledger
                                .record(RowId::ExitIp, Measurement::Failed { reason, at: now });
                        }
                    }
                }
            }
        }

        if self.machine.should_probe_listener() && !self.probe_in_flight && now >= self.next_probe
        {
            self.begin_probe(now);
        }

        self.rebuild_ledger(now);

        // A phase change leaves a ring behind: the machine moved, the screen
        // says so.
        let phase = self.machine.phase();
        if phase != self.last_phase {
            if phase == Phase::Listening || phase == Phase::Carrying {
                self.anim.ripple = 0.0;
                self.anim.ripple_on = true;
            }
            self.last_phase = phase;
        }
    }

    fn begin_probe(&mut self, now: Instant) {
        self.probe_in_flight = true;
        self.next_probe = now + Duration::from_secs(1);
        let port = self.settings.socks_port;
        let address = format!("127.0.0.1:{port}");
        let tx = self.probe_tx.clone();
        self.runtime.spawn(async move {
            let reachable = tokio::time::timeout(
                Duration::from_millis(400),
                tokio::net::TcpStream::connect(("127.0.0.1", port)),
            )
            .await
            .map(|result| result.is_ok())
            .unwrap_or(false);
            let _ = tx.send(Probe::Listener { address, reachable });
        });
    }

    pub fn run_exit_check(&mut self) {
        if self.exit_in_flight {
            return;
        }
        self.exit_in_flight = true;
        let port = self.settings.socks_port;
        let tx = self.probe_tx.clone();
        self.runtime.spawn(async move {
            let result = zeronet_tui::ping::exit_ip(port).await;
            let _ = tx.send(Probe::Exit(result));
        });
    }

    pub fn rebuild_ledger(&mut self, now: Instant) {
        let profile = self.profile();
        let protocol = profile.map(|p| p.protocol.clone()).unwrap_or_default();
        let (transport, security) = profile
            .map(|p| transport_and_security(&p.raw_content))
            .unwrap_or_else(|| ("tcp".into(), "none".into()));
        let country = country_code(&self.country);
        let claim = Claim {
            protocol,
            listener_socks: format!("127.0.0.1:{}", self.settings.socks_port),
            listener_http: format!("127.0.0.1:{}", self.settings.http_port),
            transport,
            security,
            server_country: country,
            tun: false,
            mtu: self.settings.tun_mtu,
        };
        let observed = Observed {
            listener: self.machine.listener().map(str::to_owned),
            bytes_up: self.stats.upload_bytes,
            bytes_down: self.stats.download_bytes,
            active_connections: self.stats.active_connections,
            tun_active: false,
            first_byte_ms: self.first_byte_ms,
            resolver: None,
            clock_skew_ms: None,
            exit_ip: self.exit_ip.clone(),
        };
        let mut ledger = Ledger::build(&claim, &observed, now);
        for id in [RowId::ExitIp, RowId::Egress, RowId::FirstByte] {
            if let Some(row) = self.ledger.row(id) {
                if row.measured.is_measured() || matches!(row.measured, Measurement::Failed { .. })
                {
                    ledger.record(id, row.measured.clone());
                }
            }
        }
        self.ledger = ledger;
    }

    pub fn run_diagnostics(&mut self) {
        let parse =
            |raw: &str| validate_profile(raw, &self.options()).map(|_| "profile".to_string());
        let profile = self.profile().map(|p| p.raw_content.clone());
        let inputs = Inputs {
            socks_port: self.settings.socks_port,
            http_port: self.settings.http_port,
            mtu: self.settings.tun_mtu,
            profile: profile.as_deref(),
            parse: &parse,
            dns: None,
            dns_name: "cloudflare.com",
            clock_skew_ms: None,
            clock_error: None,
        };
        self.diagnostics = Some(Report::run(&inputs, Instant::now()));
        self.notice("Local checks finished.", true);
    }

    fn export_bundle(&mut self) {
        let Some(report) = self.diagnostics.as_ref() else {
            self.notice("Run the local checks first.", false);
            return;
        };
        let bundle = Bundle::build(
            report,
            BundleSettings {
                socks_port: self.settings.socks_port,
                http_port: self.settings.http_port,
                tun_enabled: false,
                mtu: self.settings.tun_mtu,
                app_version: env!("CARGO_PKG_VERSION").into(),
                platform: std::env::consts::OS.into(),
            },
            self.profile().map(|p| p.raw_content.as_str()),
            &[],
            format!(
                "{}Z",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            ),
        );
        let path = std::env::current_dir()
            .unwrap_or_default()
            .join("zeronet-diagnostics.json");
        match std::fs::write(&path, bundle.to_json()) {
            Ok(()) => self.notice(format!("Wrote {}.", path.display()), true),
            Err(error) => self.notice(format!("Could not write the bundle: {error}"), false),
        }
    }

    fn set_mode(&mut self, ctx: &egui::Context, mode: Mode) {
        self.mode = mode;
        self.tokens = Tokens::of(mode);
        ctx.set_visuals(self.tokens.visuals());
        self.anim = Anim::new(&self.tokens);
    }

    /// Step the eased values and the camera. Called once per frame, before any
    /// painting.
    fn animate(&mut self) {
        let tokens = self.tokens;
        let phase = self.machine.phase();
        let dt = self.dt;
        let target_tint = if phase == Phase::Stopped {
            tokens.muted
        } else {
            tokens.phase(phase)
        };
        self.anim.tint.step(target_tint, dt);
        let arc = match phase {
            Phase::Failed => tokens.err,
            Phase::Carrying => tokens.ok_bright,
            Phase::Listening => tokens.info,
            Phase::Stopped => tokens.muted,
            _ => tokens.accent_bright,
        };
        self.anim.arc.step(arc, dt);

        let orbit = match phase {
            Phase::Parsing | Phase::Arming | Phase::Listening | Phase::Carrying => 1.0,
            Phase::Draining => 0.45,
            Phase::Failed => 0.25,
            _ => 0.0,
        };
        let reveal = if self.route().is_some() { 1.0 } else { 0.0 };
        if self.reduced {
            self.anim.orbit.snap(orbit);
            self.anim.reveal.snap(reveal);
            self.anim.press.snap(if self.pressed { 1.0 } else { 0.0 });
        } else {
            self.anim.orbit.step(orbit, dt);
            self.anim.reveal.step(reveal, dt);
            self.anim
                .press
                .step(if self.pressed { 1.0 } else { 0.0 }, dt);
        }
        self.anim.spin += dt * (0.25 + self.anim.orbit.get() * 1.3);
        if self.anim.ripple_on {
            self.anim.ripple += dt / 0.7;
            if self.anim.ripple >= 1.0 {
                self.anim.ripple_on = false;
            }
        }

        // The camera: a slow sway around the fixed origin, or the middle of a
        // declared route while the machine is running.
        let mut target_lat = globe::HOME.0 + (self.clock * 0.19).sin() * 5.5;
        let mut target_lon = globe::HOME.1 + (self.clock * 0.11).cos() * 7.0;
        if self.anim.orbit.get() > 0.15 {
            if let Some((from, to)) = self.route() {
                let mid = midpoint(from, to);
                target_lat = target_lat * 0.25 + mid.0 * 0.75;
                target_lon = globe::lerp_longitude(target_lon, mid.1, 0.75);
            }
        }
        if self.clock >= self.drag_until {
            let k = if self.reduced {
                1.0
            } else {
                1.0 - (-dt / 0.65).exp()
            };
            self.cam_lat += (target_lat - self.cam_lat) * k;
            self.cam_lon = globe::lerp_longitude(self.cam_lon, target_lon, k);
        }
    }

    /// The amount of traffic, squeezed into 0..1 for the route's particles.
    pub fn flow(&self) -> f32 {
        let rate = (self.stats.upload_speed_bps + self.stats.download_speed_bps) as f32;
        if rate <= 1.0 {
            return 0.0;
        }
        ((1.0 + rate).ln() / (1.0 + 4_000_000.0f32).ln()).clamp(0.0, 1.0)
    }

    /// The capture path the design docs use: the window photographs itself,
    /// so an occluded window still produces a true frame.
    fn maybe_capture(&mut self, ctx: &egui::Context) {
        if let Some(capture) = self.capture.as_mut() {
            if !capture.requested && self.started.elapsed().as_millis() >= capture.settle_ms {
                capture.requested = true;
                let path = capture.path.clone();
                ctx.request_screenshot(move |image| {
                    write_ppm(&path, &image);
                    std::process::exit(0);
                });
            }
            ctx.request_repaint_after(Duration::from_millis(16));
        }
    }

    fn title_click(&mut self) {
        self.title_clicks += 1;
        self.title_jolt_until = self.clock + 0.9;
        self.calibration_opened = self.clock;
        if self.title_clicks >= 5 {
            self.title_clicks = 0;
            self.calibration = true;
        }
    }
}

pub fn country_code(text: &str) -> Option<String> {
    let code = text.trim().to_ascii_uppercase();
    if code.len() == 2 {
        Some(code)
    } else {
        None
    }
}

fn midpoint(a: (f32, f32), b: (f32, f32)) -> (f32, f32) {
    let va = globe::unit(a.0, a.1);
    let vb = globe::unit(b.0, b.1);
    let mut v = [va[0] + vb[0], va[1] + vb[1], va[2] + vb[2]];
    let len = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2])
        .sqrt()
        .max(1.0e-6);
    v = [v[0] / len, v[1] / len, v[2] / len];
    globe::lat_lon_of(v)
}

pub fn transport_and_security(raw: &str) -> (String, String) {
    let parsed: Option<serde_json::Value> = serde_json::from_str(raw).ok();
    let stream = parsed
        .as_ref()
        .and_then(|value| value.get("outbounds"))
        .and_then(|outbounds| outbounds.get(0))
        .and_then(|outbound| outbound.get("streamSettings"));
    let field = |name: &str, fallback: &str| {
        stream
            .and_then(|settings| settings.get(name))
            .and_then(|value| value.as_str())
            .unwrap_or(fallback)
            .to_string()
    };
    (field("network", "tcp"), field("security", "none"))
}

pub fn format_elapsed(at: Instant) -> String {
    let seconds = at.elapsed().as_secs();
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3600 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        format!("{}h {:02}m", seconds / 3600, (seconds % 3600) / 60)
    }
}

pub fn mmss(seconds: u64) -> String {
    format!("{:02}:{:02}", seconds / 60, seconds % 60)
}

pub fn tag_color(tokens: &Tokens, measurement: &Measurement) -> Color32 {
    match measurement {
        Measurement::Measured { .. } => tokens.ok,
        Measurement::NotChecked { .. } => tokens.muted,
        Measurement::Unavailable { .. } => tokens.muted,
        Measurement::Failed { .. } => tokens.err,
    }
}

/// A Unix timestamp in seconds as a UTC civil date. The arithmetic is
/// Howard Hinnant's `civil_from_days`, so no timezone database is involved and
/// the label can say UTC truthfully.
pub fn date_utc(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let time = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        time / 3600,
        (time % 3600) / 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// A profile name as the window can draw it. The bundled fonts have no emoji,
/// so a regional-indicator pair becomes the two letters it stands for and
/// other pictographs are dropped; text in every other script is passed through
/// untouched.
pub fn display_name(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let regional = ('\u{1F1E6}'..='\u{1F1FF}').contains(&c);
        if regional && i + 1 < chars.len() && ('\u{1F1E6}'..='\u{1F1FF}').contains(&chars[i + 1]) {
            out.push((b'A' + (c as u32 - 0x1F1E6) as u8) as char);
            out.push((b'A' + (chars[i + 1] as u32 - 0x1F1E6) as u8) as char);
            i += 2;
            continue;
        }
        let code = c as u32;
        let pictograph = matches!(code, 0x1F000..=0x1FAFF | 0x2600..=0x27BF | 0xFE0F | 0x200D | 0x2B00..=0x2BFF);
        if !pictograph {
            out.push(c);
        }
        i += 1;
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// True when a string contains Arabic-script letters, which this build draws
/// without joining or right-to-left ordering.
pub fn has_arabic(text: &str) -> bool {
    text.chars().any(|c| matches!(c as u32, 0x0600..=0x06FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF))
}

pub fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut out: String = text.chars().take(limit.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// A profile's JSON with every secret masked. The key names come from the
/// config format, not from a guess about the shape.
pub fn redacted(raw: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return "<this profile is not readable as JSON>".into();
    };
    mask_secrets(&mut value);
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "<unreadable>".into())
}

fn mask_secrets(value: &mut serde_json::Value) {
    const SECRET: [&str; 10] = [
        "id",
        "password",
        "uuid",
        "publicKey",
        "privateKey",
        "shortId",
        "auth",
        "key",
        "token",
        "secret",
    ];
    match value {
        serde_json::Value::Object(map) => {
            for (key, entry) in map.iter_mut() {
                if SECRET.contains(&key.as_str()) {
                    if let serde_json::Value::String(text) = entry {
                        if !text.is_empty() {
                            *text = "••••••••".into();
                        }
                    }
                } else {
                    mask_secrets(entry);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                mask_secrets(item);
            }
        }
        _ => {}
    }
}

// ------------------------------------------------------------------ shell ---

impl eframe::App for Gui {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = root.ctx().clone();
        let time = ctx.input(|i| i.time) as f32;
        self.dt = (time - self.last_clock).clamp(0.0, 0.1);
        self.last_clock = time;
        self.clock = time;
        self.frames += 1;

        self.poll();
        self.animate();

        // The calibration card takes the whole window: no panel underneath can
        // take a click while it is up.
        if self.calibration {
            self.calibration_card(&ctx);
            self.maybe_capture(&ctx);
            ctx.request_repaint_after(Duration::from_millis(33));
            return;
        }

        if ctx.input(|i| i.key_pressed(Key::Space)) && !ctx.egui_wants_keyboard_input() {
            self.toggle();
        }
        for (index, (tab, _)) in Tab::ALL.iter().enumerate() {
            let key = match index {
                0 => Key::Num1,
                1 => Key::Num2,
                2 => Key::Num3,
                3 => Key::Num4,
                _ => Key::Num5,
            };
            if ctx.input(|i| i.key_pressed(key)) {
                self.tab = *tab;
            }
        }
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.calibration = false;
        }

        self.chrome(root);
        self.rail(root);
        self.recorder(root);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(self.tokens.bg)
                    .inner_margin(Margin::symmetric(18, 14)),
            )
            .show(root, |ui| match self.tab {
                Tab::Dashboard => self.dashboard(ui),
                Tab::Profiles => self.profiles(ui),
                Tab::Ledger => self.ledger_screen(ui),
                Tab::Diagnostics => self.diagnostics_screen(ui),
                Tab::Settings => self.settings_screen(ui),
            });

        self.calibration_card(&ctx);

        self.maybe_capture(&ctx);

        let live = self.machine.phase().is_live();
        let interval = if self.reduced {
            250
        } else if live || self.anim.orbit.get() > 0.02 || self.title_jolt_until > self.clock {
            16
        } else {
            33
        };
        ctx.request_repaint_after(Duration::from_millis(interval));
    }
}

impl Gui {
    fn chrome(&mut self, root: &mut egui::Ui) {
        let tokens = self.tokens;
        let phase = self.machine.phase();
        let tint = self.anim.tint.get();
        let clock = self.clock;
        let jolt = ((self.title_jolt_until - clock) / 0.9).clamp(0.0, 1.0);
        let clicks = self.title_clicks;
        let mut toggle_mode = false;

        egui::Panel::top("chrome")
            .exact_size(54.0)
            .frame(egui::Frame::new().fill(tokens.bg))
            .show(root, |ui| {
                let (rect, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 53.0), Sense::hover());
                let painter = ui.painter().clone();
                painter.line_segment(
                    [rect.left_bottom(), rect.right_bottom()],
                    Stroke::new(1.0, tokens.hairline),
                );

                let mark = self.paint_wordmark(&painter, rect, jolt);
                let hit = ui.interact(mark, egui::Id::unique("wordmark"), Sense::click());
                if hit.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                if hit.clicked() {
                    self.title_click();
                }
                if clicks >= 3 && jolt < 0.4 {
                    painter.text(
                        Pos2::new(mark.left() + 26.0, mark.bottom() - 2.0),
                        Align2::LEFT_TOP,
                        if clicks == 4 { "one more" } else { "again" },
                        theme::mono(8.0),
                        alpha(tokens.muted, 0.75),
                    );
                }

                // The state chip: phase, and the listener when there is one.
                let listener = self
                    .machine
                    .listener()
                    .map(|address| format!("on {address}"))
                    .unwrap_or_else(|| "no listener".into());
                let chip_text = format!(
                    "{}  {}  ·  {}",
                    phase.glyph(),
                    phase.label().to_uppercase(),
                    listener
                );
                let font = theme::mono(10.0);
                let galley = painter.layout_no_wrap(chip_text.clone(), font.clone(), tokens.text);
                let chip = Rect::from_min_size(
                    Pos2::new(mark.right() + 22.0, rect.center().y - 11.0),
                    Vec2::new(galley.size().x + 26.0, 22.0),
                );
                painter.rect_filled(
                    chip,
                    CornerRadius::same(11),
                    mix(tokens.bg, tint, if tokens.is_dark { 0.12 } else { 0.08 }),
                );
                painter.rect_stroke(
                    chip,
                    CornerRadius::same(11),
                    Stroke::new(1.0, alpha(tint, 0.55)),
                    StrokeKind::Inside,
                );
                painter.circle_filled(Pos2::new(chip.left() + 11.0, chip.center().y), 3.0, tint);
                painter.text(
                    Pos2::new(chip.left() + 20.0, chip.center().y),
                    Align2::LEFT_CENTER,
                    chip_text,
                    font,
                    if phase == Phase::Idle {
                        tokens.muted
                    } else {
                        mix(tokens.text, tint, 0.35)
                    },
                );

                // Right: the theme switch, and the version.
                let switch = Rect::from_min_size(
                    Pos2::new(rect.right() - 96.0, rect.center().y - 12.0),
                    Vec2::new(76.0, 24.0),
                );
                let hit = ui.interact(switch, egui::Id::unique("theme"), Sense::click());
                if hit.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                let hover = hit.hovered();
                let painter = ui.painter();
                painter.rect_filled(
                    switch,
                    CornerRadius::same(12),
                    if hover { tokens.surface_hi } else { tokens.surface },
                );
                painter.rect_stroke(
                    switch,
                    CornerRadius::same(12),
                    Stroke::new(
                        1.0,
                        if hover { tokens.accent_dim } else { tokens.border },
                    ),
                    StrokeKind::Inside,
                );
                let icon = Pos2::new(switch.left() + 15.0, switch.center().y);
                if self.mode == Mode::Dark {
                    painter.circle_filled(icon, 4.2, tokens.accent);
                    painter.circle_filled(
                        Pos2::new(icon.x + 2.4, icon.y - 1.8),
                        3.6,
                        if hover { tokens.surface_hi } else { tokens.surface },
                    );
                } else {
                    painter.circle_filled(icon, 3.4, tokens.accent);
                    for k in 0..6 {
                        let a = k as f32 / 6.0 * std::f32::consts::TAU;
                        painter.line_segment(
                            [
                                Pos2::new(icon.x + a.cos() * 5.4, icon.y + a.sin() * 5.4),
                                Pos2::new(icon.x + a.cos() * 7.4, icon.y + a.sin() * 7.4),
                            ],
                            Stroke::new(1.0, tokens.accent),
                        );
                    }
                }
                painter.text(
                    Pos2::new(switch.left() + 27.0, switch.center().y),
                    Align2::LEFT_CENTER,
                    if self.mode == Mode::Dark { "dark" } else { "light" },
                    theme::mono(9.5),
                    tokens.muted,
                );
                if hit.clicked() {
                    toggle_mode = true;
                }
                painter.text(
                    Pos2::new(switch.left() - 16.0, rect.center().y),
                    Align2::RIGHT_CENTER,
                    concat!("v", env!("CARGO_PKG_VERSION")),
                    theme::mono(8.5),
                    alpha(tokens.muted, 0.6),
                );
            });

        if toggle_mode {
            let next = self.mode.other();
            let ctx = root.ctx().clone();
            self.set_mode(&ctx, next);
        }
    }

    fn paint_wordmark(&self, painter: &egui::Painter, rect: Rect, jolt: f32) -> Rect {
        let tokens = self.tokens;
        let clock = self.clock;
        let base = Pos2::new(rect.left() + 20.0, rect.center().y - 10.0);
        // The mark: three rings and a core, drawn not imported.
        for k in 0..3 {
            painter.circle_stroke(
                Pos2::new(base.x + 8.0, base.y + 10.0),
                3.0 + k as f32 * 4.2,
                Stroke::new(1.0, alpha(tokens.accent, 0.5 - k as f32 * 0.13)),
            );
        }
        painter.circle_filled(
            Pos2::new(base.x + 8.0, base.y + 10.0),
            1.8,
            tokens.accent_bright,
        );

        let font = egui::FontId::monospace(19.0);
        let mut x = base.x + 26.0;
        let color = mix(tokens.accent, Color32::WHITE, 0.12 * jolt);
        for (index, letter) in "ZERONET".chars().enumerate() {
            let angle = (clock * 31.0 + index as f32 * 1.4).sin() * 0.055 * jolt;
            let dy = (clock * 43.0 + index as f32 * 1.9).sin() * 2.6 * jolt;
            let galley = painter.layout_no_wrap(letter.to_string(), font.clone(), color);
            let advance = galley.size().x;
            if jolt > 0.02 {
                for (offset, tint) in [
                    (-2.6 * jolt, Color32::from_rgb(255, 43, 214)),
                    (2.6 * jolt, Color32::from_rgb(34, 227, 255)),
                ] {
                    painter.add(TextShape {
                        pos: Pos2::new(x + offset, base.y + dy),
                        galley: galley.clone(),
                        underline: Stroke::NONE,
                        fallback_color: tint,
                        override_text_color: Some(alpha(tint, 0.5 * jolt)),
                        opacity_factor: 1.0,
                        angle,
                    });
                }
            }
            painter.add(TextShape {
                pos: Pos2::new(x, base.y + dy),
                galley,
                underline: Stroke::NONE,
                fallback_color: color,
                override_text_color: Some(color),
                opacity_factor: 1.0,
                angle,
            });
            x += advance + 1.5;
        }
        Rect::from_min_max(
            Pos2::new(rect.left() + 14.0, base.y - 4.0),
            Pos2::new(x, base.y + 26.0),
        )
    }

    fn rail(&mut self, root: &mut egui::Ui) {
        let tokens = self.tokens;
        let phase = self.machine.phase();
        let tint = self.anim.tint.get();
        let clock = self.clock;
        let dt = self.dt;
        let reduced = self.reduced;
        let current = self.tab;
        let listener = self.machine.listener().map(str::to_string);
        let since = self.connected_since;
        let selected_index = Tab::ALL
            .iter()
            .position(|(tab, _)| *tab == current)
            .unwrap_or(0);

        // The marker is a position on the rail, not a per-row flag: stepping
        // it toward the chosen index lets the highlight glide between rows.
        if reduced {
            self.anim.rail_marker.snap(selected_index as f32);
        } else {
            self.anim.rail_marker.step(selected_index as f32, dt);
        }
        let marker = self.anim.rail_marker.get();
        let mut chosen = None;

        egui::Panel::left("rail")
            .exact_size(168.0)
            .resizable(false)
            .frame(egui::Frame::new().fill(tokens.bg))
            .show(root, |ui| {
                let (rect, _) =
                    ui.allocate_exact_size(Vec2::new(167.0, ui.available_height()), Sense::hover());
                let painter = ui.painter().clone();

                // The rail's edge. While the machine runs, a bright segment
                // travels down it: the same signal the stage draws on the globe.
                painter.line_segment(
                    [rect.right_top(), rect.right_bottom()],
                    Stroke::new(1.0, tokens.hairline),
                );
                if phase.is_live() && !reduced {
                    let span = 54.0;
                    let travel = (clock * 80.0) % (rect.height() + span) - span;
                    for step in 0..14 {
                        let t = step as f32 / 13.0;
                        let y = travel + t * span;
                        if y <= rect.top() || y >= rect.bottom() {
                            continue;
                        }
                        let fade = (1.0 - (t - 0.5).abs() * 2.0).max(0.0);
                        painter.line_segment(
                            [
                                Pos2::new(rect.right() - 0.5, y),
                                Pos2::new(rect.right() - 0.5, y + span / 13.0),
                            ],
                            Stroke::new(1.5, alpha(tint, fade * 0.45)),
                        );
                    }
                }

                let row_h = 56.0;
                let gap = 6.0;
                let left = rect.left() + 12.0;
                let width = rect.width() - 24.0;
                let top = rect.top() + 18.0;

                // The pill that carries the selection, drawn once at an
                // interpolated position so it reads as one object moving.
                let pill = Rect::from_min_size(
                    Pos2::new(left, top + marker * (row_h + gap)),
                    Vec2::new(width, row_h),
                );
                painter.rect_filled(pill, CornerRadius::same(3), alpha(tokens.surface, 0.92));
                painter.rect_stroke(
                    pill,
                    CornerRadius::same(3),
                    Stroke::new(1.0, alpha(tokens.accent, 0.30)),
                    StrokeKind::Inside,
                );
                painter.rect_filled(
                    Rect::from_min_size(
                        Pos2::new(pill.left(), pill.top() + 13.0),
                        Vec2::new(2.0, pill.height() - 26.0),
                    ),
                    CornerRadius::same(1),
                    tokens.accent,
                );

                for (index, (tab, label)) in Tab::ALL.iter().enumerate() {
                    let row = Rect::from_min_size(
                        Pos2::new(left, top + index as f32 * (row_h + gap)),
                        Vec2::new(width, row_h),
                    );
                    let hit = ui.interact(row, egui::Id::unique(("rail", index)), Sense::click());
                    if hit.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    }

                    let selected = current == *tab;
                    let hover = self.anim.rail_hover[index].step(
                        if hit.hovered() { 1.0 } else { 0.0 },
                        if reduced { 1.0 } else { dt },
                    );
                    let select = self.anim.rail_select[index].step(
                        if selected { 1.0 } else { 0.0 },
                        if reduced { 1.0 } else { dt },
                    );

                    let icon = Pos2::new(row.left() + 25.0 + hover * 1.5, row.center().y);
                    if select > 0.01 {
                        painter.circle_stroke(
                            icon,
                            9.0 + 9.0 * select,
                            Stroke::new(1.0, alpha(tokens.accent, 0.20 * (1.0 - select))),
                        );
                    }
                    let ink = mix(tokens.muted, tokens.accent_bright, select.max(hover * 0.35));
                    Self::nav_glyph(&painter, *tab, icon, ink, 1.2);

                    painter.text(
                        Pos2::new(row.left() + 45.0 + hover * 2.0, row.center().y - 7.0),
                        Align2::LEFT_CENTER,
                        label.to_uppercase(),
                        theme::mono(10.5),
                        mix(tokens.muted, tokens.text, select.max(hover * 0.5)),
                    );
                    painter.text(
                        Pos2::new(row.left() + 45.0 + hover * 2.0, row.center().y + 8.0),
                        Align2::LEFT_CENTER,
                        Self::nav_note(*tab),
                        theme::mono(8.0),
                        alpha(tokens.muted, 0.55 + 0.40 * select.max(hover)),
                    );

                    if hit.clicked() {
                        chosen = Some(*tab);
                    }
                }

                // A quiet spine joins the navigation to the state readout, with
                // one dot travelling down it: the rail is a circuit, not a list.
                let card_top = rect.bottom() - 140.0;
                let spine_start = top + 4.0 * (row_h + gap) + row_h + 10.0;
                let spine_end = card_top - 14.0;
                if spine_end > spine_start {
                    let x = left + 25.0;
                    let mut y = spine_start;
                    while y < spine_end {
                        let segment = (spine_end - y).min(3.0);
                        painter.line_segment(
                            [Pos2::new(x, y), Pos2::new(x, y + segment)],
                            Stroke::new(1.0, alpha(tokens.hairline, 0.9)),
                        );
                        y += 7.0;
                    }
                    let travel = if reduced {
                        0.0
                    } else {
                        ((clock * 0.16) % 1.0) * (spine_end - spine_start)
                    };
                    for trail in (0..5).rev() {
                        let fade = 1.0 - trail as f32 / 5.0;
                        painter.circle_filled(
                            Pos2::new(x, spine_start + travel - trail as f32 * 3.0),
                            1.4 * fade,
                            alpha(tint, 0.30 * fade),
                        );
                    }
                    painter.circle_filled(Pos2::new(x, spine_start + travel), 1.8, tint);
                }

                // The state spine: a live readout, not a label. The wave is a
                // breath in the machine's colour; it never claims a rate.
                let card = Rect::from_min_size(
                    Pos2::new(rect.left() + 12.0, card_top),
                    Vec2::new(rect.width() - 24.0, 128.0),
                );
                painter.rect_filled(card, CornerRadius::same(3), alpha(tokens.surface, 0.7));
                painter.rect_stroke(
                    card,
                    CornerRadius::same(3),
                    Stroke::new(1.0, tokens.hairline),
                    StrokeKind::Inside,
                );

                let dot = Pos2::new(card.left() + 14.0, card.top() + 16.0);
                let pulse = if phase.is_live() && !reduced {
                    (clock * 2.6).sin().max(0.0)
                } else {
                    0.0
                };
                painter.circle_filled(dot, 3.0 + pulse * 1.2, tint);
                painter.circle_stroke(
                    dot,
                    5.0 + pulse * 3.0,
                    Stroke::new(1.0, alpha(tint, 0.20 * (1.0 - pulse))),
                );
                painter.text(
                    Pos2::new(card.left() + 24.0, card.top() + 16.0),
                    Align2::LEFT_CENTER,
                    phase.label().to_uppercase(),
                    theme::mono(9.5),
                    tint,
                );
                painter.text(
                    Pos2::new(card.left() + 10.0, card.top() + 33.0),
                    Align2::LEFT_TOP,
                    listener.as_deref().unwrap_or("no listener"),
                    theme::mono(8.5),
                    alpha(tokens.muted, 0.9),
                );
                painter.line_segment(
                    [
                        Pos2::new(card.left() + 10.0, card.top() + 46.0),
                        Pos2::new(card.right() - 10.0, card.top() + 46.0),
                    ],
                    Stroke::new(1.0, alpha(tokens.hairline, 0.9)),
                );

                let wave = Rect::from_min_max(
                    Pos2::new(card.left() + 10.0, card.top() + 52.0),
                    Pos2::new(card.right() - 10.0, card.top() + 100.0),
                );
                let mid = wave.center().y;
                painter.line_segment(
                    [Pos2::new(wave.left(), mid), Pos2::new(wave.right(), mid)],
                    Stroke::new(1.0, alpha(tokens.hairline, 0.8)),
                );
                let amp = match phase {
                    Phase::Carrying => 9.0,
                    Phase::Listening | Phase::Arming | Phase::Parsing => 6.0,
                    Phase::Draining => 4.0,
                    Phase::Failed => 2.0,
                    _ => 2.5,
                } * if reduced { 0.0 } else { 1.0 };
                let steps = 48;
                let mut front = Vec::with_capacity(steps + 1);
                let mut back = Vec::with_capacity(steps + 1);
                for step in 0..=steps {
                    let t = step as f32 / steps as f32;
                    let x = wave.left() + t * wave.width();
                    let env = (t * std::f32::consts::PI).sin();
                    let y = mid
                        + ((clock * 2.1 + t * 10.0).sin() * 0.7
                            + (clock * 3.7 - t * 17.0).sin() * 0.3)
                            * amp
                            * env;
                    let y2 = mid + (clock * 1.4 - t * 7.0).sin() * amp * 0.45 * env;
                    front.push(Pos2::new(x, y));
                    back.push(Pos2::new(x, y2));
                }
                painter.add(egui::Shape::line(
                    back,
                    Stroke::new(1.0, alpha(tint, 0.20)),
                ));
                painter.add(egui::Shape::line(
                    front,
                    Stroke::new(1.2, alpha(tint, 0.8)),
                ));

                painter.text(
                    Pos2::new(card.left() + 10.0, card.bottom() - 10.0),
                    Align2::LEFT_BOTTOM,
                    since
                        .map(|since| format!("up {}", format_elapsed(since)))
                        .unwrap_or_else(|| "not connected".into()),
                    theme::mono(8.5),
                    alpha(tokens.muted, 0.85),
                );
                if phase.is_live() {
                    painter.text(
                        Pos2::new(card.right() - 10.0, card.bottom() - 10.0),
                        Align2::RIGHT_BOTTOM,
                        "LIVE",
                        theme::mono(8.0),
                        alpha(tint, 0.8),
                    );
                }
            });

        if let Some(tab) = chosen {
            self.tab = tab;
        }
    }

fn nav_note(tab: Tab) -> &'static str {
    match tab {
        Tab::Dashboard => "the stage",
        Tab::Profiles => "stored routes",
        Tab::Ledger => "claims & proof",
        Tab::Diagnostics => "the bundle",
        Tab::Settings => "ports & theme",
    }
}

/// One line-art glyph per tab, drawn from primitives rather than shipped as an
/// icon font or a texture: the rail stays crisp at any scale and carries no
/// asset. `center` is the glyph's middle, `weight` the main stroke width.
fn nav_glyph(painter: &egui::Painter, tab: Tab, center: Pos2, color: Color32, weight: f32) {
    let stroke = Stroke::new(weight, color);
    let thin = Stroke::new(1.0, color);
    match tab {
        // A globe: the horizon, the equator, one meridian, and a satellite.
        Tab::Dashboard => {
            painter.circle_stroke(center, 6.2, stroke);
            painter.line_segment(
                [
                    Pos2::new(center.x - 6.2, center.y),
                    Pos2::new(center.x + 6.2, center.y),
                ],
                thin,
            );
            let mut meridian = Vec::with_capacity(19);
            for step in 0..=18 {
                let angle = step as f32 / 18.0 * std::f32::consts::TAU;
                meridian.push(Pos2::new(
                    center.x + angle.sin() * 2.7,
                    center.y - angle.cos() * 6.2,
                ));
            }
            painter.add(egui::Shape::line(meridian, thin));
            painter.circle_filled(Pos2::new(center.x + 4.6, center.y - 4.0), 1.3, color);
        }
        // Two stored cards, the front one holding two rows.
        Tab::Profiles => {
            painter.rect_stroke(
                Rect::from_center_size(center + Vec2::new(-1.6, -1.6), Vec2::new(10.0, 12.0)),
                CornerRadius::same(2),
                thin,
                StrokeKind::Inside,
            );
            let front =
                Rect::from_center_size(center + Vec2::new(1.6, 1.6), Vec2::new(10.0, 12.0));
            painter.rect_filled(front, CornerRadius::same(2), alpha(color, 0.14));
            painter.rect_stroke(front, CornerRadius::same(2), stroke, StrokeKind::Inside);
            for row in 0..2 {
                let y = front.top() + 4.0 + row as f32 * 3.2;
                painter.line_segment(
                    [Pos2::new(front.left() + 2.5, y), Pos2::new(front.right() - 2.5, y)],
                    thin,
                );
            }
        }
        // Three ledger rows, each a dot and a line of unequal length.
        Tab::Ledger => {
            for (row, len) in [6.0f32, 4.5, 5.5].iter().enumerate() {
                let y = center.y - 4.0 + row as f32 * 4.0;
                painter.circle_filled(Pos2::new(center.x - 5.5, y), 1.0, color);
                painter.line_segment(
                    [
                        Pos2::new(center.x - 2.5, y),
                        Pos2::new(center.x + 2.5 + len, y),
                    ],
                    thin,
                );
            }
        }
        // A pulse trace: the shape of a measurement, not a heartbeat icon.
        Tab::Diagnostics => {
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(center.x - 7.0, center.y),
                    Pos2::new(center.x - 4.0, center.y),
                    Pos2::new(center.x - 2.0, center.y - 4.5),
                    Pos2::new(center.x + 0.5, center.y + 5.0),
                    Pos2::new(center.x + 3.0, center.y - 2.5),
                    Pos2::new(center.x + 5.0, center.y),
                    Pos2::new(center.x + 7.0, center.y),
                ],
                stroke,
            ));
        }
        // Three sliders with their knobs at different stops.
        Tab::Settings => {
            for (row, knob) in [-4.0f32, 2.0, -1.0].iter().enumerate() {
                let y = center.y - 4.0 + row as f32 * 4.0;
                painter.line_segment(
                    [Pos2::new(center.x - 6.0, y), Pos2::new(center.x + 6.0, y)],
                    thin,
                );
                painter.circle_filled(Pos2::new(center.x + knob, y), 1.6, color);
            }
        }
    }
}

    fn recorder(&mut self, root: &mut egui::Ui) {
        let tokens = self.tokens;
        let entries: Vec<(String, String)> = self
            .machine
            .log()
            .filter(|transition| !transition.note)
            .map(|transition| {
                (
                    transition.at.elapsed().as_secs().to_string(),
                    transition.to.label().to_string(),
                )
            })
            .collect();

        egui::Panel::bottom("recorder")
            .exact_size(60.0)
            .frame(egui::Frame::new().fill(tokens.bg))
            .show(root, |ui| {
                let (rect, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 59.0), Sense::hover());
                let painter = ui.painter().clone();
                painter.line_segment(
                    [rect.left_top(), rect.right_top()],
                    Stroke::new(1.0, tokens.hairline),
                );
                painter.text(
                    Pos2::new(rect.left() + 20.0, rect.top() + 14.0),
                    Align2::LEFT_TOP,
                    "RECORDER",
                    theme::label(),
                    alpha(tokens.muted, 0.85),
                );
                painter.text(
                    Pos2::new(rect.left() + 20.0, rect.top() + 29.0),
                    Align2::LEFT_TOP,
                    if entries.is_empty() {
                        "no entries".to_string()
                    } else {
                        format!("{} entries", entries.len())
                    },
                    theme::mono(9.0),
                    alpha(tokens.muted, 0.6),
                );

                if entries.is_empty() {
                    painter.text(
                        Pos2::new(rect.left() + 110.0, rect.center().y),
                        Align2::LEFT_CENTER,
                        "Nothing has run in this window. Bind a listener to start the tape.",
                        theme::mono(10.0),
                        tokens.muted,
                    );
                } else {
                    let mut x = rect.left() + 110.0;
                    let skip = entries.len().saturating_sub(6);
                    let shown: Vec<_> = entries.iter().skip(skip).collect();
                    for (index, (age, phase)) in shown.iter().enumerate() {
                        let text = format!("{age}s  {phase}");
                        let galley =
                            painter.layout_no_wrap(text.clone(), theme::mono(10.0), tokens.text);
                        if x + galley.size().x > rect.right() - 20.0 {
                            break;
                        }
                        let color = match phase.as_str() {
                            "failed" => tokens.err,
                            "carrying traffic" | "listening" => tokens.ok,
                            "stopped" => tokens.muted,
                            _ => tokens.accent,
                        };
                        painter.text(
                            Pos2::new(x, rect.center().y),
                            Align2::LEFT_CENTER,
                            text,
                            theme::mono(10.0),
                            color,
                        );
                        x += galley.size().x + 22.0;
                        if index + 1 < shown.len() {
                            painter.circle_filled(
                                Pos2::new(x - 11.0, rect.center().y),
                                1.2,
                                alpha(tokens.muted, 0.5),
                            );
                        }
                    }
                }
            });
    }
}

fn write_ppm(path: &std::path::Path, image: &egui::ColorImage) {
    let [width, height] = image.size;
    let mut file = Vec::with_capacity(width * height * 3 + 32);
    file.extend_from_slice(format!("P6\n{width} {height}\n255\n").as_bytes());
    for pixel in &image.pixels {
        file.push(pixel.r());
        file.push(pixel.g());
        file.push(pixel.b());
    }
    if let Err(error) = std::fs::write(path, file) {
        eprintln!("could not write {}: {error}", path.display());
    }
}

fn parse_launch() -> Launch {
    let mut launch = Launch::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--capture" => {
                if let Some(path) = args.next() {
                    launch.capture = Some(path.into());
                }
            }
            "--settle" => {
                if let Some(ms) = args.next().and_then(|value| value.parse().ok()) {
                    launch.settle_ms = ms;
                }
            }
            "--size" => {
                if let Some(value) = args.next() {
                    let mut parts = value.split(['x', 'X']);
                    if let (Some(w), Some(h)) = (parts.next(), parts.next()) {
                        if let (Ok(w), Ok(h)) = (w.parse(), h.parse()) {
                            launch.size = (w, h);
                        }
                    }
                }
            }
            "--theme" => {
                if let Some(value) = args.next() {
                    launch.mode = if value.eq_ignore_ascii_case("light") {
                        Mode::Light
                    } else {
                        Mode::Dark
                    };
                }
            }
            "--tab" => {
                if let Some(value) = args.next() {
                    launch.tab = match value.as_str() {
                        "profiles" => Tab::Profiles,
                        "ledger" => Tab::Ledger,
                        "diagnostics" => Tab::Diagnostics,
                        "settings" => Tab::Settings,
                        _ => Tab::Dashboard,
                    };
                }
            }
            "--route" => {
                if let Some(value) = args.next() {
                    launch.route = value;
                }
            }
            "--calibrate" => launch.calibrate = true,
            "--connect" => launch.connect = true,
            "--help" => {
                println!(
                    "zeronet-gui [--capture PATH] [--size 1440x900] [--theme dark|light]\n                     \t[--tab dashboard|profiles|ledger|diagnostics|settings]\n                     \t[--route NL] [--calibrate] [--settle MS]"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown argument: {other} (try --help)");
                std::process::exit(2);
            }
        }
    }
    launch
}

/// The window's icon, decoded from the same PNG the packaging ships.
///
/// `packaging/icons/zeronet.png` is a square RGBA image, so it is embedded as
/// is and decoded into the RGBA buffer egui wants for the window manager's
/// icon. Only the PNG chunks needed to reassemble the pixels are read
/// (IHDR, IDAT, PLTE/tRNS for a palette image); ancillary chunks are skipped.
fn app_icon() -> egui::IconData {
    match decode_png(ICON_PNG) {
        Some((rgba, width, height)) => egui::IconData { rgba, width, height },
        None => egui::IconData::default(),
    }
}

const ICON_PNG: &[u8] = include_bytes!("../../../packaging/icons/zeronet.png");

fn decode_png(bytes: &[u8]) -> Option<(Vec<u8>, u32, u32)> {
    if bytes.get(..8)? != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let mut at = 8;
    let (mut width, mut height, mut depth, mut color) = (0, 0, 0, 0);
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();
    while at + 8 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[at..at + 4].try_into().ok()?) as usize;
        let kind = &bytes[at + 4..at + 8];
        let body = bytes.get(at + 8..at + 8 + len)?;
        match kind {
            b"IHDR" => {
                width = u32::from_be_bytes(body[0..4].try_into().ok()?);
                height = u32::from_be_bytes(body[4..8].try_into().ok()?);
                depth = body[8];
                color = body[9];
                if body[12] != 0 {
                    return None;
                }
            }
            b"PLTE" => {
                palette = body.as_chunks::<3>().0.to_vec();
            }
            b"tRNS" => trns = body.to_vec(),
            b"IDAT" => idat.extend_from_slice(body),
            b"IEND" => break,
            _ => {}
        }
        at += 12 + len;
    }
    let channels = match color {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => return None,
    };
    if depth != 8 {
        return None;
    }
    let stride = width as usize * channels as usize;
    let raw = inflate(&idat)?;
    let mut pixels = Vec::with_capacity(stride * height as usize);
    let mut prior = vec![0u8; stride];
    for row in raw.chunks_exact(stride + 1) {
        let filter = row[0];
        let mut line = row[1..].to_vec();
        for i in 0..stride {
            let a = if i >= channels as usize { line[i - channels as usize] } else { 0 };
            let b = prior[i];
            let c = if i >= channels as usize { prior[i - channels as usize] } else { 0 };
            let predict = match filter {
                0 => 0,
                1 => a,
                2 => b,
                3 => ((a as u16 + b as u16) / 2) as u8,
                4 => {
                    let p = a as i16 + b as i16 - c as i16;
                    let (pa, pb, pc) = ((p - a as i16).abs(), (p - b as i16).abs(), (p - c as i16).abs());
                    if pa <= pb && pa <= pc { a } else if pb <= pc { b } else { c }
                }
                _ => return None,
            };
            line[i] = line[i].wrapping_add(predict);
        }
        pixels.extend_from_slice(&line);
        prior = line;
    }
    let mut rgba = Vec::with_capacity(width as usize * height as usize * 4);
    for chunk in pixels.chunks_exact(channels as usize) {
        let [r, g, b, a] = match color {
            0 => [chunk[0], chunk[0], chunk[0], 255],
            2 => [chunk[0], chunk[1], chunk[2], 255],
            3 => {
                let index = chunk[0] as usize;
                let p = palette.get(index).copied().unwrap_or([0, 0, 0]);
                [p[0], p[1], p[2], trns.get(index).copied().unwrap_or(255)]
            }
            4 => [chunk[0], chunk[0], chunk[0], chunk[1]],
            _ => [chunk[0], chunk[1], chunk[2], chunk[3]],
        };
        rgba.extend_from_slice(&[r, g, b, a]);
    }
    Some((rgba, width, height))
}

/// zlib inflate (RFC 1950/1951), stored and fixed/dynamic Huffman blocks.
///
/// A PNG's image data is one zlib stream. This is the whole decoder: a 32 KiB
/// sliding window, LZ77 back-references, and the two Huffman table encodings.
/// It returns `None` on any malformed input rather than guessing.
fn inflate(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 6 {
        return None;
    }
    let cmf = data[0];
    let flg = data[1];
    if cmf & 0x0f != 8 || !((cmf as u16) << 8 | flg as u16).is_multiple_of(31) {
        return None;
    }
    let mut bits = BitReader::new(&data[2..]);
    let mut out = Vec::new();
    loop {
        let last = bits.read(1)?;
        let kind = bits.read(2)?;
        match kind {
            0 => {
                bits.align();
                let len = bits.read(16)? as usize;
                let nlen = bits.read(16)?;
                if len as u16 != !(nlen as u16) {
                    return None;
                }
                for _ in 0..len {
                    out.push(bits.read(8)? as u8);
                }
            }
            1 | 2 => {
                let (lit, dist) = if kind == 1 {
                    (fixed_lit(), fixed_dist())
                } else {
                    let (hlit, hdist) = (bits.read(5)? as usize + 257, bits.read(5)? as usize + 1);
                    let hclen = bits.read(4)? as usize + 4;
                    let order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
                    let mut code_lengths = [0u8; 19];
                    for &slot in order.iter().take(hclen) {
                        code_lengths[slot] = bits.read(3)? as u8;
                    }
                    let cl = Huffman::new(&code_lengths)?;
                    let mut lengths = Vec::with_capacity(hlit + hdist);
                    while lengths.len() < hlit + hdist {
                        match cl.symbol(&mut bits)? {
                            n @ 0..=15 => lengths.push(n as u8),
                            16 => {
                                let prev = *lengths.last()?;
                                let repeat = 3 + bits.read(2)?;
                                for _ in 0..repeat {
                                    lengths.push(prev);
                                }
                            }
                            17 => {
                                let repeat = 3 + bits.read(3)?;
                                lengths.extend(std::iter::repeat_n(0, repeat as usize));
                            }
                            18 => {
                                let repeat = 11 + bits.read(7)?;
                                lengths.extend(std::iter::repeat_n(0, repeat as usize));
                            }
                            _ => return None,
                        }
                    }
                    lengths.truncate(hlit + hdist);
                    let lit = Huffman::new(&lengths[..hlit])?;
                    let dist = Huffman::new(&lengths[hlit..])?;
                    (lit, dist)
                };
                let length_base = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
                let length_extra = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
                let dist_base = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
                let dist_extra = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
                loop {
                    match lit.symbol(&mut bits)? {
                        n @ 0..=255 => out.push(n as u8),
                        256 => break,
                        n @ 257..=285 => {
                            let i = n as usize - 257;
                            let len = length_base[i] as usize + bits.read(length_extra[i] as u32)? as usize;
                            let d = dist.symbol(&mut bits)? as usize;
                            if d >= dist_base.len() {
                                return None;
                            }
                            let back = dist_base[d] as usize + bits.read(dist_extra[d] as u32)? as usize;
                            if back > out.len() {
                                return None;
                            }
                            for _ in 0..len {
                                let byte = out[out.len() - back];
                                out.push(byte);
                            }
                        }
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
        if last == 1 {
            break;
        }
    }
    Some(out)
}

struct BitReader<'a> {
    data: &'a [u8],
    at: usize,
    bit: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0, bit: 0 }
    }

    /// Read `count` bits, first bit read into the least significant place:
    /// DEFLATE packs its fields little-end first.
    fn read(&mut self, count: u32) -> Option<u32> {
        let mut value = 0u32;
        for i in 0..count {
            let byte = *self.data.get(self.at)?;
            value |= (((byte >> self.bit) & 1) as u32) << i;
            self.bit += 1;
            if self.bit == 8 {
                self.bit = 0;
                self.at += 1;
            }
        }
        Some(value)
    }

    fn align(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.at += 1;
        }
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut offsets = [0u16; 16];
        for i in 1..16 {
            offsets[i] = offsets[i - 1] + counts[i - 1];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (symbol, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offsets[l as usize] as usize] = symbol as u16;
                offsets[l as usize] += 1;
            }
        }
        Some(Self { counts, symbols })
    }

    fn symbol(&self, bits: &mut BitReader) -> Option<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= bits.read(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return self.symbols.get((index + (code - first)) as usize).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

fn fixed_lit() -> Huffman {
    let mut lengths = [0u8; 288];
    for (i, l) in lengths.iter_mut().enumerate() {
        *l = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    Huffman::new(&lengths).expect("fixed literal table")
}

fn fixed_dist() -> Huffman {
    let lengths = [5u8; 30];
    Huffman::new(&lengths).expect("fixed distance table")
}

fn main() -> eframe::Result<()> {
    let launch = parse_launch();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([launch.size.0, launch.size.1])
            .with_min_inner_size([1100.0, 700.0])
            .with_title("ZeroNet")
            .with_icon(app_icon()),
        ..Default::default()
    };
    let startup = launch.clone();
    eframe::run_native(
        "ZeroNet",
        options,
        Box::new(move |cc| Ok(Box::new(Gui::new(cc, startup.clone())))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_epoch_is_a_known_date() {
        assert_eq!(date_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(date_utc(1_700_000_000), "2023-11-14 22:13 UTC");
    }

    #[test]
    fn secrets_are_masked_and_nothing_else_is() {
        let raw = r#"{
            "outbounds": [{
                "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "a.example",
                    "port": 443,
                    "users": [{"id": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision"}]
                }]}
            }],
            "remarks": "keep me"
        }"#;
        let masked = redacted(raw);
        assert!(!masked.contains("11111111"));
        assert!(masked.contains("a.example"), "masked = {masked}");
        assert!(masked.contains("keep me"));
        assert!(masked.contains("xtls-rprx-vision"));
    }

    #[test]
    fn an_unreadable_profile_says_so() {
        assert!(redacted("not json").starts_with("<this profile is not readable"));
    }

    #[test]
    fn emoji_become_letters_and_other_scripts_survive() {
        assert_eq!(display_name("\u{1F1F3}\u{1F1F1} | VLESS"), "NL | VLESS");
        assert_eq!(display_name("\u{1F4F1}| @RADPVNE"), "| @RADPVNE");
        assert_eq!(display_name("Ohio-Backup"), "Ohio-Backup");
        assert!(has_arabic("\u{0644}\u{06AF}\u{0631}\u{0627}\u{0645}"));
        assert!(!has_arabic("Ohio-Backup"));
    }

    #[test]
    fn the_window_icon_decodes_to_the_shipped_png() {
        // The embedded icon is packaging/icons/zeronet.png, 512x512 RGBA.
        // A few pixels are pinned so a broken inflate or filter chain fails
        // here instead of quietly drawing a garbled window icon.
        let (rgba, width, height) = decode_png(ICON_PNG).expect("the icon decodes");
        assert_eq!((width, height), (512, 512));
        assert_eq!(rgba.len(), 512 * 512 * 4);
        let at = |x: usize, y: usize| {
            let i = (y * 512 + x) * 4;
            [rgba[i], rgba[i + 1], rgba[i + 2], rgba[i + 3]]
        };
        assert_eq!(at(0, 0), [0, 0, 0, 255]);
        assert_eq!(at(256, 256), [9, 6, 2, 255]);
        assert_eq!(at(100, 300), [62, 31, 0, 255]);
        assert_eq!(at(400, 100), [17, 8, 0, 255]);
        assert_eq!(at(255, 60), [186, 120, 9, 255]);
        let icon = app_icon();
        assert_eq!((icon.width, icon.height), (512, 512));
    }

    #[test]
    fn a_country_code_is_two_letters_or_nothing() {
        assert_eq!(country_code("nl").as_deref(), Some("NL"));
        assert_eq!(country_code("  de ").as_deref(), Some("DE"));
        assert_eq!(country_code(""), None);
        assert_eq!(country_code("nld"), None);
    }
}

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
mod security;
mod theme;
mod widgets;

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, Key, Margin, Pos2, Rect, Sense, Stroke,
    StrokeKind, Vec2,
};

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
    Http { reachable: bool },
    Exit(Result<zeronet_tui::ping::ExitProbe, String>),
    Leak(zero_vpn::leak::LeakReport),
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
        }
    }
}

/// A screenshot the window takes of itself, for the design docs. It is a
/// development aid: nothing in the running app uses it.
pub struct Capture {
    pub path: std::path::PathBuf,
    pub settle_ms: u128,
    pub requested: bool,
    /// The logical size the capture is meant to show. The window asks for it
    /// again once it is open, because a Wayland compositor is free to ignore
    /// `with_inner_size` and did: a run asking for 1440x900 produced a
    /// 1400x875 window. The frame is then checked against this size before it
    /// is written, so a capture cannot be filed under a size it never drew.
    pub size: (f32, f32),
    pub resized: bool,
}

/// How the window was asked to open. Defaults are what a user gets.
#[derive(Clone)]
pub struct Launch {
    pub size: (f32, f32),
    pub mode: Mode,
    pub tab: Tab,
    pub route: String,
    pub capture: Option<std::path::PathBuf>,
    pub settle_ms: u128,
    /// Connect as soon as the window opens. Used by the screenshot runs and
    /// by anyone scripting the app; the control behaves exactly as if the
    /// globe had been clicked.
    pub connect: bool,
    /// Draw the first-launch card even in a capture run.
    pub onboarding: bool,
    /// Draw the idle lock even in a capture run.
    pub locked: bool,
    /// Open the instrument test card on start, for a screenshot of it.
    pub calibrate: bool,
    /// Load a temporary database seeded with synthetic RFC 5737 demo profiles.
    pub demo: bool,
}

impl Default for Launch {
    fn default() -> Self {
        Self {
            size: (1440.0, 900.0),
            mode: Mode::Dark,
            tab: Tab::Dashboard,
            route: String::new(),
            capture: None,
            settle_ms: 900,
            connect: false,
            onboarding: false,
            locked: false,
            calibrate: false,
            demo: false,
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
    pub http_bound: Option<bool>,

    pub exit_ip: Option<String>,
    pub first_byte_ms: Option<f64>,
    /// The last leak test, and whether one is running. `None` means nothing
    /// was measured, which the panel draws as "not checked", never as green.
    pub leak: Option<zero_vpn::leak::LeakReport>,
    pub leak_in_flight: bool,

    // ---- presentation -----------------------------------------------------
    pub mode: Mode,
    pub tokens: Tokens,
    pub brand: Option<egui::TextureHandle>,
    /// Clicks on the sidebar mark, and the test card its fifth click opens.
    pub title_clicks: u32,
    pub calibration: bool,
    pub calibration_opened: f32,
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
    pub reveal_until: f32,
    pub search: String,
    pub last_phase: Phase,
    pub capture: Option<Capture>,

    // ---- desktop security ------------------------------------------------
    pub lock: security::LockUi,
    pub onboarding: bool,
    pub onboarding_step: u8,
    pub split: zero_vpn::SplitTunnel,
    pub trusted: Vec<String>,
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

        let db = if launch.demo {
            let demo_db = Database::open_temporary("zeronet-gui-demo").expect("a demo database");
            seed_demo_profiles(&demo_db);
            demo_db
        } else {
            Database::open_default()
                .or_else(|_| Database::open_temporary("zeronet-gui"))
                .expect("a database")
        };
        let settings = db.load_settings();
        let configs = db.get_configs().unwrap_or_default();
        let selected = configs
            .iter()
            .position(|config| config.is_active)
            .unwrap_or(0);

        let daemon = Arc::new(ZeroNetDaemon::spawn());
        let status_rx = daemon.status_receiver();
        let stats = status_rx.borrow().clone();

        // Desktop security state that the shared database already holds.
        let split = zero_vpn::SplitTunnel::new(
            zero_vpn::split::SplitMode::parse(&settings.split_tunnel_mode),
            parse_json_list(&settings.split_tunnel_apps),
        );
        let trusted = parse_json_list(&settings.trusted_networks);
        let onboarding =
            launch.onboarding || (!settings.onboarding_done && launch.capture.is_none());
        let capturing = launch.capture.is_some();
        let wants_auto_connect = settings.auto_connect;
        let onboarding_done = settings.onboarding_done;

        let (probe_tx, probe_rx) = tokio::sync::mpsc::unbounded_channel();
        let now = Instant::now();
        let ledger = Ledger::build(&Claim::default(), &Observed::default(), now);
        let brand = {
            let icon = app_icon();
            if icon.width > 0 {
                let mut rgba = icon.rgba.clone();
                for px in rgba.as_chunks_mut::<4>().0 {
                    let mv = px[0].max(px[1]).max(px[2]);
                    if 22 > mv {
                        px[3] = (mv as u16 * 12).min(255) as u8;
                    }
                }
                let image = egui::ColorImage::from_rgba_unmultiplied(
                    [icon.width as usize, icon.height as usize],
                    &rgba,
                );
                Some(
                    cc.egui_ctx
                        .load_texture("zeronet-brand", image, egui::TextureOptions::LINEAR),
                )
            } else {
                None
            }
        };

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
            http_bound: None,
            exit_ip: None,
            first_byte_ms: None,
            leak: None,
            leak_in_flight: false,
            mode: launch.mode,
            tokens,
            brand,
            title_clicks: 0,
            calibration: launch.calibrate,
            calibration_opened: 0.0,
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
            reveal_until: 0.0,
            search: String::new(),
            last_phase: Phase::Idle,
            capture: launch.capture.map(|path| Capture {
                path,
                settle_ms: launch.settle_ms,
                requested: false,
                size: launch.size,
                resized: false,
            }),
            lock: security::LockUi::default(),
            onboarding,
            onboarding_step: 0,
            split,
            trusted,
        };
        gui.rebuild_ledger(now);
        if launch.locked {
            gui.lock.locked = true;
        }
        if launch.connect {
            gui.connect();
        } else if wants_auto_connect && onboarding_done && !capturing && gui.profile().is_some() {
            // Auto-connect is a saved preference, never a surprise on a machine
            // with no profile. Trusted networks are consulted by the engine's
            // own policy; this window only reads the list.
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
                self.machine.apply(
                    Event::ParseFailed {
                        reason: reason.clone(),
                    },
                    now,
                );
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
                            Phase::Listening | Phase::Carrying if self.probe_failures >= 2 => {
                                self.machine.apply(Event::ListenerLost { address }, now);
                            }
                            _ => {}
                        }
                    }
                    self.rebuild_ledger(now);
                }
                Probe::Http { reachable } => {
                    self.http_bound = Some(reachable);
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
                Probe::Leak(report) => {
                    self.leak_in_flight = false;
                    let overall = report.overall();
                    let measured = report.measured();
                    self.notice(
                        format!(
                            "Leak test: {} ({} of 3 rows measured).",
                            overall.label(),
                            measured
                        ),
                        overall != zero_vpn::leak::Verdict::Fail,
                    );
                    self.leak = Some(report);
                }
            }
        }

        if self.machine.should_probe_listener() && !self.probe_in_flight && now >= self.next_probe {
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
        let http_port = self.settings.http_port;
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
        let tx = self.probe_tx.clone();
        self.runtime.spawn(async move {
            let reachable = tokio::time::timeout(
                Duration::from_millis(400),
                tokio::net::TcpStream::connect(("127.0.0.1", http_port)),
            )
            .await
            .map(|result| result.is_ok())
            .unwrap_or(false);
            let _ = tx.send(Probe::Http { reachable });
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

    /// Run the four leak probes on a worker thread: they are blocking sockets
    /// with real timeouts, and the window must keep drawing while one waits.
    pub fn run_leak_test(&mut self) {
        if self.leak_in_flight {
            return;
        }
        self.leak_in_flight = true;
        let port = self.settings.socks_port;
        let tx = self.probe_tx.clone();
        self.runtime.spawn(async move {
            let observation = tokio::task::spawn_blocking(move || {
                zero_vpn::probe::observe(port, zero_vpn::probe::Timeouts::default())
            })
            .await
            .unwrap_or_else(|error| {
                // A panicked probe measured nothing, and the report must say
                // that rather than borrow the last run's answer.
                let reason = format!("the probe task stopped: {error}");
                zero_vpn::leak::ExitObservation {
                    tunneled: Some(Err(reason.clone())),
                    direct: Some(Err(reason.clone())),
                    ipv6_tunneled: Some(Err(reason.clone())),
                    ipv6_direct: Some(Err(reason)),
                }
            });
            let _ = tx.send(Probe::Leak(zero_vpn::leak::evaluate(&observation)));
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
            // Ask for the size the capture is named after, once, after the
            // first frame. A compositor may still refuse; the frame is checked
            // below, so the file's name cannot lie about what it holds.
            if !capture.resized {
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(
                    capture.size.0,
                    capture.size.1,
                )));
                capture.resized = true;
            }
            if !capture.requested && self.started.elapsed().as_millis() >= capture.settle_ms {
                capture.requested = true;
                let path = capture.path.clone();
                let want = capture.size;
                let scale = ctx.pixels_per_point();
                ctx.request_screenshot(move |image| {
                    let drawn = (image.size[0] as f32 / scale, image.size[1] as f32 / scale);
                    // A resize request can be refused: a Wayland compositor is
                    // free to ignore both the builder size and the command, and
                    // this one does. So the frame is checked against the size
                    // the file is named after and refused when they differ,
                    // which is the only way a capture cannot be filed under a
                    // size it never drew.
                    let matches =
                        (drawn.0 - want.0).abs() <= 1.5 && (drawn.1 - want.1).abs() <= 1.5;
                    if !matches {
                        eprintln!(
                            "capture: asked for {}x{} but drew {:.0}x{:.0} logical; not writing {}",
                            want.0,
                            want.1,
                            drawn.0,
                            drawn.1,
                            path.display()
                        );
                        std::process::exit(3);
                    }
                    eprintln!(
                        "capture: drew {:.0}x{:.0} logical at {scale}x for {}",
                        drawn.0,
                        drawn.1,
                        path.display()
                    );
                    write_ppm(&path, &image);
                    std::process::exit(0);
                });
            }
            ctx.request_repaint_after(Duration::from_millis(16));
        }
    }
}

/// A JSON array of strings stored in a settings field. A hand-edited or
/// empty value is an empty list, never a panic.
pub fn parse_json_list(text: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(text).unwrap_or_default()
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
    let len = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt().max(1.0e-6);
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
        let pictograph =
            matches!(code, 0x1F000..=0x1FAFF | 0x2600..=0x27BF | 0xFE0F | 0x200D | 0x2B00..=0x2BFF);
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
    text.chars()
        .any(|c| matches!(c as u32, 0x0600..=0x06FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF))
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
        if self.calibration && ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.calibration = false;
        }

        // The instrument test card covers the window: no screen underneath can
        // take a click while it is up.
        if self.calibration {
            self.calibration_card(&ctx);
            self.maybe_capture(&ctx);
            ctx.request_repaint_after(Duration::from_millis(33));
            return;
        }

        // Idle locking covers the first launch card too: after the idle time
        // the PIN is the only way forward.
        self.tick_lock(&ctx);
        if self.onboarding {
            self.onboarding_card(&ctx);
            self.maybe_capture(&ctx);
            ctx.request_repaint_after(Duration::from_millis(33));
            return;
        }
        if self.lock.locked {
            self.lock_card(&ctx);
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
            if self.calibration {
                self.calibration = false;
            } else {
                self.notice = None;
            }
        }

        self.sidebar(root);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(self.tokens.bg)
                    .inner_margin(Margin::symmetric(20, 16)),
            )
            .show(root, |ui| {
                let notice = self.notice.clone();
                if let Some((text, good)) = notice {
                    // A notice is what this window did, not what it measured:
                    // it takes the accent, never the measured-fact green.
                    let edge = if good {
                        self.tokens.accent
                    } else {
                        self.tokens.err
                    };
                    egui::Frame::new()
                        .fill(self.tokens.surface)
                        .stroke(Stroke::new(1.0, alpha(edge, 0.65)))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let (dot, _) =
                                    ui.allocate_exact_size(Vec2::new(10.0, 10.0), Sense::hover());
                                ui.painter().circle_filled(dot.center(), 3.5, edge);
                                ui.add_space(6.0);
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(text)
                                            .font(theme::display(12.5))
                                            .color(self.tokens.text),
                                    )
                                    .wrap_mode(egui::TextWrapMode::Wrap),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if crate::widgets::ghost(ui, &self.tokens, "Dismiss")
                                            .clicked()
                                        {
                                            self.notice = None;
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(12.0);
                }
                match self.tab {
                    Tab::Dashboard => self.dashboard(ui),
                    Tab::Profiles => self.profiles(ui),
                    Tab::Ledger => self.ledger_screen(ui),
                    Tab::Diagnostics => self.diagnostics_screen(ui),
                    Tab::Settings => self.settings_screen(ui),
                }
            });

        self.maybe_capture(&ctx);

        let live = self.machine.phase().is_live();
        let interval = if self.reduced {
            250
        } else if live || self.anim.orbit.get() > 0.02 {
            16
        } else {
            33
        };
        ctx.request_repaint_after(Duration::from_millis(interval));
    }
}

impl Gui {
    fn sidebar(&mut self, root: &mut egui::Ui) {
        let tokens = self.tokens;
        let phase = self.machine.phase();
        let tint = self.anim.tint.get();
        let mut chosen = None;
        let mut chosen_mode = None;
        egui::Panel::left("sidebar")
            .exact_size(218.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(tokens.sidebar)
                    .stroke(Stroke::NONE)
                    .inner_margin(Margin::symmetric(14, 16)),
            )
            .show(root, |ui| {
                // Crisp vertical divider separating the sidebar from the stage.
                let panel_rect = ui.max_rect().expand2(Vec2::new(14.0, 16.0));
                ui.painter().line_segment(
                    [
                        Pos2::new(panel_rect.right() - 0.5, panel_rect.top()),
                        Pos2::new(panel_rect.right() - 0.5, panel_rect.bottom()),
                    ],
                    Stroke::new(1.0, tokens.hairline),
                );

                ui.horizontal(|ui| {
                    let (mark_rect, mark_hit) =
                        ui.allocate_exact_size(Vec2::new(36.0, 36.0), Sense::click());
                    if let Some(brand) = &self.brand {
                        ui.painter().image(
                            brand.id(),
                            mark_rect,
                            egui::Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    } else {
                        let painter = ui.painter();
                        painter.rect_filled(mark_rect, CornerRadius::same(9), tokens.accent);
                        painter.text(
                            mark_rect.center(),
                            Align2::CENTER_CENTER,
                            "Z",
                            theme::display(17.0),
                            tokens.on_accent,
                        );
                    }
                    if mark_hit.clicked() {
                        self.mark_click();
                    }
                    if mark_hit.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    }
                    ui.add_space(10.0);
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("ZeroNet")
                                .strong()
                                .font(theme::display(16.0))
                                .color(tokens.text),
                        );
                        ui.label(
                            egui::RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                                .font(theme::mono(9.5))
                                .color(tokens.muted),
                        );
                    });
                });
                ui.add_space(14.0);
                let div_w = ui.available_width();
                let (div_r, _) = ui.allocate_exact_size(Vec2::new(div_w, 1.0), Sense::hover());
                ui.painter().line_segment(
                    [div_r.left_center(), div_r.right_center()],
                    Stroke::new(1.0, tokens.hairline),
                );
                ui.add_space(14.0);

                ui.label(
                    egui::RichText::new("SECTIONS")
                        .font(theme::label())
                        .color(alpha(tokens.muted, 0.85)),
                );
                ui.add_space(8.0);
                for (index, (tab, label)) in Tab::ALL.iter().enumerate() {
                    let selected = self.tab == *tab;
                    let (rect, hit) = ui
                        .allocate_exact_size(Vec2::new(ui.available_width(), 38.0), Sense::click());
                    let painter = ui.painter();
                    if selected {
                        widgets::rounded_gradient_h(
                            painter,
                            rect,
                            9.0,
                            mix(tokens.accent_tint, tokens.accent, if tokens.is_dark { 0.14 } else { 0.10 }),
                            if tokens.is_dark {
                                tokens.surface_top
                            } else {
                                tokens.accent_tint
                            },
                        );
                        painter.rect_stroke(
                            rect,
                            CornerRadius::same(9),
                            Stroke::new(1.0, alpha(tokens.accent, if tokens.is_dark { 0.55 } else { 0.45 })),
                            StrokeKind::Inside,
                        );
                    } else if hit.hovered() {
                        painter.rect_filled(
                            rect,
                            CornerRadius::same(9),
                            alpha(tokens.surface_hi, 0.65),
                        );
                    }
                    if hit.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    }
                    let icon = match tab {
                        Tab::Dashboard => widgets::Icon::Dashboard,
                        Tab::Profiles => widgets::Icon::Profiles,
                        Tab::Ledger => widgets::Icon::Ledger,
                        Tab::Diagnostics => widgets::Icon::Diagnostics,
                        Tab::Settings => widgets::Icon::Settings,
                    };
                    widgets::draw_icon(
                        painter,
                        icon,
                        Pos2::new(rect.left() + 20.0, rect.center().y),
                        15.0,
                        if selected {
                            if tokens.is_dark {
                                tokens.accent_bright
                            } else {
                                tokens.accent
                            }
                        } else if hit.hovered() {
                            tokens.text_soft
                        } else {
                            tokens.muted
                        },
                    );
                    painter.text(
                        Pos2::new(rect.left() + 40.0, rect.center().y),
                        Align2::LEFT_CENTER,
                        *label,
                        theme::display(13.0),
                        if selected { tokens.text } else { tokens.text_soft },
                    );
                    // Bordered keycap number badge.
                    let cap = Rect::from_center_size(
                        Pos2::new(rect.right() - 16.0, rect.center().y),
                        Vec2::new(18.0, 18.0),
                    );
                    painter.rect_filled(
                        cap,
                        CornerRadius::same(4),
                        if selected {
                            alpha(tokens.accent, if tokens.is_dark { 0.18 } else { 0.14 })
                        } else {
                            tokens.stage
                        },
                    );
                    painter.rect_stroke(
                        cap,
                        CornerRadius::same(4),
                        Stroke::new(
                            1.0,
                            if selected {
                                alpha(tokens.accent, 0.45)
                            } else {
                                tokens.border_soft
                            },
                        ),
                        StrokeKind::Inside,
                    );
                    painter.text(
                        cap.center(),
                        Align2::CENTER_CENTER,
                        format!("{}", index + 1),
                        theme::mono(9.5),
                        if selected {
                            if tokens.is_dark {
                                tokens.accent_bright
                            } else {
                                tokens.accent
                            }
                        } else {
                            alpha(tokens.muted, 0.8)
                        },
                    );
                    if hit.clicked() {
                        chosen = Some(*tab);
                    }
                    ui.add_space(4.0);
                }

                ui.add_space((ui.available_height() - 134.0).max(12.0));

                // Pinned bottom status summary card.
                let (card, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 82.0), Sense::hover());
                let painter = ui.painter();
                painter.rect_filled(card, CornerRadius::same(10), tokens.surface);
                painter.rect_stroke(
                    card,
                    CornerRadius::same(10),
                    tokens.frame_soft(),
                    StrokeKind::Inside,
                );
                painter.circle_filled(
                    Pos2::new(card.left() + 14.0, card.top() + 18.0),
                    5.5,
                    alpha(tint, 0.22),
                );
                painter.circle_filled(
                    Pos2::new(card.left() + 14.0, card.top() + 18.0),
                    3.2,
                    tint,
                );
                painter.text(
                    Pos2::new(card.left() + 25.0, card.top() + 18.0),
                    Align2::LEFT_CENTER,
                    phase.label().to_uppercase(),
                    theme::mono(10.0),
                    if tokens.is_dark {
                        mix(tint, Color32::WHITE, 0.16)
                    } else {
                        tint
                    },
                );
                let listener_text = self
                    .machine
                    .listener()
                    .map(|l| l.to_string())
                    .unwrap_or_else(|| "No listener bound · Idle".to_string());
                painter.text(
                    Pos2::new(card.left() + 12.0, card.top() + 38.0),
                    Align2::LEFT_TOP,
                    listener_text,
                    theme::display(10.5),
                    tokens.text_soft,
                );
                painter.line_segment(
                    [
                        Pos2::new(card.left() + 12.0, card.top() + 58.0),
                        Pos2::new(card.right() - 12.0, card.top() + 58.0),
                    ],
                    Stroke::new(1.0, tokens.hairline),
                );
                let engine_text = match self.connected_since {
                    Some(at) if phase.is_live() => format!("Up {}", format_elapsed(at)),
                    _ => "Engine idle".to_string(),
                };
                painter.text(
                    Pos2::new(card.left() + 12.0, card.bottom() - 8.0),
                    Align2::LEFT_BOTTOM,
                    engine_text,
                    theme::display(10.0),
                    alpha(tokens.muted, 0.85),
                );

                ui.add_space(10.0);
                let mut mode = self.mode;
                if widgets::theme_toggle(ui, &tokens, &mut mode) {
                    chosen_mode = Some(mode);
                }
            });
        if let Some(tab) = chosen {
            self.tab = tab;
        }
        if let Some(next) = chosen_mode {
            let ctx = root.ctx().clone();
            self.set_mode(&ctx, next);
        }
    }

    /// Count clicks on the sidebar mark. The fifth one opens the instrument
    /// test card, the gesture the wordmark used to carry before the sidebar
    /// replaced it. The count resets so the card can be reached again.
    fn mark_click(&mut self) {
        self.title_clicks += 1;
        if self.title_clicks >= 5 {
            self.title_clicks = 0;
            self.calibration = true;
            self.calibration_opened = self.clock;
        }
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
            "--onboarding" => launch.onboarding = true,
            "--calibrate" => launch.calibrate = true,
            "--locked" => launch.locked = true,
            "--connect" => launch.connect = true,
            "--demo" => launch.demo = true,
            "--help" => {
                println!(
                    "zeronet-gui [--capture PATH] [--size 1440x900] [--theme dark|light]\n                     \t[--tab dashboard|profiles|ledger|diagnostics|settings]\n                     \t[--route NL] [--onboarding] [--locked] [--calibrate] [--connect] [--demo] [--settle MS]"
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
        Some((rgba, width, height)) => egui::IconData {
            rgba,
            width,
            height,
        },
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
            let a = if i >= channels as usize {
                line[i - channels as usize]
            } else {
                0
            };
            let b = prior[i];
            let c = if i >= channels as usize {
                prior[i - channels as usize]
            } else {
                0
            };
            let predict = match filter {
                0 => 0,
                1 => a,
                2 => b,
                3 => ((a as u16 + b as u16) / 2) as u8,
                4 => {
                    let p = a as i16 + b as i16 - c as i16;
                    let (pa, pb, pc) = (
                        (p - a as i16).abs(),
                        (p - b as i16).abs(),
                        (p - c as i16).abs(),
                    );
                    if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    }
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
                    let order = [
                        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                    ];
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
                let length_base = [
                    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67,
                    83, 99, 115, 131, 163, 195, 227, 258,
                ];
                let length_extra = [
                    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5,
                    5, 5, 0,
                ];
                let dist_base = [
                    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
                    1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
                ];
                let dist_extra = [
                    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11,
                    11, 12, 12, 13, 13,
                ];
                loop {
                    match lit.symbol(&mut bits)? {
                        n @ 0..=255 => out.push(n as u8),
                        256 => break,
                        n @ 257..=285 => {
                            let i = n as usize - 257;
                            let len = length_base[i] as usize
                                + bits.read(length_extra[i] as u32)? as usize;
                            let d = dist.symbol(&mut bits)? as usize;
                            if d >= dist_base.len() {
                                return None;
                            }
                            let back =
                                dist_base[d] as usize + bits.read(dist_extra[d] as u32)? as usize;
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
        Self {
            data,
            at: 0,
            bit: 0,
        }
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

/// Populate a temporary database with synthetic RFC 5737 profiles for `--demo`.
fn seed_demo_profiles(db: &Database) {
    let reality = r#"{
  "outbounds": [{
    "protocol": "vless",
    "settings": {"vnext": [{"address": "203.0.113.10", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
    "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "example.com", "publicKey": "example-public-key-placeholder", "shortId": "0123abcd"}}
  }]
}"#;
    let ws = r#"{
  "outbounds": [{
    "protocol": "vless",
    "settings": {"vnext": [{"address": "203.0.113.20", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000002", "encryption": "none"}]}]},
    "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "example.com"}}
  }]
}"#;
    let trojan = r#"{
  "outbounds": [{
    "protocol": "trojan",
    "settings": {"servers": [{"address": "203.0.113.30", "port": 443, "password": "demo-password"}]},
    "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "example.com"}}
  }]
}"#;
    if let Ok(id) = db.insert_config("Demo — VLESS Reality", "vless", "203.0.113.10", 443, reality, None) {
        let _ = db.set_active_config(id);
    }
    let _ = db.insert_config("Demo — VLESS WS+TLS", "vless", "203.0.113.20", 443, ws, None);
    let _ = db.insert_config("Demo — Trojan TLS", "trojan", "203.0.113.30", 443, trojan, None);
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
        assert_eq!(display_name("\u{1F4F1}| Demo"), "| Demo");
        assert_eq!(display_name("Frankfurt-Demo"), "Frankfurt-Demo");
        assert!(has_arabic("\u{0644}\u{06AF}\u{0631}\u{0627}\u{0645}"));
        assert!(!has_arabic("Frankfurt-Demo"));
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

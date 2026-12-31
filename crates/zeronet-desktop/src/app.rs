//! The desktop app: state, daemon wiring, and the four screens.
//!
//! Everything the window shows comes from the shared daemon's stats, the
//! shared database, or a measurement this session actually took. Where a
//! number does not exist yet the UI says so (`—`, "not tested") instead of
//! inventing one — the rule the terminal and the phone both keep.

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Button, Color32, CornerRadius, CursorIcon, Layout, Margin, Pos2, Rect,
    RichText, Sense, Stroke, StrokeKind, Vec2,
};

use zeronet_tui::daemon::{
    new_lan_credential, validate_profile, ConnectionStatus, DaemonStats, EngineOptions,
    LanCredential, ZeroNetDaemon,
};
use zeronet_tui::db::{AppSettings, ConfigRecord, Database, SubscriptionRecord};
use zeronet_tui::diagnostics::{Bundle, BundleSettings, Inputs, Report, Status as DiagStatus};

use crate::chart::{self, Sample};
use crate::flags::{self, ShieldGlyph};
use crate::format;
use crate::globe::{self, GlobeNode, GlobeStyle};
use crate::import::{self, ImportSettings};
use crate::orb::{self, OrbState};
use crate::theme::{self, alpha, mix, Tokens};
use crate::v2rayn::{self, V2RayNCol, V2RayNFilter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Home,
    Engines,
    Profiles,
    Activity,
    Settings,
}

impl Tab {
    pub const ALL: [(Tab, &'static str); 5] = [
        (Tab::Home, "Home"),
        (Tab::Engines, "Engines"),
        (Tab::Profiles, "Profiles"),
        (Tab::Activity, "Activity"),
        (Tab::Settings, "Settings"),
    ];

    fn index(self) -> usize {
        match self {
            Tab::Home => 0,
            Tab::Engines => 1,
            Tab::Profiles => 2,
            Tab::Activity => 3,
            Tab::Settings => 4,
        }
    }
}

/// How the window was asked to open (CLI flags / screenshot runs).
#[derive(Clone)]
pub struct Launch {
    pub size: (f32, f32),
    pub tab: Tab,
    pub screenshot: Option<std::path::PathBuf>,
    pub settle_ms: u128,
    pub seed_demo: bool,
    pub connect: bool,
    pub ui_style: Option<String>,
    pub globe_style: Option<String>,
}

impl Default for Launch {
    fn default() -> Self {
        Self {
            size: (1180.0, 760.0),
            tab: Tab::Home,
            screenshot: None,
            settle_ms: 1200,
            seed_demo: false,
            connect: false,
            ui_style: None,
            globe_style: None,
        }
    }
}

struct Capture {
    path: std::path::PathBuf,
    settle_ms: u128,
    requested: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogKind {
    Info,
    Good,
    Error,
}

pub(crate) struct LogEntry {
    pub(crate) at: Instant,
    pub(crate) kind: LogKind,
    pub(crate) text: String,
}

pub(crate) struct Notice {
    pub(crate) text: String,
    pub(crate) good: bool,
    pub(crate) at: Instant,
}

pub enum WorkerMsg {
    Ping(i64, Option<f64>),
    RealDelay(Option<i64>, Result<Duration, String>),
    Exit(Result<zeronet_tui::ping::ExitProbe, String>),
    Subscription(Result<String, String>),
    SmartPick(Option<i64>),
}

/// Race TCP reachability across `configs` concurrently and return the first
/// reachable profile's ID (preferring already-known low-latency profiles first).
pub async fn smart_pick_fastest(configs: &[ConfigRecord], timeout: Duration) -> Option<i64> {
    if configs.is_empty() {
        return None;
    }
    let mut set = tokio::task::JoinSet::new();
    for cfg in configs {
        let id = cfg.id;
        let host = cfg.address.clone();
        let port = cfg.port;
        set.spawn(async move {
            let start = Instant::now();
            let ok = tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host.as_str(), port)))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
            ok.then_some((id, start.elapsed()))
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some((id, _elapsed))) = res {
            set.abort_all();
            return Some(id);
        }
    }
    None
}

pub struct App {
    pub(crate) runtime: tokio::runtime::Runtime,
    pub(crate) db: Database,
    pub(crate) daemon: Arc<ZeroNetDaemon>,
    pub(crate) status_rx: tokio::sync::watch::Receiver<DaemonStats>,
    pub(crate) stats: DaemonStats,

    pub(crate) settings: AppSettings,
    pub(crate) configs: Vec<ConfigRecord>,
    pub(crate) subscriptions: Vec<SubscriptionRecord>,
    pub(crate) selected_id: Option<i64>,

    pub(crate) tab: Tab,
    pub(crate) tab_since: Instant,
    pub(crate) search: String,
    pub(crate) import_text: String,
    pub(crate) file_path: String,
    pub(crate) delete_confirm: Option<i64>,

    pub(crate) notice: Option<Notice>,
    pub(crate) logs: Vec<LogEntry>,
    pub(crate) samples: Vec<Sample>,
    pub(crate) next_sample: Instant,
    pub(crate) connected_since: Option<Instant>,
    pub(crate) last_status: ConnectionStatus,
    pub(crate) failed: bool,

    pub(crate) tokens: Tokens,
    pub(crate) brand: Option<egui::TextureHandle>,
    pub(crate) clock: f32,
    pub(crate) dt: f32,
    pub(crate) last_clock: f32,
    pub(crate) page_in: f32,
    pub(crate) nav_glow: [f32; 5],
    pub(crate) engines: crate::engines_view::EnginesViewState,

    pub(crate) worker_tx: tokio::sync::mpsc::UnboundedSender<WorkerMsg>,
    pub(crate) worker_rx: tokio::sync::mpsc::UnboundedReceiver<WorkerMsg>,
    pub(crate) ping_in_flight: usize,
    pub(crate) exit_in_flight: bool,
    pub(crate) sub_in_flight: bool,
    pub(crate) smart_in_flight: bool,
    pub(crate) pending_sub_url: Option<String>,

    pub(crate) diagnostics: Option<Report>,
    pub(crate) exit_result: Option<String>,
    pub(crate) clipboard: zeronet_tui::clipboard::Clipboard,

    pub(crate) socks_text: String,
    pub(crate) http_text: String,
    pub(crate) mtu_text: String,

    pub(crate) v2n_filter: V2RayNFilter,
    pub(crate) v2n_sort_col: V2RayNCol,
    pub(crate) v2n_sort_asc: bool,
    pub(crate) v2n_logs_open: bool,
    pub(crate) v2n_import_open: bool,
    pub(crate) v2n_settings_open: bool,
    pub(crate) v2n_shortcuts_open: bool,
    pub(crate) v2n_selected_ids: Vec<i64>,
    pub(crate) v2n_group: Option<i64>,
    pub(crate) v2n_edit_id: Option<i64>,
    pub(crate) v2n_edit_remark: String,
    pub(crate) v2n_focus_search: bool,
    pub(crate) real_delay_in_flight: bool,
    pub(crate) last_real_delay_ms: Option<f64>,

    pub(crate) globe_yaw: f32,
    pub(crate) globe_pitch: f32,
    pub(crate) dock_search: String,

    capture: Option<Capture>,
    shutting_down: bool,
    started: Instant,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, launch: Launch) -> Self {
        let db = Database::open_default()
            .or_else(|_| Database::open_temporary("zeronet-desktop"))
            .expect("a database");
        let brand = load_brand(cc);
        let app = Self::init_with(db, brand, launch);
        cc.egui_ctx.set_visuals(app.tokens.visuals());
        app
    }

    /// Construct the desktop app headlessly for end-to-end tests without a
    /// graphical window or platform OpenGL context.
    pub fn new_headless(db: Database, launch: Launch) -> Self {
        Self::init_with(db, None, launch)
    }

    fn init_with(
        db: Database,
        brand: Option<egui::TextureHandle>,
        launch: Launch,
    ) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("a tokio runtime");
        let _guard = runtime.enter();
        let daemon = Arc::new(ZeroNetDaemon::spawn());

        let mut settings = db.load_settings();
        if let Some(style) = launch.ui_style.as_deref() {
            settings.ui_style = if style.eq_ignore_ascii_case("v2rayn") {
                "v2rayn".into()
            } else {
                "zeronet".into()
            };
        }
        if let Some(globe) = launch.globe_style.as_deref() {
            settings.globe_style = GlobeStyle::from_key(globe).as_key().into();
        }
        let tokens = Tokens::of(&settings.theme);

        let status_rx = daemon.status_receiver();
        let stats = status_rx.borrow().clone();

        let (worker_tx, worker_rx) = tokio::sync::mpsc::unbounded_channel();
        let now = Instant::now();

        let mut nav_glow = [0.0f32; 5];
        nav_glow[launch.tab.index()] = 1.0;

        let mut app = Self {
            runtime,
            db,
            daemon,
            status_rx,
            stats,
            socks_text: settings.socks_port.to_string(),
            http_text: settings.http_port.to_string(),
            mtu_text: settings.tun_mtu.to_string(),
            settings,
            configs: Vec::new(),
            subscriptions: Vec::new(),
            selected_id: None,
            tab: launch.tab,
            tab_since: now,
            search: String::new(),
            import_text: String::new(),
            file_path: String::new(),
            delete_confirm: None,
            notice: None,
            logs: Vec::new(),
            samples: Vec::new(),
            next_sample: now,
            connected_since: None,
            last_status: ConnectionStatus::Disconnected,
            failed: false,
            tokens,
            brand,
            clock: 0.0,
            dt: 0.016,
            last_clock: 0.0,
            page_in: 1.0,
            nav_glow,
            engines: crate::engines_view::EnginesViewState::default(),
            worker_tx,
            worker_rx,
            ping_in_flight: 0,
            exit_in_flight: false,
            sub_in_flight: false,
            smart_in_flight: false,
            pending_sub_url: None,
            diagnostics: None,
            exit_result: None,
            clipboard: zeronet_tui::clipboard::Clipboard::new(),
            v2n_filter: V2RayNFilter::All,
            v2n_sort_col: V2RayNCol::Delay,
            v2n_sort_asc: true,
            v2n_logs_open: false,
            v2n_import_open: false,
            v2n_settings_open: false,
            v2n_shortcuts_open: false,
            v2n_selected_ids: Vec::new(),
            v2n_group: None,
            v2n_edit_id: None,
            v2n_edit_remark: String::new(),
            v2n_focus_search: false,
            real_delay_in_flight: false,
            last_real_delay_ms: None,
            globe_yaw: 0.0,
            globe_pitch: 0.0,
            dock_search: String::new(),
            capture: launch.screenshot.clone().map(|path| Capture {
                path,
                settle_ms: launch.settle_ms,
                requested: false,
            }),
            shutting_down: false,
            started: now,
        };
        app.reload_configs();

        if launch.seed_demo && app.configs.is_empty() {
            app.seed_demo();
        }

        let wants_connect = launch.connect
            || (app.settings.auto_connect && app.capture.is_none() && app.selected_id.is_some());
        if wants_connect {
            app.connect_selected();
        } else if app.configs.is_empty() {
            // First run: the profiles screen explains what to paste.
            if launch.screenshot.is_none() {
                app.tab = Tab::Profiles;
                app.tab_since = now;
            }
        }
        app.log(
            LogKind::Info,
            "Window ready. Nothing leaves this machine until you connect.".into(),
        );
        app
    }

    // ------------------------------------------------------------ data ----

    pub(crate) fn reload_configs(&mut self) {
        self.configs = self.db.get_configs().unwrap_or_default();
        self.subscriptions = self.db.get_subscriptions().unwrap_or_default();
        self.v2n_selected_ids
            .retain(|id| self.configs.iter().any(|c| c.id == *id));
        if let Some(sub_id) = self.v2n_group {
            if sub_id > 0 && !self.subscriptions.iter().any(|s| s.id == sub_id) {
                self.v2n_group = None;
            }
        }
        // Keep the selection pointing at a real profile: the active one if
        // it vanished, else the first one.
        let still_there = self
            .selected_id
            .is_some_and(|id| self.configs.iter().any(|c| c.id == id));
        if !still_there {
            self.selected_id = self
                .configs
                .iter()
                .find(|c| c.is_active)
                .or_else(|| self.configs.first())
                .map(|c| c.id);
        }
    }

    fn profile(&self, id: i64) -> Option<&ConfigRecord> {
        self.configs.iter().find(|c| c.id == id)
    }

    pub(crate) fn selected(&self) -> Option<&ConfigRecord> {
        self.selected_id.and_then(|id| self.profile(id))
    }

    fn active(&self) -> Option<&ConfigRecord> {
        self.configs.iter().find(|c| c.is_active)
    }

    pub fn import_settings(&self) -> ImportSettings {
        ImportSettings {
            socks_port: self.settings.socks_port,
            http_port: self.settings.http_port,
            remote_dns: self.settings.remote_dns.clone(),
            anti_sanction: self.settings.anti_sanction.clone(),
        }
    }

    /// The full engine options from settings — the same mapping the
    /// terminal uses, so both windows start the same engine.
    pub fn engine_options(&self) -> EngineOptions {
        let lan_credential: Option<LanCredential> =
            if self.settings.allow_lan && !self.settings.lan_password.is_empty() {
                Some(LanCredential {
                    user: "zeronet".into(),
                    pass: self.settings.lan_password.clone(),
                })
            } else if self.settings.allow_lan {
                Some(new_lan_credential())
            } else {
                None
            };
        EngineOptions {
            tun_mode: self.settings.tun_enabled,
            socks_port: self.settings.socks_port,
            http_port: self.settings.http_port,
            tun_mtu: self.settings.tun_mtu,
            tun_device_name: self.settings.tun_device_name.clone(),
            tun_auto_route: self.settings.tun_auto_route,
            tun_strict_route: self.settings.tun_strict_route,
            allow_lan: self.settings.allow_lan,
            lan_credential,
            udp_enabled: self.settings.udp_enabled,
            allow_insecure: self.settings.allow_insecure,
            sniffing_enabled: self.settings.sniffing_enabled,
            sniffing_route_only: self.settings.sniffing_route_only,
            log_level: self.settings.log_level.clone(),
            utls_fingerprint: self.settings.utls_fingerprint.clone(),
            mux_enabled: self.settings.mux_enabled,
            mux_concurrency: self.settings.mux_concurrency,
            fragment_enabled: self.settings.fragment_enabled,
            tls_fragment_size: self.settings.tls_fragment_size,
            keepalive_interval_secs: self.settings.keepalive_interval_secs,
            tcp_congestion: self.settings.tcp_congestion.clone(),
            custom_dns: self.settings.custom_dns.trim().to_string(),
            clean_ip_rotation: self.settings.clean_ip_rotation,
            domain_strategy: self.settings.domain_strategy.clone(),
            ipv6_enabled: self.settings.ipv6_enabled,
            xhttp_reuse: self.settings.xhttp_reuse,
            routing_rules: zeronet_tui::routing_profile::active_rules(
                &zeronet_tui::routing_profile::load(&self.settings.routing_profiles),
                &self.settings.routing_profile,
            ),
            // Claimed only on real privilege; see `daemon.rs`: a green
            // "TUN ON" over untunnelled traffic is a lie.
            tun_ready: format::is_elevated(),
            ..EngineOptions::default()
        }
    }

    // --------------------------------------------------------- actions ----

    pub(crate) fn log(&mut self, kind: LogKind, text: String) {
        self.logs.push(LogEntry {
            at: Instant::now(),
            kind,
            text,
        });
        if self.logs.len() > 300 {
            let excess = self.logs.len() - 300;
            self.logs.drain(..excess);
        }
    }

    pub(crate) fn say(&mut self, text: impl Into<String>, good: bool) {
        let text = text.into();
        self.log(
            if good { LogKind::Good } else { LogKind::Error },
            text.clone(),
        );
        self.notice = Some(Notice {
            text,
            good,
            at: Instant::now(),
        });
    }

    pub fn app_settings(&self) -> &AppSettings {
        &self.settings
    }

    pub fn configs(&self) -> &[ConfigRecord] {
        &self.configs
    }

    pub fn selected_id(&self) -> Option<i64> {
        self.selected_id
    }

    pub fn v2n_selected_ids(&self) -> &[i64] {
        &self.v2n_selected_ids
    }

    /// `(logs_open, import_open, settings_open, shortcuts_open)` for v2rayN E2E checks.
    pub fn v2n_panel_flags(&self) -> (bool, bool, bool, bool) {
        (
            self.v2n_logs_open,
            self.v2n_import_open,
            self.v2n_settings_open,
            self.v2n_shortcuts_open,
        )
    }

    pub fn stats(&self) -> &DaemonStats {
        &self.stats
    }

    pub fn daemon(&self) -> &Arc<ZeroNetDaemon> {
        &self.daemon
    }

    pub fn import_text(&mut self, text: &str) {
        self.import_and_store(text);
    }

    pub fn goto_tab(&mut self, tab: Tab) {
        self.goto(tab);
    }

    pub fn apply_theme_key(&mut self, ctx: &egui::Context, key: &str) {
        self.persist_theme(ctx, key);
    }

    pub fn poll_once(&mut self) {
        self.poll();
    }

    pub fn shutdown_daemon(&mut self) {
        if !self.shutting_down {
            self.shutting_down = true;
            let daemon = self.daemon.clone();
            self.runtime.block_on(daemon.shutdown());
        }
    }

    pub fn set_ui_style(&mut self, style: &str) {
        let normalized = if style.eq_ignore_ascii_case("v2rayn") {
            "v2rayn"
        } else {
            "zeronet"
        };
        if self.settings.ui_style == normalized {
            return;
        }
        self.settings.ui_style = normalized.into();
        if normalized == "zeronet" {
            self.v2n_settings_open = false;
        }
        if let Err(e) = self.db.save_settings(&self.settings) {
            self.say(format!("UI style changed, but saving failed: {e}"), false);
        } else {
            self.say(
                if normalized == "v2rayn" {
                    "Switched to v2rayN layout."
                } else {
                    "Switched to ZeroNet layout."
                },
                true,
            );
        }
    }

    pub fn toggle_ui_style(&mut self) {
        if self.settings.ui_style == "v2rayn" {
            self.set_ui_style("zeronet");
        } else {
            self.set_ui_style("v2rayn");
        }
    }

    pub fn set_globe_style(&mut self, style: &str) {
        let normalized = GlobeStyle::from_key(style).as_key();
        if self.settings.globe_style == normalized {
            return;
        }
        self.settings.globe_style = normalized.into();
        if let Err(e) = self.db.save_settings(&self.settings) {
            self.say(format!("Could not save globe style: {e}"), false);
        }
    }

    pub fn smart_connect(&mut self) {
        if self.configs.is_empty() {
            self.say(
                "No profile yet. Paste a config link first.",
                false,
            );
            if self.settings.ui_style == "zeronet" {
                self.goto(Tab::Profiles);
            } else {
                self.v2n_import_open = true;
            }
            return;
        }
        if self.smart_in_flight {
            return;
        }
        // If one profile already has a fast measured ping, connect immediately.
        if let Some(fastest) = self
            .configs
            .iter()
            .filter(|c| c.ping_ms.is_some_and(|ms| ms > 0.0))
            .min_by(|a, b| {
                a.ping_ms
                    .unwrap_or(f64::MAX)
                    .partial_cmp(&b.ping_ms.unwrap_or(f64::MAX))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .cloned()
        {
            if self.is_live() {
                self.activate(fastest.id);
            } else {
                self.connect_profile(fastest);
            }
            return;
        }
        self.smart_in_flight = true;
        self.say(format!("Racing {} servers for fastest connection…", self.configs.len()), true);
        let configs = self.configs.clone();
        let tx = self.worker_tx.clone();
        self.runtime.spawn(async move {
            let picked = smart_pick_fastest(&configs, Duration::from_millis(1500)).await;
            let _ = tx.send(WorkerMsg::SmartPick(picked));
        });
    }

    pub(crate) fn is_live(&self) -> bool {
        matches!(
            self.stats.status,
            ConnectionStatus::Connected | ConnectionStatus::Connecting
        )
    }

    fn flow(&self) -> f32 {
        let rate = (self.stats.upload_speed_bps + self.stats.download_speed_bps) as f32;
        if rate <= 1.0 {
            0.0
        } else {
            ((1.0 + rate).ln() / (1.0 + 4_000_000.0f32).ln()).clamp(0.0, 1.0)
        }
    }

    pub(crate) fn orb_state(&self) -> OrbState {
        match self.stats.status {
            ConnectionStatus::Connected => OrbState::Connected,
            ConnectionStatus::Connecting | ConnectionStatus::Reconnecting => OrbState::Connecting,
            ConnectionStatus::Error => OrbState::Failed,
            ConnectionStatus::Disconnected => {
                if self.failed {
                    OrbState::Failed
                } else {
                    OrbState::Idle
                }
            }
        }
    }

    fn connect_selected(&mut self) {
        let Some(profile) = self.selected().cloned() else {
            self.say(
                "No profile yet. Paste a config link on the Profiles screen first.",
                false,
            );
            self.goto(Tab::Profiles);
            return;
        };
        self.connect_profile(profile);
    }

    fn connect_profile(&mut self, profile: ConfigRecord) {
        let options = self.engine_options();
        if let Err(reason) = validate_profile(&profile.raw_content, &options) {
            self.failed = true;
            self.say(format!("{} will not run: {reason}", profile.remark), false);
            return;
        }
        self.failed = false;
        let _ = self.db.set_active_config(profile.id);
        self.reload_configs();
        self.selected_id = Some(profile.id);
        let name = profile.remark.clone();
        let raw = profile.raw_content.clone();
        let result = self
            .runtime
            .block_on(self.daemon.connect(raw, name.clone(), options));
        match result {
            Ok(()) => self.say(format!("Starting {name}…"), true),
            Err(e) => {
                self.failed = true;
                self.say(format!("Could not start {name}: {e}"), false);
            }
        }
    }

    fn disconnect(&mut self) {
        if let Err(e) = self.runtime.block_on(self.daemon.disconnect()) {
            self.say(format!("Disconnect failed: {e}"), false);
        } else {
            self.say("Disconnecting…", true);
            self.connected_since = None;
        }
    }

    pub(crate) fn toggle(&mut self) {
        if self.is_live() {
            self.disconnect();
        } else if self.selected().is_some() {
            self.connect_selected();
        } else {
            self.smart_connect();
        }
    }

    pub(crate) fn activate(&mut self, id: i64) {
        let Some(profile) = self.profile(id).cloned() else {
            return;
        };
        self.selected_id = Some(id);
        if self.is_live() {
            // Hot-swap through the daemon instead of dropping the tunnel.
            let options = self.engine_options();
            if validate_profile(&profile.raw_content, &options).is_ok() {
                let _ = self.db.set_active_config(id);
                self.reload_configs();
                let name = profile.remark.clone();
                match self.runtime.block_on(self.daemon.switch_node(
                    profile.raw_content.clone(),
                    name.clone(),
                    options,
                )) {
                    Ok(()) => self.say(format!("Switching to {name}…"), true),
                    Err(e) => self.say(format!("Could not switch: {e}"), false),
                }
            } else {
                self.say("That profile will not run. Disconnect first.", false);
            }
        } else {
            let _ = self.db.set_active_config(id);
            self.reload_configs();
            self.say(
                format!("{} is now the active profile.", profile.remark),
                true,
            );
        }
    }

    pub(crate) fn delete_profile(&mut self, id: i64) {
        let name = self
            .profile(id)
            .map(|p| p.remark.clone())
            .unwrap_or_else(|| "profile".into());
        let was_active = self.profile(id).is_some_and(|p| p.is_active);
        if was_active && self.is_live() {
            self.disconnect();
        }
        match self.db.delete_config(id) {
            Ok(()) => {
                self.delete_confirm = None;
                self.reload_configs();
                self.say(format!("Deleted {name}."), true);
            }
            Err(e) => self.say(format!("Could not delete {name}: {e}"), false),
        }
    }

    pub(crate) fn import_and_store(&mut self, text: &str) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            self.say(
                "Paste a config link, JSON, or a subscription URL first.",
                false,
            );
            return;
        }
        if let Some(path) = zeronet_tui::json_import::pasted_file_path(trimmed) {
            self.import_file(&path);
            return;
        }
        if let Some(url) = import::subscription_url(trimmed) {
            self.fetch_subscription(url);
            return;
        }
        self.store_import_text(trimmed);
    }

    fn store_import_text(&mut self, text: &str) {
        let report = import::import_text(text, &self.import_settings());
        if report.profiles.is_empty() {
            self.say(report.summary(), false);
            return;
        }
        let mut first_id = None;
        let mut stored = 0usize;
        for p in &report.profiles {
            match self
                .db
                .insert_config(&p.remark, &p.protocol, &p.address, p.port, &p.json, None)
            {
                Ok(id) => {
                    stored += 1;
                    if first_id.is_none() {
                        first_id = Some(id);
                    }
                }
                Err(e) => self.log(LogKind::Error, format!("Storing {} failed: {e}", p.remark)),
            }
        }
        self.reload_configs();
        if let Some(id) = first_id {
            self.selected_id = Some(id);
            if self.active().is_none() {
                let _ = self.db.set_active_config(id);
                self.reload_configs();
                self.selected_id = Some(id);
            }
        }
        let mut summary = report.summary();
        if stored != report.profiles.len() {
            summary = format!("Imported {stored} of {} profiles.", report.profiles.len());
        }
        self.say(summary, stored > 0);
    }

    fn import_file(&mut self, path: &std::path::Path) {
        match std::fs::read_to_string(path) {
            Ok(text) => self.store_import_text(&text),
            Err(e) => self.say(format!("Could not read {}: {e}", path.display()), false),
        }
    }

    fn fetch_subscription(&mut self, url: String) {
        if self.sub_in_flight {
            self.say("A subscription fetch is already running.", false);
            return;
        }
        self.sub_in_flight = true;
        self.pending_sub_url = Some(url.clone());
        self.say(format!("Fetching {url}…"), true);
        let tx = self.worker_tx.clone();
        self.runtime.spawn(async move {
            let result = zeronet_tui::subscription::fetch_feed(&url)
                .await
                .map(|feed| {
                    feed.profiles
                        .iter()
                        .map(|p| p.link.clone())
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .map_err(|e| e.to_string());
            let _ = tx.send(WorkerMsg::Subscription(result));
        });
    }

    pub(crate) fn copy_share(&mut self, ctx: &egui::Context, id: i64) {
        let Some(profile) = self.profile(id).cloned() else {
            return;
        };
        match zeronet_tui::sharelink::share_uri(&profile.raw_content, &profile.remark) {
            Ok(link) => {
                // egui's own clipboard route (eframe forwards it to the OS);
                // the terminal clipboard helper would emit OSC 52 escapes
                // into a GUI session's stdout.
                ctx.copy_text(link.uri.clone());
                self.say("Share link copied.", true);
            }
            Err(e) => self.say(format!("No share link for this profile: {e}"), false),
        }
    }

    pub(crate) fn paste_from_clipboard(&mut self) {
        match self.clipboard.paste() {
            Ok(text) if !text.trim().is_empty() => self.import_and_store(&text),
            Ok(_) => self.say("The clipboard is empty.", false),
            Err(e) => self.say(e, false),
        }
    }

    pub(crate) fn test_pings(&mut self) {
        if self.ping_in_flight > 0 {
            return;
        }
        if self.configs.is_empty() {
            self.say("No profiles to test yet.", false);
            return;
        }
        // TCP connect time to the profile's own endpoint — labelled as
        // such; it is not a through-tunnel delay measurement.
        self.say(
            format!("Testing {} endpoints (TCP)…", self.configs.len()),
            true,
        );
        for profile in &self.configs {
            let (host, port, id) = (profile.address.clone(), profile.port, profile.id);
            self.ping_in_flight += 1;
            let tx = self.worker_tx.clone();
            self.runtime.spawn(async move {
                let ms = zeronet_tui::ping::tcp_ping(&host, port, Duration::from_secs(3)).await;
                let _ = tx.send(WorkerMsg::Ping(id, ms));
            });
        }
    }

    pub(crate) fn run_exit_check(&mut self) {
        if self.exit_in_flight {
            return;
        }
        if !self.is_live() {
            self.say(
                "Connect first — the exit check asks through the tunnel.",
                false,
            );
            return;
        }
        self.exit_in_flight = true;
        self.exit_result = Some("asking…".into());
        let port = self.settings.socks_port;
        let tx = self.worker_tx.clone();
        self.runtime.spawn(async move {
            let result = zeronet_tui::ping::exit_ip(port).await;
            let _ = tx.send(WorkerMsg::Exit(result));
        });
    }

    /// TCP-ping a specific set of server IDs (or all configs when `ids` is empty).
    pub(crate) fn ping_targets(&mut self, ids: &[i64]) {
        if ids.is_empty() {
            self.test_pings();
            return;
        }
        let targets: Vec<(i64, String, u16)> = self
            .configs
            .iter()
            .filter(|c| ids.contains(&c.id))
            .map(|c| (c.id, c.address.clone(), c.port))
            .collect();
        if targets.is_empty() {
            return;
        }
        self.say(
            format!("TCP pinging {} server(s)…", targets.len()),
            true,
        );
        for (id, host, port) in targets {
            self.ping_in_flight += 1;
            let tx = self.worker_tx.clone();
            self.runtime.spawn(async move {
                let ms = zeronet_tui::ping::tcp_ping(&host, port, Duration::from_secs(3)).await;
                let _ = tx.send(WorkerMsg::Ping(id, ms));
            });
        }
    }

    /// Measure real end-to-end delay through the active SOCKS tunnel (`Ctrl+O` / `Ctrl+R`).
    /// When disconnected, falls back to TCP-pinging the target servers and notes why.
    pub(crate) fn run_real_delay(&mut self, fallback_ids: &[i64]) {
        if !self.is_live() {
            if !self.configs.is_empty() {
                self.ping_targets(fallback_ids);
                self.say(
                    "Not connected — ran TCP ping instead (connect first for through-tunnel real delay).",
                    true,
                );
            } else {
                self.say("Connect first to measure real tunnel delay.", false);
            }
            return;
        }
        if self.real_delay_in_flight {
            return;
        }
        self.real_delay_in_flight = true;
        let port = self.settings.socks_port;
        let active_id = self.active().map(|c| c.id);
        let tx = self.worker_tx.clone();
        self.say("Measuring real through-tunnel delay…", true);
        self.runtime.spawn(async move {
            let result = zeronet_tui::ping::real_delay(port).await;
            let _ = tx.send(WorkerMsg::RealDelay(active_id, result));
        });
    }

    pub(crate) fn duplicate_configs(&mut self, ids: &[i64]) -> usize {
        let mut created = 0usize;
        let mut last_new = None;
        let clones: Vec<ConfigRecord> = self
            .configs
            .iter()
            .filter(|c| ids.contains(&c.id))
            .cloned()
            .collect();
        for cfg in clones {
            let remark = format!("{} (copy)", cfg.remark);
            if let Ok(new_id) = self.db.insert_config(
                &remark,
                &cfg.protocol,
                &cfg.address,
                cfg.port,
                &cfg.raw_content,
                cfg.subscription_id,
            ) {
                last_new = Some(new_id);
                created += 1;
            }
        }
        if created > 0 {
            self.reload_configs();
            if let Some(id) = last_new {
                self.selected_id = Some(id);
                self.v2n_selected_ids = vec![id];
            }
            self.say(format!("Duplicated {created} server(s)."), true);
        }
        created
    }

    pub(crate) fn delete_configs_batch(&mut self, ids: &[i64]) -> usize {
        if ids.is_empty() {
            return 0;
        }
        let removed = self.db.delete_configs(ids).unwrap_or(0);
        if removed > 0 {
            self.v2n_selected_ids.retain(|id| !ids.contains(id));
            self.reload_configs();
            self.say(format!("Deleted {removed} server(s)."), true);
        }
        removed
    }

    pub(crate) fn copy_share_links(&mut self, ctx: &egui::Context, ids: &[i64]) -> usize {
        let mut links = Vec::new();
        for cfg in self.configs.iter().filter(|c| ids.contains(&c.id)) {
            if let Ok(share) = zeronet_tui::sharelink::share_uri(&cfg.raw_content, &cfg.remark) {
                links.push(share.uri);
            }
        }
        if links.is_empty() {
            self.say("No shareable links for the current selection.", false);
            return 0;
        }
        let count = links.len();
        let joined = links.join("\n");
        let _ = self.clipboard.copy(&joined);
        ctx.copy_text(joined);
        self.say(format!("Copied {count} share link(s) to clipboard."), true);
        count
    }

    pub(crate) fn remove_duplicate_configs(&mut self) -> usize {
        use std::collections::HashMap;
        let mut best: HashMap<(String, String, u16), (i64, bool, f64)> = HashMap::new();
        let mut drop_ids = Vec::new();
        for cfg in &self.configs {
            let key = (
                cfg.protocol.to_ascii_lowercase(),
                cfg.address.to_ascii_lowercase(),
                cfg.port,
            );
            let score = cfg.ping_ms.filter(|v| *v >= 0.0).unwrap_or(f64::INFINITY);
            match best.get(&key).copied() {
                None => {
                    best.insert(key, (cfg.id, cfg.is_active, score));
                }
                Some((prev_id, prev_active, prev_score)) => {
                    let take_new = (cfg.is_active && !prev_active)
                        || (cfg.is_active == prev_active && score < prev_score);
                    if take_new {
                        drop_ids.push(prev_id);
                        best.insert(key, (cfg.id, cfg.is_active, score));
                    } else {
                        drop_ids.push(cfg.id);
                    }
                }
            }
        }
        if drop_ids.is_empty() {
            self.say("No duplicate servers found.", true);
            return 0;
        }
        let n = self.db.delete_configs(&drop_ids).unwrap_or(0);
        self.reload_configs();
        self.say(format!("Removed {n} duplicate server(s)."), true);
        n
    }

    pub(crate) fn remove_invalid_configs(&mut self) -> usize {
        let drop_ids: Vec<i64> = self
            .configs
            .iter()
            .filter(|c| !c.is_active && c.ping_ms.is_some_and(|v| v < 0.0))
            .map(|c| c.id)
            .collect();
        if drop_ids.is_empty() {
            self.say("No unreachable servers marked for removal.", true);
            return 0;
        }
        let n = self.db.delete_configs(&drop_ids).unwrap_or(0);
        self.reload_configs();
        self.say(format!("Removed {n} unreachable server(s)."), true);
        n
    }

    pub(crate) fn cycle_system_proxy(&mut self) {
        let current = zeronet_tui::sysproxy::SystemProxyMode::parse(&self.settings.system_proxy_mode)
            .unwrap_or_default();
        let next = current.next();
        self.settings.system_proxy_mode = next.as_str().into();
        let _ = self.db.save_settings(&self.settings);
        self.say(format!("System proxy set to {}.", next.label()), true);
    }

    pub(crate) fn toggle_tun_mode(&mut self) {
        self.settings.tun_enabled = !self.settings.tun_enabled;
        let _ = self.db.save_settings(&self.settings);
        self.say(
            if self.settings.tun_enabled {
                "TUN mode enabled (applies on next connect)."
            } else {
                "TUN mode disabled (applies on next connect)."
            },
            true,
        );
    }

    pub(crate) fn cycle_routing_profile(&mut self) {
        let profiles = zeronet_tui::routing_profile::load(&self.settings.routing_profiles);
        let mut names: Vec<String> = vec![String::new()];
        for p in profiles {
            if !p.name.is_empty() && !names.contains(&p.name) {
                names.push(p.name);
            }
        }
        let cur_idx = names
            .iter()
            .position(|n| n == &self.settings.routing_profile)
            .unwrap_or(0);
        let next = &names[(cur_idx + 1) % names.len()];
        self.settings.routing_profile = next.clone();
        let _ = self.db.save_settings(&self.settings);
        let label = if next.is_empty() {
            "Default (Bypass LAN & Direct)"
        } else {
            next.as_str()
        };
        self.say(format!("Routing profile: {label}."), true);
    }

    #[allow(dead_code)]
    fn run_diagnostics(&mut self) {
        let options = self.engine_options();
        let parse = |raw: &str| validate_profile(raw, &options).map(|_| "profile".to_string());
        let raw = self.selected().map(|p| p.raw_content.clone());
        let inputs = Inputs {
            socks_port: self.settings.socks_port,
            http_port: self.settings.http_port,
            mtu: self.settings.tun_mtu,
            profile: raw.as_deref(),
            parse: &parse,
            dns: None,
            dns_name: "cloudflare.com",
            clock_skew_ms: None,
            clock_error: None,
        };
        self.diagnostics = Some(Report::run(&inputs, Instant::now()));
        self.say("Local checks finished.", true);
        self.goto(Tab::Activity);
    }

    fn export_bundle(&mut self) {
        let Some(report) = self.diagnostics.as_ref() else {
            self.say("Run the local checks first.", false);
            return;
        };
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let tun_enabled = self.settings.tun_enabled && format::is_elevated();
        let bundle = Bundle::build(
            report,
            BundleSettings {
                socks_port: self.settings.socks_port,
                http_port: self.settings.http_port,
                tun_enabled,
                mtu: self.settings.tun_mtu,
                app_version: env!("CARGO_PKG_VERSION").into(),
                platform: std::env::consts::OS.into(),
            },
            self.selected().map(|p| p.raw_content.as_str()),
            &[],
            format!("{secs}Z"),
        );
        let path = std::env::current_dir()
            .unwrap_or_default()
            .join("zeronet-diagnostics.json");
        match std::fs::write(&path, bundle.to_json()) {
            Ok(()) => self.say(format!("Wrote {}.", path.display()), true),
            Err(e) => self.say(format!("Could not write the bundle: {e}"), false),
        }
    }

    fn save_settings(&mut self, ctx: &egui::Context) {
        let parse_port = |text: &str, what: &str| -> Result<u16, String> {
            text.trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| format!("{what} port must be a number from 1 to 65535."))
        };
        let socks = match parse_port(&self.socks_text, "SOCKS") {
            Ok(v) => v,
            Err(e) => return self.say(e, false),
        };
        let http = match parse_port(&self.http_text, "HTTP") {
            Ok(v) => v,
            Err(e) => return self.say(e, false),
        };
        if socks == http {
            return self.say("SOCKS and HTTP ports must be different.", false);
        }
        let mtu = match self.mtu_text.trim().parse::<u16>() {
            Ok(v) if (576..=9000).contains(&v) => v,
            _ => return self.say("TUN MTU must be a number from 576 to 9000.", false),
        };
        self.settings.socks_port = socks;
        self.settings.http_port = http;
        self.settings.tun_mtu = mtu;
        self.mtu_text = mtu.to_string();
        if self.settings.allow_lan && self.settings.lan_password.is_empty() {
            self.settings.lan_password = new_lan_credential().pass;
        }
        match self.db.save_settings(&self.settings) {
            Ok(()) => {
                self.apply_theme(ctx, &self.settings.theme.clone());
                if self.is_live() {
                    self.say("Settings saved. Ports apply on the next connect.", true);
                } else {
                    self.say("Settings saved.", true);
                }
            }
            Err(e) => self.say(format!("Could not save settings: {e}"), false),
        }
    }

    fn apply_theme(&mut self, ctx: &egui::Context, key: &str) {
        self.settings.theme = key.to_string();
        self.tokens = Tokens::of(key);
        ctx.set_visuals(self.tokens.visuals());
    }

    fn persist_theme(&mut self, ctx: &egui::Context, key: &str) {
        self.apply_theme(ctx, key);
        if self.db.save_settings(&self.settings).is_err() {
            self.say("Theme changed here, but saving it failed.", false);
        }
    }

    fn seed_demo(&mut self) {
        // Real, buildable links (example hosts): they exercise the list and
        // the validation path; connecting to them will fail honestly.
        let links = [
            "vless://a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d@203.0.113.10:443?security=reality&sni=example.com&pbk=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA&sid=ab&type=tcp#%5BDE%5D%20Frankfurt%20%E2%80%94%20VLESS%20REALITY",
            "vless://a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d@203.0.113.20:443?security=tls&sni=example.com&type=ws&path=%2Fws#%5BNL%5D%20Amsterdam%20%E2%80%94%20VLESS%20WS%2BTLS",
            "trojan://demo-password@203.0.113.30:443?security=tls&sni=example.com#%5BFI%5D%20Helsinki%20%E2%80%94%20Trojan%20TLS",
            "vless://a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d@203.0.113.40:443?security=tls&sni=example.com&type=tcp#%5BUS%5D%20New%20York%20%E2%80%94%20VLESS%20TCP",
            "trojan://demo-password@203.0.113.50:443?security=tls&sni=example.com#%5BSG%5D%20Singapore%20%E2%80%94%20Trojan",
        ]
        .join("\n");
        let demo_pings = [42.0_f64, 68.0, 95.0, 148.0, 210.0];
        let report = import::import_text(&links, &self.import_settings());
        let mut readings = Vec::new();
        for (idx, p) in report.profiles.iter().enumerate() {
            if let Ok(id) =
                self.db
                    .insert_config(&p.remark, &p.protocol, &p.address, p.port, &p.json, None)
            {
                if let Some(&ms) = demo_pings.get(idx) {
                    readings.push((id, ms));
                }
            }
        }
        let _ = self.db.record_pings(&readings);
        self.reload_configs();
        if let Some(first_id) = self.configs.first().map(|p| p.id) {
            let _ = self.db.set_active_config(first_id);
            self.reload_configs();
            self.selected_id = Some(first_id);
        }
    }

    fn goto(&mut self, tab: Tab) {
        if self.tab != tab {
            self.tab = tab;
            self.tab_since = Instant::now();
            self.page_in = 0.0;
        }
    }

    // ------------------------------------------------------------ poll ----

    fn poll(&mut self) {
        let now = Instant::now();
        let next = self.status_rx.borrow().clone();
        if next.status != self.last_status || next.revision != self.stats.revision {
            match next.status {
                ConnectionStatus::Connected => {
                    if self.last_status != ConnectionStatus::Connected {
                        self.connected_since.get_or_insert(now);
                        self.failed = false;
                        self.log(
                            LogKind::Good,
                            format!(
                                "Connected — listener up on 127.0.0.1:{}.",
                                self.settings.socks_port
                            ),
                        );
                    }
                }
                ConnectionStatus::Connecting | ConnectionStatus::Reconnecting => {
                    if !matches!(
                        self.last_status,
                        ConnectionStatus::Connecting
                            | ConnectionStatus::Reconnecting
                            | ConnectionStatus::Connected
                    ) {
                        self.log(LogKind::Info, "Connecting…".into());
                    }
                }
                ConnectionStatus::Error => {
                    self.failed = true;
                    self.connected_since = None;
                    let reason = next
                        .error_msg
                        .clone()
                        .unwrap_or_else(|| "the engine stopped with an error".into());
                    self.log(LogKind::Error, format!("Connection failed: {reason}"));
                    self.say(format!("Connection failed: {reason}"), false);
                }
                ConnectionStatus::Disconnected => {
                    if self.last_status == ConnectionStatus::Connected
                        || self.last_status == ConnectionStatus::Connecting
                    {
                        self.log(LogKind::Info, "Disconnected.".into());
                    }
                    self.connected_since = None;
                }
            }
            if let Some(notice) = &next.cdn_notice {
                self.log(LogKind::Info, notice.to_string());
            }
            self.last_status = next.status;
            self.stats = next;
        }

        if now >= self.next_sample {
            if self.is_live() {
                self.samples.push(Sample {
                    down_bps: self.stats.download_speed_bps,
                    up_bps: self.stats.upload_speed_bps,
                });
                if self.samples.len() > 120 {
                    let excess = self.samples.len() - 120;
                    self.samples.drain(..excess);
                }
            }
            self.next_sample = now + Duration::from_millis(500);
        }

        while let Ok(msg) = self.worker_rx.try_recv() {
            match msg {
                WorkerMsg::Ping(id, ms) => {
                    self.ping_in_flight = self.ping_in_flight.saturating_sub(1);
                    if let Some(v) = ms {
                        let _ = self.db.update_config_ping(id, v);
                    } else {
                        let _ = self.db.update_config_ping(id, -1.0);
                    }
                    if self.ping_in_flight == 0 {
                        self.reload_configs();
                        self.say("Endpoint test finished.", true);
                    }
                }
                WorkerMsg::RealDelay(active_id, Ok(delay)) => {
                    self.real_delay_in_flight = false;
                    let ms = delay.as_secs_f64() * 1000.0;
                    self.last_real_delay_ms = Some(ms);
                    if let Some(id) = active_id {
                        let _ = self.db.update_config_ping(id, ms);
                        self.reload_configs();
                    }
                    self.say(format!("Real delay through tunnel: {ms:.0} ms"), true);
                }
                WorkerMsg::RealDelay(_, Err(reason)) => {
                    self.real_delay_in_flight = false;
                    self.say(format!("Real delay test failed: {reason}"), false);
                }
                WorkerMsg::Exit(Ok(probe)) => {
                    self.exit_in_flight = false;
                    let text = format!(
                        "Exit address {} (first answer in {:.0} ms, through the tunnel)",
                        probe.ip,
                        probe.first_byte.as_secs_f64() * 1000.0
                    );
                    self.exit_result = Some(text.clone());
                    self.say(text, true);
                }
                WorkerMsg::Exit(Err(reason)) => {
                    self.exit_in_flight = false;
                    let text = format!("Exit check failed: {reason}");
                    self.exit_result = Some(text.clone());
                    self.say(text, false);
                }
                WorkerMsg::Subscription(Ok(body)) => {
                    self.sub_in_flight = false;
                    let url = self.pending_sub_url.take();
                    self.log(
                        LogKind::Info,
                        format!(
                            "Subscription fetched{}; importing its contents.",
                            url.map(|u| format!(" from {u}")).unwrap_or_default()
                        ),
                    );
                    let path_note = body.len();
                    let _ = path_note;
                    self.store_import_text(&body);
                }
                WorkerMsg::Subscription(Err(reason)) => {
                    self.sub_in_flight = false;
                    self.pending_sub_url = None;
                    self.say(format!("Subscription fetch failed: {reason}"), false);
                }
                WorkerMsg::SmartPick(Some(id)) => {
                    self.smart_in_flight = false;
                    if let Some(profile) = self.profile(id).cloned() {
                        if self.is_live() {
                            self.activate(id);
                        } else {
                            self.connect_profile(profile);
                        }
                    }
                }
                WorkerMsg::SmartPick(None) => {
                    self.smart_in_flight = false;
                    self.say("No server answered the quick TCP race; check profiles or network.", false);
                }
            }
        }

        if let Some(notice) = &self.notice {
            if notice.at.elapsed() > Duration::from_secs(9) {
                self.notice = None;
            }
        }
    }

    fn step_anims(&mut self, ctx: &egui::Context) {
        let time = ctx.input(|i| i.time) as f32;
        self.dt = (time - self.last_clock).clamp(0.0, 0.1);
        self.last_clock = time;
        self.clock = time;

        let speed = if self.settings.animations { 1.0 } else { 100.0 };
        self.page_in = (self.page_in + self.dt * 3.6 * speed).min(1.0);
        for (i, glow) in self.nav_glow.iter_mut().enumerate() {
            let target = if i == self.tab.index() { 1.0 } else { 0.0 };
            let k = 1.0 - (-self.dt * 9.0 * speed).exp();
            *glow += (target - *glow) * k;
        }
    }

    // -------------------------------------------------------------- ui ----

    fn sidebar(&mut self, root: &mut egui::Ui, ctx: &egui::Context) {
        let tokens = self.tokens;
        let mut chosen: Option<Tab> = None;
        let rail_bg = if tokens.is_dark {
            mix(tokens.bg, Color32::BLACK, 0.24)
        } else {
            mix(tokens.bg, tokens.surface_hi, 0.35)
        };
        egui::Panel::left("sidebar")
            .exact_size(68.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(rail_bg)
                    .stroke(Stroke::new(1.0, alpha(tokens.border, 0.72)))
                    .inner_margin(Margin::symmetric(8, 14)),
            )
            .show(root, |ui| {
                ui.vertical_centered(|ui| {
                    if let Some(brand) = &self.brand {
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::new(36.0, 36.0), Sense::hover());
                        ui.painter().image(
                            brand.id(),
                            rect,
                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    } else {
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::new(36.0, 36.0), Sense::hover());
                        ui.painter()
                            .rect_filled(rect, CornerRadius::same(11), tokens.accent);
                        ui.painter().text(
                            rect.center(),
                            Align2::CENTER_CENTER,
                            "Z",
                            theme::display(18.0),
                            tokens.on_accent,
                        );
                    }
                    ui.add_space(20.0);

                    let labels = ["Home", "Engines", "Nodes", "Live", "Setup"];
                    for (idx, (tab, _)) in Tab::ALL.iter().enumerate() {
                        let selected = self.tab == *tab;
                        let glow = self.nav_glow[idx];
                        let (rect, hit) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 50.0),
                            Sense::click(),
                        );
                        let painter = ui.painter();
                        if glow > 0.02 {
                            painter.rect_filled(
                                rect,
                                CornerRadius::same(12),
                                alpha(mix(tokens.surface_hi, tokens.accent, 0.16), glow),
                            );
                            if glow > 0.5 {
                                painter.rect_stroke(
                                    rect,
                                    CornerRadius::same(12),
                                    Stroke::new(1.0, alpha(tokens.accent, 0.42 * glow)),
                                    StrokeKind::Inside,
                                );
                            }
                            let bar = Rect::from_min_size(
                                Pos2::new(rect.left() + 1.0, rect.center().y - 10.0),
                                Vec2::new(3.0, 20.0 * glow),
                            );
                            painter.rect_filled(bar, CornerRadius::same(2), tokens.accent);
                        } else if hit.hovered() {
                            painter.rect_filled(
                                rect,
                                CornerRadius::same(12),
                                alpha(tokens.surface_hi, 0.55),
                            );
                        }
                        if hit.hovered() {
                            ctx.set_cursor_icon(CursorIcon::PointingHand);
                        }
                        let fg = if selected {
                            tokens.accent_bright
                        } else if hit.hovered() {
                            tokens.text
                        } else {
                            tokens.muted
                        };
                        nav_glyph(painter, *tab, Pos2::new(rect.center().x, rect.center().y - 7.0), fg);
                        painter.text(
                            Pos2::new(rect.center().x, rect.center().y + 13.0),
                            Align2::CENTER_CENTER,
                            labels[idx],
                            theme::display(9.5),
                            if selected { tokens.text } else { fg },
                        );
                        if hit.clicked() {
                            chosen = Some(*tab);
                        }
                        ui.add_space(4.0);
                    }
                });

                ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
                    // Status LED chip at rail foot.
                    let state = self.orb_state();
                    let (led_color, led_label) = match state {
                        OrbState::Connected => (tokens.ok, "ON"),
                        OrbState::Connecting => (tokens.accent_bright, "SYNC"),
                        OrbState::Failed => (tokens.err, "ERR"),
                        OrbState::Idle => (tokens.muted, "OFF"),
                    };
                    let (led_rect, _) =
                        ui.allocate_exact_size(Vec2::new(50.0, 22.0), Sense::hover());
                    ui.painter().rect_filled(
                        led_rect,
                        CornerRadius::same(7),
                        alpha(led_color, 0.14),
                    );
                    ui.painter().rect_stroke(
                        led_rect,
                        CornerRadius::same(7),
                        Stroke::new(1.0, alpha(led_color, 0.48)),
                        StrokeKind::Inside,
                    );
                    ui.painter().circle_filled(
                        Pos2::new(led_rect.left() + 11.0, led_rect.center().y),
                        3.0,
                        led_color,
                    );
                    ui.painter().text(
                        Pos2::new(led_rect.center().x + 5.0, led_rect.center().y),
                        Align2::CENTER_CENTER,
                        led_label,
                        theme::mono(9.0),
                        led_color,
                    );

                    ui.add_space(6.0);

                    // Compact theme palette cycle swatch.
                    let (swatch_rect, swatch_hit) =
                        ui.allocate_exact_size(Vec2::new(50.0, 30.0), Sense::click());
                    if swatch_hit.hovered() {
                        ui.painter().rect_filled(
                            swatch_rect,
                            CornerRadius::same(9),
                            alpha(tokens.surface_hi, 0.75),
                        );
                        ctx.set_cursor_icon(CursorIcon::PointingHand);
                    } else {
                        ui.painter().rect_filled(
                            swatch_rect,
                            CornerRadius::same(9),
                            tokens.surface,
                        );
                    }
                    ui.painter().rect_stroke(
                        swatch_rect,
                        CornerRadius::same(9),
                        Stroke::new(1.0, tokens.border),
                        StrokeKind::Inside,
                    );
                    ui.painter().circle_filled(
                        swatch_rect.center() - Vec2::new(6.0, 0.0),
                        6.0,
                        tokens.accent,
                    );
                    ui.painter().circle_filled(
                        swatch_rect.center() + Vec2::new(6.0, 0.0),
                        6.0,
                        tokens.bg,
                    );
                    ui.painter().circle_stroke(
                        swatch_rect.center() + Vec2::new(6.0, 0.0),
                        6.0,
                        Stroke::new(1.0, tokens.border),
                    );
                    if swatch_hit.clicked() {
                        let cur_idx = theme::PALETTES
                            .iter()
                            .position(|(k, _, _)| *k == self.settings.theme)
                            .unwrap_or(0);
                        let next_key = theme::PALETTES[(cur_idx + 1) % theme::PALETTES.len()].0;
                        self.apply_theme_key(ctx, next_key);
                    }

                    ui.add_space(6.0);

                    // Compact v2rayN live switcher button.
                    let (v2n_rect, v2n_hit) =
                        ui.allocate_exact_size(Vec2::new(50.0, 38.0), Sense::click());
                    let v2n_fill = if v2n_hit.hovered() {
                        tokens.surface_hi
                    } else {
                        tokens.surface
                    };
                    if v2n_hit.hovered() {
                        ctx.set_cursor_icon(CursorIcon::PointingHand);
                    }
                    ui.painter().rect_filled(v2n_rect, CornerRadius::same(10), v2n_fill);
                    ui.painter().rect_stroke(
                        v2n_rect,
                        CornerRadius::same(10),
                        Stroke::new(1.0, if v2n_hit.hovered() { tokens.accent } else { tokens.border }),
                        StrokeKind::Inside,
                    );
                    flags::draw_shield_glyph(
                        ui.painter(),
                        v2n_rect.center() - Vec2::new(0.0, 6.0),
                        14.0,
                        ShieldGlyph::Table,
                        if v2n_hit.hovered() { tokens.accent_bright } else { tokens.muted },
                    );
                    ui.painter().text(
                        v2n_rect.center() + Vec2::new(0.0, 10.0),
                        Align2::CENTER_CENTER,
                        "v2N",
                        theme::mono(9.0),
                        if v2n_hit.hovered() { tokens.text } else { tokens.muted },
                    );
                    if v2n_hit.clicked() {
                        self.set_ui_style("v2rayn");
                    }
                });
            });
        if let Some(tab) = chosen {
            self.goto(tab);
        }
    }

    fn home(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let tokens = self.tokens;
        let full = ui.available_rect_before_wrap();
        if full.width() < 20.0 || full.height() < 20.0 {
            return;
        }
        let dock_w = (full.width() * 0.31).clamp(320.0, 356.0).min(full.width() * 0.52);
        let dock_rect = Rect::from_min_max(full.min, Pos2::new(full.left() + dock_w, full.bottom()));
        let stage_rect = Rect::from_min_max(Pos2::new(dock_rect.right(), full.top()), full.max);

        let dock_bg = if tokens.is_dark {
            mix(tokens.bg, tokens.surface, 0.42)
        } else {
            tokens.surface
        };
        ui.painter().rect_filled(dock_rect, CornerRadius::ZERO, dock_bg);
        ui.painter().line_segment(
            [dock_rect.right_top(), dock_rect.right_bottom()],
            Stroke::new(1.0, alpha(tokens.border, 0.75)),
        );

        let mut select_only: Option<i64> = None;
        let mut activate_now: Option<i64> = None;
        let mut goto_profiles = false;
        let mut toggle_connect = false;
        let mut run_smart = false;
        let mut run_pings = false;
        let mut check_exit = false;
        let mut set_globe: Option<&'static str> = None;

        // --------------------------------------------- Left Command Dock ----
        let dock_inner = dock_rect.shrink2(Vec2::new(16.0, 14.0));
        let mut dock_ui = ui.new_child(egui::UiBuilder::new().max_rect(dock_inner));
        dock_ui.set_clip_rect(dock_rect);
        dock_ui.vertical(|ui| {
            let state = self.orb_state();
            let (status_lbl, status_col) = match state {
                OrbState::Connected => ("PROTECTED", tokens.ok),
                OrbState::Connecting => ("CONNECTING", tokens.accent_bright),
                OrbState::Failed => ("FAILED", tokens.err),
                OrbState::Idle => ("READY", tokens.muted),
            };

            // Status bar + protocol chip.
            ui.horizontal(|ui| {
                let pulse = if self.settings.animations && state == OrbState::Connected {
                    0.78 + 0.22 * (self.clock * 2.6).sin()
                } else {
                    1.0
                };
                let (drect, _) = ui.allocate_exact_size(Vec2::new(10.0, 14.0), Sense::hover());
                ui.painter()
                    .circle_filled(drect.center(), 4.8 * pulse, alpha(status_col, 0.25));
                ui.painter().circle_filled(drect.center(), 3.2, status_col);
                ui.label(
                    RichText::new(status_lbl)
                        .strong()
                        .font(theme::mono(10.5))
                        .color(status_col),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(p) = self.selected() {
                        let proto_c = format::protocol_color(&tokens, &p.protocol);
                        let badge_text = p.protocol.to_ascii_uppercase();
                        egui::Frame::new()
                            .fill(alpha(proto_c, 0.14))
                            .stroke(Stroke::new(1.0, alpha(proto_c, 0.40)))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(7, 2))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(badge_text)
                                        .font(theme::mono(9.0))
                                        .color(proto_c),
                                );
                            });
                    }
                });
            });

            ui.add_space(10.0);

            // Active server spotlight card.
            let selected_snap = self.selected().cloned();
            let spot_border = match state {
                OrbState::Connected => alpha(tokens.ok, 0.55),
                OrbState::Failed => alpha(tokens.err, 0.55),
                _ => alpha(tokens.accent, 0.35),
            };
            egui::Frame::new()
                .fill(mix(tokens.surface, tokens.surface_hi, 0.32))
                .stroke(Stroke::new(1.0, spot_border))
                .corner_radius(CornerRadius::same(16))
                .inner_margin(Margin::symmetric(14, 12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if let Some(p) = &selected_snap {
                        let cc = globe::infer_country_code(&p.remark, &p.address);
                        let transport = zeronet_tui::sharelink::transport_label(&p.raw_content)
                            .unwrap_or_else(|| p.protocol.clone());
                        let clean_name = format::display_name(&p.remark);
                        ui.horizontal(|ui| {
                            let (frect, _) =
                                ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
                            flags::draw_flag_badge(
                                ui.painter(),
                                frect.center(),
                                15.5,
                                cc.as_deref(),
                                &tokens,
                            );
                            ui.add_space(8.0);
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(format::truncate(&clean_name, 24))
                                        .strong()
                                        .font(theme::display(14.0))
                                        .color(tokens.text),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{}:{} · {}",
                                        format::truncate(&p.address, 16),
                                        p.port,
                                        transport
                                    ))
                                    .font(theme::mono(9.5))
                                    .color(tokens.muted),
                                );
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.vertical(|ui| {
                                    let (srect, _) = ui.allocate_exact_size(
                                        Vec2::new(20.0, 12.0),
                                        Sense::hover(),
                                    );
                                    flags::draw_signal_bars(
                                        ui.painter(),
                                        srect,
                                        p.ping_ms,
                                        &tokens,
                                    );
                                    let ping_txt = p
                                        .ping_ms
                                        .filter(|v| *v >= 0.0)
                                        .map(|v| format!("{v:.0} ms"))
                                        .unwrap_or_else(|| "—".into());
                                    ui.label(
                                        RichText::new(ping_txt)
                                            .font(theme::mono(9.5))
                                            .color(format::latency_color(&tokens, p.ping_ms)),
                                    );
                                });
                            });
                        });
                    } else {
                        ui.label(
                            RichText::new("No server selected")
                                .strong()
                                .font(theme::display(14.0))
                                .color(tokens.text),
                        );
                        ui.label(
                            RichText::new("Import a VLESS, Trojan, VMess, or WireGuard link.")
                                .font(theme::display(11.5))
                                .color(tokens.muted),
                        );
                    }
                });

            ui.add_space(10.0);

            // Signature luminous primary Connect CTA.
            let live = self.is_live();
            let has_profile = selected_snap.is_some();
            let (cta_label, cta_base, cta_fg) = if live {
                ("Disconnect", tokens.err, Color32::WHITE)
            } else if has_profile {
                ("Connect", tokens.accent, tokens.on_accent)
            } else {
                ("Add a server", tokens.accent, tokens.on_accent)
            };
            let (cta_rect, cta_hit) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 46.0), Sense::click());
            if cta_hit.hovered() {
                ctx.set_cursor_icon(CursorIcon::PointingHand);
            }
            let cta_fill = if cta_hit.hovered() {
                mix(cta_base, Color32::WHITE, 0.10)
            } else {
                cta_base
            };
            let p = ui.painter();
            p.rect_filled(cta_rect, CornerRadius::same(13), cta_fill);
            let top_sheen = Rect::from_min_max(
                cta_rect.min,
                Pos2::new(cta_rect.right(), cta_rect.top() + cta_rect.height() * 0.48),
            );
            p.rect_filled(top_sheen, CornerRadius::same(13), alpha(Color32::WHITE, 0.10));
            p.rect_stroke(
                cta_rect,
                CornerRadius::same(13),
                Stroke::new(1.0, alpha(Color32::WHITE, 0.24)),
                StrokeKind::Inside,
            );
            orb::power_glyph(
                p,
                Pos2::new(cta_rect.center().x - 46.0, cta_rect.center().y),
                11.0,
                cta_fg,
                state,
            );
            p.text(
                Pos2::new(cta_rect.center().x + 6.0, cta_rect.center().y),
                Align2::CENTER_CENTER,
                cta_label,
                theme::display(15.0),
                cta_fg,
            );
            if cta_hit.clicked() {
                if has_profile || live {
                    toggle_connect = true;
                } else {
                    goto_profiles = true;
                }
            }

            ui.add_space(8.0);

            // Split quick-actions: Smart Fastest + Ping All.
            let half_w = (ui.available_width() - 8.0) * 0.5;
            ui.horizontal(|ui| {
                let fast_label = if self.smart_in_flight {
                    "Racing…"
                } else {
                    "Fastest"
                };
                if icon_pill_btn(
                    ui,
                    ctx,
                    &tokens,
                    half_w,
                    32.0,
                    ShieldGlyph::Bolt,
                    fast_label,
                    self.smart_in_flight,
                )
                .clicked()
                {
                    run_smart = true;
                }
                ui.add_space(8.0);
                let ping_label = if self.ping_in_flight > 0 {
                    "Testing…"
                } else {
                    "Ping All"
                };
                if icon_pill_btn(
                    ui,
                    ctx,
                    &tokens,
                    half_w,
                    32.0,
                    ShieldGlyph::Refresh,
                    ping_label,
                    self.ping_in_flight > 0,
                )
                .clicked()
                {
                    run_pings = true;
                }
            });

            ui.add_space(12.0);

            // 2x2 Quick Shield Grid.
            ui.label(
                RichText::new("SHIELD")
                    .font(theme::label())
                    .color(alpha(tokens.muted, 0.85)),
            );
            ui.add_space(6.0);
            let mut shield_changed = false;
            let tile_w = (ui.available_width() - 8.0) * 0.5;
            ui.horizontal(|ui| {
                if shield_tile(
                    ui,
                    ctx,
                    &tokens,
                    tile_w,
                    ShieldGlyph::KillSwitch,
                    "Kill Switch",
                    self.settings.kill_switch,
                ) {
                    self.settings.kill_switch = !self.settings.kill_switch;
                    shield_changed = true;
                }
                ui.add_space(8.0);
                if shield_tile(
                    ui,
                    ctx,
                    &tokens,
                    tile_w,
                    ShieldGlyph::Tun,
                    "TUN Mode",
                    self.settings.tun_enabled,
                ) {
                    self.settings.tun_enabled = !self.settings.tun_enabled;
                    shield_changed = true;
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if shield_tile(
                    ui,
                    ctx,
                    &tokens,
                    tile_w,
                    ShieldGlyph::TlsFragment,
                    "TLS Split",
                    self.settings.fragment_enabled,
                ) {
                    self.settings.fragment_enabled = !self.settings.fragment_enabled;
                    shield_changed = true;
                }
                ui.add_space(8.0);
                let sys_on = self.settings.system_proxy_mode != "unmanaged";
                if shield_tile(
                    ui,
                    ctx,
                    &tokens,
                    tile_w,
                    ShieldGlyph::SysProxy,
                    "Sys Proxy",
                    sys_on,
                ) {
                    self.settings.system_proxy_mode = if sys_on {
                        "unmanaged".into()
                    } else {
                        "manual".into()
                    };
                    shield_changed = true;
                }
            });
            if shield_changed {
                if let Err(e) = self.db.save_settings(&self.settings) {
                    self.say(format!("Could not save toggle: {e}"), false);
                }
            }

            ui.add_space(12.0);

            // Quick-Connect server list.
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("SERVERS ({})", self.configs.len()))
                        .font(theme::label())
                        .color(alpha(tokens.muted, 0.85)),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            Button::new(
                                RichText::new("Manage →")
                                    .font(theme::display(11.0))
                                    .color(tokens.accent_bright),
                            )
                            .fill(Color32::TRANSPARENT)
                            .stroke(Stroke::NONE),
                        )
                        .clicked()
                    {
                        goto_profiles = true;
                    }
                });
            });
            ui.add_space(4.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.dock_search)
                    .desired_width(ui.available_width())
                    .hint_text("Filter nodes or country…"),
            );
            ui.add_space(6.0);

            let needle = self.dock_search.trim().to_ascii_lowercase();
            let filtered: Vec<&ConfigRecord> = self
                .configs
                .iter()
                .filter(|c| {
                    needle.is_empty()
                        || c.remark.to_ascii_lowercase().contains(&needle)
                        || c.address.to_ascii_lowercase().contains(&needle)
                        || c.protocol.to_ascii_lowercase().contains(&needle)
                })
                .collect();

            egui::ScrollArea::vertical()
                .id_salt("home_dock_servers")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if filtered.is_empty() {
                        ui.add_space(16.0);
                        ui.label(
                            RichText::new("No matching servers.")
                                .font(theme::display(12.0))
                                .color(tokens.muted),
                        );
                        return;
                    }
                    for profile in filtered {
                        let is_sel = self.selected_id == Some(profile.id);
                        let is_conn = live && profile.is_active;
                        let (r, hit) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 44.0),
                            Sense::click(),
                        );
                        if hit.hovered() {
                            ctx.set_cursor_icon(CursorIcon::PointingHand);
                        }
                        let row_bg = if is_conn {
                            alpha(tokens.ok, 0.14)
                        } else if is_sel {
                            alpha(tokens.accent, 0.14)
                        } else if hit.hovered() {
                            alpha(tokens.surface_hi, 0.65)
                        } else {
                            Color32::TRANSPARENT
                        };
                        let rp = ui.painter();
                        rp.rect_filled(r, CornerRadius::same(10), row_bg);
                        if is_conn || is_sel {
                            let bar_c = if is_conn { tokens.ok } else { tokens.accent };
                            rp.rect_filled(
                                Rect::from_min_size(
                                    Pos2::new(r.left() + 1.0, r.top() + 7.0),
                                    Vec2::new(3.0, r.height() - 14.0),
                                ),
                                CornerRadius::same(2),
                                bar_c,
                            );
                        }

                        let cc = globe::infer_country_code(&profile.remark, &profile.address);
                        flags::draw_flag_badge(
                            rp,
                            Pos2::new(r.left() + 20.0, r.center().y),
                            11.0,
                            cc.as_deref(),
                            &tokens,
                        );
                        let name = format::display_name(&profile.remark);
                        rp.text(
                            Pos2::new(r.left() + 38.0, r.center().y - 6.5),
                            Align2::LEFT_CENTER,
                            format::truncate(&name, 22),
                            theme::display(12.0),
                            if is_sel || is_conn { tokens.text } else { mix(tokens.text, tokens.muted, 0.18) },
                        );
                        let p_col = format::protocol_color(&tokens, &profile.protocol);
                        let transport = zeronet_tui::sharelink::transport_label(&profile.raw_content)
                            .unwrap_or_default();
                        let meta = if transport.is_empty() {
                            profile.protocol.to_ascii_uppercase()
                        } else {
                            format!("{} · {transport}", profile.protocol.to_ascii_uppercase())
                        };
                        rp.text(
                            Pos2::new(r.left() + 38.0, r.center().y + 8.0),
                            Align2::LEFT_CENTER,
                            format::truncate(&meta, 22),
                            theme::mono(8.8),
                            alpha(p_col, 0.9),
                        );

                        let srect = Rect::from_min_size(
                            Pos2::new(r.right() - 26.0, r.center().y - 11.0),
                            Vec2::new(18.0, 10.0),
                        );
                        flags::draw_signal_bars(rp, srect, profile.ping_ms, &tokens);
                        let ping_txt = profile
                            .ping_ms
                            .filter(|v| *v >= 0.0)
                            .map(|v| format!("{v:.0} ms"))
                            .unwrap_or_else(|| "—".into());
                        rp.text(
                            Pos2::new(r.right() - 8.0, r.center().y + 9.0),
                            Align2::RIGHT_CENTER,
                            ping_txt,
                            theme::mono(9.0),
                            format::latency_color(&tokens, profile.ping_ms),
                        );

                        if hit.double_clicked() {
                            activate_now = Some(profile.id);
                        } else if hit.clicked() {
                            select_only = Some(profile.id);
                        }
                        ui.add_space(3.0);
                    }
                });
        });

        // ---------------------------------------- Right Full-Bleed Stage ----
        let stage_resp = ui.interact(
            stage_rect,
            ui.scope_id().with("hero_globe_stage"),
            Sense::click_and_drag(),
        );
        if stage_resp.dragged() {
            let d = stage_resp.drag_delta();
            self.globe_yaw += d.x * 0.008;
            self.globe_pitch = (self.globe_pitch - d.y * 0.008).clamp(-0.7, 0.7);
            ctx.set_cursor_icon(CursorIcon::Grabbing);
        } else if stage_resp.hovered() {
            ctx.set_cursor_icon(CursorIcon::Grab);
        }

        // Collect unique server country beacons for the 3D sphere.
        let mut nodes: Vec<GlobeNode> = Vec::new();
        for cfg in &self.configs {
            if let Some(code) = globe::infer_country_code(&cfg.remark, &cfg.address) {
                if !nodes.iter().any(|n| n.code == code) {
                    nodes.push(GlobeNode {
                        code,
                        label: format::display_name(&cfg.remark),
                        ping_ms: cfg.ping_ms,
                        active: self.selected_id == Some(cfg.id),
                    });
                }
            }
        }
        let exit_profile = self.selected().cloned();
        let exit_code = exit_profile
            .as_ref()
            .and_then(|p| globe::infer_country_code(&p.remark, &p.address));
        let exit_label = exit_profile
            .as_ref()
            .map(|p| format::display_name(&p.remark));
        let exit_ping = exit_profile.as_ref().and_then(|p| p.ping_ms);
        let gstyle = GlobeStyle::from_key(&self.settings.globe_style);
        let state = self.orb_state();

        globe::draw_hero_stage(
            ui.painter(),
            stage_rect,
            &tokens,
            gstyle,
            state,
            self.clock,
            self.flow(),
            self.settings.animations,
            self.globe_yaw,
            self.globe_pitch,
            exit_code.as_deref(),
            exit_label.as_deref(),
            exit_ping,
            &nodes,
            stage_resp.hovered(),
        );

        // Floating Top Frosted HUD (Route breadcrumb on left, Globe style switcher on right).
        let hud_top = Rect::from_min_max(
            Pos2::new(stage_rect.left() + 18.0, stage_rect.top() + 16.0),
            Pos2::new(stage_rect.right() - 18.0, stage_rect.top() + 56.0),
        );
        let mut top_ui = ui.new_child(egui::UiBuilder::new().max_rect(hud_top));
        top_ui.horizontal(|ui| {
            // Route breadcrumb pill.
            egui::Frame::new()
                .fill(alpha(tokens.surface, 0.84))
                .stroke(Stroke::new(1.0, alpha(tokens.border, 0.85)))
                .corner_radius(CornerRadius::same(11))
                .inner_margin(Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("LOCAL")
                                .font(theme::mono(9.5))
                                .color(tokens.muted),
                        );
                        ui.label(
                            RichText::new("→")
                                .font(theme::mono(10.5))
                                .color(tokens.accent_bright),
                        );
                        if let Some(p) = &exit_profile {
                            let (frect, _) =
                                ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                            flags::draw_flag_badge(
                                ui.painter(),
                                frect.center(),
                                7.5,
                                exit_code.as_deref(),
                                &tokens,
                            );
                            let name = format::display_name(&p.remark);
                            ui.label(
                                RichText::new(format::truncate(&name, 24))
                                    .strong()
                                    .font(theme::display(11.5))
                                    .color(tokens.text),
                            );
                            if let Some(lbl) = zeronet_tui::sharelink::transport_label(&p.raw_content)
                            {
                                ui.label(
                                    RichText::new(format!("· {lbl}"))
                                        .font(theme::mono(9.5))
                                        .color(tokens.muted),
                                );
                            }
                        } else {
                            ui.label(
                                RichText::new("No destination")
                                    .font(theme::display(11.5))
                                    .color(tokens.muted),
                            );
                        }
                        if self.is_live() {
                            ui.add_space(6.0);
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new("Check IP")
                                            .font(theme::mono(9.5))
                                            .color(tokens.accent_bright),
                                    )
                                    .fill(alpha(tokens.accent, 0.14))
                                    .stroke(Stroke::new(1.0, alpha(tokens.accent, 0.4)))
                                    .corner_radius(CornerRadius::same(6)),
                                )
                                .clicked()
                            {
                                check_exit = true;
                            }
                        }
                    });
                });

            // Live globe style segmented pill on top-right.
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                egui::Frame::new()
                    .fill(alpha(tokens.surface, 0.84))
                    .stroke(Stroke::new(1.0, alpha(tokens.border, 0.85)))
                    .corner_radius(CornerRadius::same(11))
                    .inner_margin(Margin::symmetric(5, 4))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            for (gs, label) in [
                                (GlobeStyle::Orb, "Shield"),
                                (GlobeStyle::Ink, "Atlas"),
                                (GlobeStyle::Wireframe, "Wireframe"),
                            ] {
                                let active = gstyle == gs;
                                let resp = ui.add(
                                    Button::new(
                                        RichText::new(label)
                                            .font(theme::display(10.5))
                                            .color(if active {
                                                tokens.on_accent
                                            } else {
                                                tokens.muted
                                            }),
                                    )
                                    .fill(if active {
                                        tokens.accent
                                    } else {
                                        Color32::TRANSPARENT
                                    })
                                    .stroke(Stroke::NONE)
                                    .corner_radius(CornerRadius::same(7)),
                                );
                                if resp.hovered() {
                                    ctx.set_cursor_icon(CursorIcon::PointingHand);
                                }
                                if resp.clicked() {
                                    set_globe = Some(gs.as_key());
                                }
                            }
                        });
                    });
            });
        });

        // Floating Bottom Frosted Glass Telemetry Dock.
        let tele_h = 88.0;
        let tele_rect = Rect::from_min_max(
            Pos2::new(stage_rect.left() + 18.0, stage_rect.bottom() - tele_h - 16.0),
            Pos2::new(stage_rect.right() - 18.0, stage_rect.bottom() - 16.0),
        );
        let tp = ui.painter();
        tp.rect_filled(tele_rect, CornerRadius::same(16), alpha(tokens.surface, 0.86));
        tp.rect_stroke(
            tele_rect,
            CornerRadius::same(16),
            Stroke::new(1.0, alpha(tokens.border, 0.85)),
            StrokeKind::Inside,
        );
        tp.line_segment(
            [
                Pos2::new(tele_rect.left() + 16.0, tele_rect.top() + 1.0),
                Pos2::new(tele_rect.right() - 16.0, tele_rect.top() + 1.0),
            ],
            Stroke::new(1.0, alpha(Color32::WHITE, 0.10)),
        );

        // Left half of telemetry dock: Live waveform or calm standby grid.
        let chart_split_x = tele_rect.left() + tele_rect.width() * 0.48;
        let chart_rect = Rect::from_min_max(
            Pos2::new(tele_rect.left() + 14.0, tele_rect.top() + 12.0),
            Pos2::new(chart_split_x - 12.0, tele_rect.bottom() - 12.0),
        );
        if self.samples.len() >= 2 {
            chart::draw_chart(tp, chart_rect, &tokens, &self.samples);
        } else {
            draw_standby_waveform(
                tp,
                chart_rect,
                &tokens,
                self.settings.socks_port,
                self.settings.http_port,
                if self.settings.animations { self.clock } else { 0.0 },
            );
        }

        // Right half of telemetry dock: 4 crisp metric columns.
        let metrics_rect = Rect::from_min_max(
            Pos2::new(chart_split_x, tele_rect.top() + 12.0),
            Pos2::new(tele_rect.right() - 10.0, tele_rect.bottom() - 12.0),
        );
        let dur = self
            .connected_since
            .map(|t| format::clock(t.elapsed().as_secs()))
            .unwrap_or_else(|| "00:00".into());
        let ping_val = self
            .stats
            .latency_ms
            .or(exit_ping)
            .filter(|v| *v >= 0.0)
            .map(|v| format!("{v:.0} ms"))
            .unwrap_or_else(|| "—".into());
        let cols = [
            (
                "DOWNLOAD",
                format::human_bytes(self.stats.download_speed_bps, true),
                format::human_bytes(self.stats.download_bytes, false),
                tokens.ok,
            ),
            (
                "UPLOAD",
                format::human_bytes(self.stats.upload_speed_bps, true),
                format::human_bytes(self.stats.upload_bytes, false),
                tokens.accent_bright,
            ),
            (
                "LATENCY",
                ping_val,
                format!("{} conns", self.stats.active_connections),
                tokens.text,
            ),
            (
                "SESSION",
                dur,
                if self.settings.tun_enabled { "TUN + SOCKS".into() } else { "SOCKS Proxy".into() },
                tokens.text,
            ),
        ];
        let col_w = metrics_rect.width() / cols.len() as f32;
        for (i, (label, primary, sub, col_color)) in cols.iter().enumerate() {
            let x = metrics_rect.left() + i as f32 * col_w;
            tp.line_segment(
                [Pos2::new(x, metrics_rect.top() + 4.0), Pos2::new(x, metrics_rect.bottom() - 4.0)],
                Stroke::new(1.0, alpha(tokens.border, 0.55)),
            );
            tp.text(
                Pos2::new(x + 12.0, metrics_rect.top() + 8.0),
                Align2::LEFT_CENTER,
                *label,
                theme::mono(8.5),
                alpha(tokens.muted, 0.85),
            );
            tp.text(
                Pos2::new(x + 12.0, metrics_rect.center().y + 2.0),
                Align2::LEFT_CENTER,
                primary,
                theme::mono(13.5),
                *col_color,
            );
            tp.text(
                Pos2::new(x + 12.0, metrics_rect.bottom() - 7.0),
                Align2::LEFT_CENTER,
                sub,
                theme::mono(9.0),
                alpha(tokens.muted, 0.78),
            );
        }

        // Click on the open globe canvas (outside top/bottom HUDs) toggles connect.
        if stage_resp.clicked() {
            if let Some(pos) = stage_resp.interact_pointer_pos() {
                if !hud_top.contains(pos) && !tele_rect.contains(pos) {
                    toggle_connect = true;
                }
            }
        }

        // Apply deferred actions cleanly outside borrow scopes.
        if let Some(key) = set_globe {
            self.set_globe_style(key);
        }
        if toggle_connect {
            self.toggle();
        }
        if run_smart {
            self.smart_connect();
        }
        if run_pings {
            self.test_pings();
        }
        if check_exit {
            self.run_exit_check();
        }
        if goto_profiles {
            self.goto(Tab::Profiles);
        }
        if let Some(id) = activate_now {
            self.selected_id = Some(id);
            self.globe_yaw = 0.0;
            self.globe_pitch = 0.0;
            self.activate(id);
        } else if let Some(id) = select_only {
            self.selected_id = Some(id);
            self.globe_yaw = 0.0;
            self.globe_pitch = 0.0;
            let _ = self.db.set_active_config(id);
            self.reload_configs();
            if self.is_live() {
                self.activate(id);
            }
        }
    }

    fn profiles(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let tokens = self.tokens;
        ui.label(
            RichText::new("Profiles")
                .strong()
                .font(theme::display(24.0))
                .color(tokens.text),
        );
        ui.label(
            RichText::new("Your configs, on this device only. Importing checks each one compiles before it is stored.")
                .font(theme::display(12.5))
                .color(tokens.muted),
        );
        ui.add_space(14.0);

        // Import card.
        egui::Frame::new()
            .fill(tokens.surface)
            .stroke(Stroke::new(1.0, tokens.border))
            .corner_radius(CornerRadius::same(18))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("IMPORT")
                        .font(theme::label())
                        .color(tokens.muted),
                );
                ui.add_space(8.0);
                ui.add(
                    egui::TextEdit::multiline(&mut self.import_text)
                        .hint_text("Paste a vless://, vmess://, trojan:// or ss:// link, Xray JSON, or a subscription URL…")
                        .desired_rows(2)
                        .desired_width(ui.available_width()),
                );
                ui.add_space(8.0);
                let mut do_import = false;
                let mut do_paste = false;
                ui.horizontal(|ui| {
                    if ui
                        .add(Button::new(RichText::new("Import").strong().font(theme::display(13.0)).color(tokens.on_accent)).fill(tokens.accent).corner_radius(CornerRadius::same(10)))
                        .clicked()
                    {
                        do_import = true;
                    }
                    if ghost_button(ui, &tokens, "Import from clipboard").clicked() {
                        do_paste = true;
                    }
                    ui.label(
                        RichText::new("or press Ctrl+V anywhere")
                            .font(theme::mono(10.5))
                            .color(alpha(tokens.muted, 0.85)),
                    );
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("File:").font(theme::display(12.0)).color(tokens.muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.file_path)
                            .hint_text("/path/to/config.json or links.txt")
                            .desired_width(420.0),
                    );
                    if ghost_button(ui, &tokens, "Import file").clicked() {
                        let path = self.file_path.trim().to_string();
                        if path.is_empty() {
                            self.say("Type a file path first.", false);
                        } else {
                            self.import_file(std::path::Path::new(&path));
                        }
                    }
                });
                if do_import {
                    let text = self.import_text.clone();
                    self.import_and_store(&text);
                }
                if do_paste {
                    self.paste_from_clipboard();
                }
            });

        ui.add_space(14.0);
        // Search + test row.
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("Search profiles…")
                    .desired_width(300.0),
            );
            let testing = self.ping_in_flight > 0;
            if ghost_button(
                ui,
                &tokens,
                if testing {
                    "Testing…"
                } else {
                    "Test endpoints (TCP)"
                },
            )
            .clicked()
            {
                self.test_pings();
            }
            ui.label(
                RichText::new(format!(
                    "{} stored · {} listed",
                    self.configs.len(),
                    self.visible_profiles().len()
                ))
                .font(theme::mono(11.0))
                .color(tokens.muted),
            );
        });
        ui.add_space(10.0);

        let visible = self.visible_profiles();
        if self.configs.is_empty() {
            // Empty state with a quiet orb.
            egui::Frame::new()
                .fill(tokens.surface)
                .stroke(Stroke::new(1.0, alpha(tokens.border, 0.8)))
                .corner_radius(CornerRadius::same(18))
                .inner_margin(Margin::same(24))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::new(150.0, 120.0), Sense::hover());
                        orb::draw_orb(
                            ui.painter(),
                            Rect::from_center_size(rect.center(), Vec2::new(96.0, 96.0)),
                            &tokens,
                            OrbState::Idle,
                            self.clock,
                            0.0,
                            self.settings.animations,
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("No profiles yet")
                                .strong()
                                .font(theme::display(17.0))
                                .color(tokens.text),
                        );
                        ui.add_space(4.0);
                        for line in [
                            "1  Copy a config link from your provider (or a subscription URL).",
                            "2  Paste it above — or anywhere with Ctrl+V.",
                            "3  Press Connect on Home. That's the whole setup.",
                        ] {
                            ui.label(
                                RichText::new(line)
                                    .font(theme::display(12.5))
                                    .color(tokens.muted),
                            );
                        }
                    });
                });
            return;
        }
        if visible.is_empty() {
            ui.label(
                RichText::new("No profiles match that search.")
                    .font(theme::display(13.0))
                    .color(tokens.muted),
            );
            return;
        }

        let arabic = visible.iter().any(|p| format::has_arabic(&p.remark));
        if arabic {
            ui.label(
                RichText::new("Note: names in Arabic script are drawn unshaped in this window (no bidi shaper yet) — they still connect normally.")
                    .font(theme::mono(10.5))
                    .color(alpha(tokens.warn, 0.9)),
            );
            ui.add_space(6.0);
        }

        let mut connect_id: Option<i64> = None;
        let mut copy_id: Option<i64> = None;
        let mut delete_id: Option<i64> = None;
        let mut select_id: Option<i64> = None;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for p in &visible {
                    let tokens = self.tokens;
                    let is_selected = self.selected_id == Some(p.id);
                    let is_active = p.is_active;
                    let confirming = self.delete_confirm == Some(p.id);
                    let mut frame = egui::Frame::new()
                        .fill(if is_selected {
                            mix(tokens.surface, tokens.surface_hi, 0.55)
                        } else {
                            tokens.surface
                        })
                        .stroke(Stroke::new(
                            1.0,
                            if is_selected {
                                alpha(tokens.accent, 0.55)
                            } else {
                                tokens.border
                            },
                        ))
                        .corner_radius(CornerRadius::same(14))
                        .inner_margin(Margin::same(12));
                    if is_active {
                        // The DB-active profile, not a live tunnel: accent,
                        // never the `ok` green reserved for measured states.
                        frame = frame.stroke(Stroke::new(1.0, alpha(tokens.accent, 0.65)));
                    }
                    frame.show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            // Protocol chip.
                            let chip_color = format::protocol_color(&tokens, &p.protocol);
                            let (chip, hit) =
                                ui.allocate_exact_size(Vec2::new(64.0, 26.0), Sense::click());
                            ui.painter().rect_filled(
                                chip,
                                CornerRadius::same(13),
                                alpha(chip_color, 0.18),
                            );
                            ui.painter().rect_stroke(
                                chip,
                                CornerRadius::same(13),
                                Stroke::new(1.0, alpha(chip_color, 0.7)),
                                StrokeKind::Inside,
                            );
                            ui.painter().text(
                                chip.center(),
                                Align2::CENTER_CENTER,
                                p.protocol.to_uppercase(),
                                theme::mono(10.0),
                                chip_color,
                            );
                            if hit.clicked() {
                                select_id = Some(p.id);
                            }
                            ui.add_space(6.0);
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format::truncate(
                                            &format::display_name(&p.remark),
                                            52,
                                        ))
                                        .font(theme::display(14.0))
                                        .color(tokens.text),
                                    );
                                    if is_active {
                                        ui.label(
                                            RichText::new("● ACTIVE PROFILE")
                                                .font(theme::mono(10.0))
                                                .color(tokens.accent_bright),
                                        );
                                    }
                                });
                                let transport =
                                    zeronet_tui::sharelink::transport_label(&p.raw_content)
                                        .unwrap_or_else(|| "—".into());
                                ui.label(
                                    RichText::new(format!(
                                        "{}:{} · {}",
                                        p.address, p.port, transport
                                    ))
                                    .font(theme::mono(10.5))
                                    .color(tokens.muted),
                                );
                            });
                            // Right side: ping + actions.
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let ping_text = format::latency(p.ping_ms);
                                let ping_color = format::latency_color(&tokens, p.ping_ms);
                                ui.label(
                                    RichText::new(ping_text)
                                        .font(theme::mono(12.0))
                                        .color(ping_color),
                                );
                                ui.add_space(8.0);
                                if confirming {
                                    if ui
                                        .add(
                                            Button::new(
                                                RichText::new("Delete?")
                                                    .strong()
                                                    .font(theme::display(12.0))
                                                    .color(Color32::WHITE),
                                            )
                                            .fill(tokens.err)
                                            .corner_radius(CornerRadius::same(9)),
                                        )
                                        .clicked()
                                    {
                                        delete_id = Some(p.id);
                                    }
                                    if ghost_button(ui, &tokens, "Keep").clicked() {
                                        self.delete_confirm = None;
                                    }
                                } else {
                                    if ui
                                        .add(
                                            Button::new(
                                                RichText::new("Delete")
                                                    .font(theme::display(12.0))
                                                    .color(tokens.err),
                                            )
                                            .fill(Color32::TRANSPARENT)
                                            .stroke(Stroke::new(1.0, alpha(tokens.err, 0.5)))
                                            .corner_radius(CornerRadius::same(9)),
                                        )
                                        .clicked()
                                    {
                                        self.delete_confirm = Some(p.id);
                                    }
                                    if ghost_button(ui, &tokens, "Copy link").clicked() {
                                        copy_id = Some(p.id);
                                    }
                                    let label = if is_active && self.is_live() {
                                        "Disconnect"
                                    } else if is_active {
                                        "Connect"
                                    } else {
                                        "Use"
                                    };
                                    // Only the live action (Connect the
                                    // active profile / Disconnect) is solid.
                                    // "Use" just picks a profile, so it stays
                                    // a quiet ghost — one solid button per row
                                    // of competing gold buttons was noise.
                                    let (fill, fg, stroke) = if label == "Disconnect" {
                                        (tokens.err, Color32::WHITE, Stroke::NONE)
                                    } else if label == "Connect" {
                                        (tokens.accent, tokens.on_accent, Stroke::NONE)
                                    } else {
                                        (
                                            tokens.surface_hi,
                                            tokens.text,
                                            Stroke::new(1.0, tokens.border),
                                        )
                                    };
                                    if ui
                                        .add(
                                            Button::new(
                                                RichText::new(label)
                                                    .strong()
                                                    .font(theme::display(12.5))
                                                    .color(fg),
                                            )
                                            .fill(fill)
                                            .stroke(stroke)
                                            .corner_radius(CornerRadius::same(9)),
                                        )
                                        .clicked()
                                    {
                                        if is_active && self.is_live() {
                                            // Handled below via connect_id = -2 sentinel.
                                            connect_id = Some(-2);
                                        } else {
                                            connect_id = Some(p.id);
                                        }
                                    }
                                }
                            });
                        });
                    });
                    ui.add_space(8.0);
                }
            });

        if let Some(id) = select_id {
            self.selected_id = Some(id);
        }
        if let Some(id) = copy_id {
            self.copy_share(ctx, id);
        }
        if let Some(id) = delete_id {
            self.delete_profile(id);
        }
        if let Some(id) = connect_id {
            if id == -2 {
                self.disconnect();
            } else if self.profile(id).is_some_and(|p| p.is_active) && !self.is_live() {
                self.selected_id = Some(id);
                self.connect_selected();
            } else {
                self.selected_id = Some(id);
                self.activate(id);
                if !self.is_live() {
                    self.connect_selected();
                }
            }
        }
    }

    fn visible_profiles(&self) -> Vec<ConfigRecord> {
        let q = self.search.trim().to_lowercase();
        if q.is_empty() {
            return self.configs.clone();
        }
        self.configs
            .iter()
            .filter(|p| {
                p.remark.to_lowercase().contains(&q)
                    || p.protocol.to_lowercase().contains(&q)
                    || p.address.to_lowercase().contains(&q)
            })
            .cloned()
            .collect()
    }

    fn activity(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        ui.label(
            RichText::new("Activity")
                .strong()
                .font(theme::display(24.0))
                .color(tokens.text),
        );
        ui.label(
            RichText::new("What this window measured this session, in its own words.")
                .font(theme::display(12.5))
                .color(tokens.muted),
        );
        ui.add_space(14.0);

        let avail = ui.available_width();
        let wide = avail >= 900.0;
        let mut run_diag = false;
        let mut export = false;
        let mut exit_check = false;
        let mut clear_log = false;

        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
            ui.set_width(if wide { avail - 380.0 } else { avail });
            // Diagnostics card.
            egui::Frame::new()
                .fill(tokens.surface)
                .stroke(Stroke::new(1.0, tokens.border))
                .corner_radius(CornerRadius::same(18))
                .inner_margin(Margin::same(18))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("LOCAL CHECKS").font(theme::label()).color(tokens.muted));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.add(Button::new(RichText::new("Run checks").strong().font(theme::display(12.5)).color(tokens.on_accent)).fill(tokens.accent).corner_radius(CornerRadius::same(9))).clicked() {
                                run_diag = true;
                            }
                        });
                    });
                    ui.add_space(10.0);
                    match &self.diagnostics {
                        None => {
                            ui.label(
                                RichText::new("Not run yet. These checks bind test ports on loopback and parse the selected profile — they dial nothing out.")
                                    .font(theme::display(12.5))
                                    .color(tokens.muted),
                            );
                        }
                        Some(report) => {
                            for check in &report.checks {
                                let color = match check.status {
                                    DiagStatus::Pass => tokens.ok,
                                    DiagStatus::Warn => tokens.warn,
                                    DiagStatus::Fail => tokens.err,
                                    DiagStatus::Unrun => tokens.muted,
                                };
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(check.status.glyph().to_string()).strong().font(theme::display(14.0)).color(color));
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new(check.detail.clone()).font(theme::display(12.5)).color(tokens.text));
                                        if check.status != DiagStatus::Pass {
                                            ui.label(RichText::new(check.fix.clone()).font(theme::mono(10.5)).color(alpha(tokens.muted, 0.9)));
                                        }
                                    });
                                });
                                ui.add_space(6.0);
                            }
                        }
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ghost_button(ui, &tokens, "Export diagnostics JSON").clicked() {
                            export = true;
                        }
                        ui.label(RichText::new("writes zeronet-diagnostics.json here").font(theme::mono(10.0)).color(alpha(tokens.muted, 0.8)));
                    });

                    ui.add_space(16.0);
                    ui.label(RichText::new("EXIT ADDRESS").font(theme::label()).color(tokens.muted));
                    ui.add_space(6.0);
                    match &self.exit_result {
                        Some(text) => {
                            ui.label(RichText::new(text.clone()).font(theme::mono(11.5)).color(tokens.text));
                        }
                        None => {
                            ui.label(RichText::new("Not checked. This asks one endpoint, through the tunnel, what address it saw — only when you press the button.").font(theme::display(12.5)).color(tokens.muted));
                        }
                    }
                    ui.add_space(8.0);
                    if ui.add(Button::new(RichText::new(if self.exit_in_flight { "Asking…" } else { "Check exit address" }).font(theme::display(12.5)).color(tokens.text)).fill(tokens.surface_hi).corner_radius(CornerRadius::same(9))).clicked() {
                        exit_check = true;
                    }
                });
            });

            if wide {
                ui.add_space(16.0);
                ui.vertical(|ui| {
                    ui.set_width(364.0);
                    self.event_log(ui, &mut clear_log);
                });
            }
        });
        if !wide {
            ui.add_space(14.0);
            self.event_log(ui, &mut clear_log);
        }

        if clear_log {
            self.logs.clear();
        }
        if run_diag {
            // run_diagnostics switches to Activity (already here) — call the
            // inner part by re-invoking through the helper below.
            self.diagnostics = {
                let options = self.engine_options();
                let parse =
                    |raw: &str| validate_profile(raw, &options).map(|_| "profile".to_string());
                let raw = self.selected().map(|p| p.raw_content.clone());
                let inputs = Inputs {
                    socks_port: self.settings.socks_port,
                    http_port: self.settings.http_port,
                    mtu: self.settings.tun_mtu,
                    profile: raw.as_deref(),
                    parse: &parse,
                    dns: None,
                    dns_name: "cloudflare.com",
                    clock_skew_ms: None,
                    clock_error: None,
                };
                Some(Report::run(&inputs, Instant::now()))
            };
            self.say("Local checks finished.", true);
        }
        if export {
            self.export_bundle();
        }
        if exit_check {
            self.run_exit_check();
        }
    }

    fn event_log(&mut self, ui: &mut egui::Ui, clear: &mut bool) {
        let tokens = self.tokens;
        egui::Frame::new()
            .fill(tokens.surface)
            .stroke(Stroke::new(1.0, tokens.border))
            .corner_radius(CornerRadius::same(18))
            .inner_margin(Margin::same(18))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("EVENT LOG").font(theme::label()).color(tokens.muted));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ghost_button(ui, &tokens, "Clear").clicked() {
                            *clear = true;
                        }
                    });
                });
                ui.add_space(8.0);
                // The log fills the height the page has left, so the
                // Activity screen has no dead bottom half. Entries wrap in
                // full — never truncated mid-word with an ellipsis.
                // `max_height` alone shrinks to content, so a spacer below
                // the entries (sized from the frame's available height)
                // is what actually stretches the card to the page bottom.
                let height = ui.available_height().clamp(170.0, 640.0);
                egui::ScrollArea::vertical()
                    .id_salt("event-log")
                    .max_height(height)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if self.logs.is_empty() {
                            ui.label(RichText::new("Nothing yet — connect, import, or run a check and it is written here.").font(theme::display(12.5)).color(tokens.muted));
                        }
                        for entry in &self.logs {
                            let color = match entry.kind {
                                LogKind::Good => tokens.ok,
                                LogKind::Error => tokens.err,
                                LogKind::Info => tokens.muted,
                            };
                            let secs = entry.at.elapsed().as_secs();
                            let when = if secs < 60 {
                                format!("{}s ago", secs.max(1))
                            } else {
                                format::clock(secs).trim_start_matches('0').to_string()
                            };
                            ui.horizontal_top(|ui| {
                                let (stamp, _) = ui.allocate_exact_size(
                                    Vec2::new(52.0, 14.0),
                                    Sense::hover(),
                                );
                                ui.painter().text(
                                    stamp.right_center(),
                                    Align2::RIGHT_CENTER,
                                    when,
                                    theme::mono(10.0),
                                    alpha(color, 0.85),
                                );
                                ui.add_space(8.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(entry.text.clone())
                                            .font(theme::mono(11.0))
                                            .color(tokens.text),
                                    )
                                    .wrap_mode(egui::TextWrapMode::Wrap),
                                );
                            });
                            ui.add_space(4.0);
                        }
                        // ~70px accounts for frame padding + header row;
                        // ~36px per entry. Approximate is fine here: the
                        // card border, not the exact pixel, is the point.
                        let used = 70.0 + self.logs.len() as f32 * 36.0;
                        ui.add_space((height - used).max(0.0));
                    });
            });
    }

    pub(crate) fn settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let tokens = self.tokens;
        let mut theme_pick: Option<String> = None;
        let mut save = false;
        let mut persist_inplace = false;
        let mut changed = false;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.label(RichText::new("Settings").strong().font(theme::display(24.0)).color(tokens.text));
                ui.label(RichText::new("Saved to the same database the terminal app uses — change it here, it changes there.").font(theme::display(12.5)).color(tokens.muted));
                ui.add_space(14.0);

                // Live UI & Globe style selector.
                settings_card(ui, &tokens, "INTERFACE & STYLE", |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Layout style:").font(theme::display(13.0)).color(tokens.text));
                        for (key, title) in [("zeronet", "ZeroNet (Consumer VPN)"), ("v2rayn", "v2rayN (Power Table)")] {
                            let active = self.settings.ui_style == key;
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(title)
                                            .font(theme::display(12.0))
                                            .color(if active { tokens.on_accent } else { tokens.text }),
                                    )
                                    .fill(if active { tokens.accent } else { tokens.surface_hi })
                                    .stroke(Stroke::new(1.0, if active { tokens.accent } else { tokens.border }))
                                    .corner_radius(CornerRadius::same(9)),
                                )
                                .clicked()
                            {
                                self.set_ui_style(key);
                            }
                        }
                        ui.add_space(14.0);
                        ui.label(RichText::new("Connect button:").font(theme::display(13.0)).color(tokens.text));
                        for (gstyle, label) in GlobeStyle::ALL {
                            let active = GlobeStyle::from_key(&self.settings.globe_style) == gstyle;
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(label)
                                            .font(theme::display(12.0))
                                            .color(if active { tokens.on_accent } else { tokens.text }),
                                    )
                                    .fill(if active { tokens.accent } else { tokens.surface_hi })
                                    .stroke(Stroke::new(1.0, if active { tokens.accent } else { tokens.border }))
                                    .corner_radius(CornerRadius::same(9)),
                                )
                                .clicked()
                            {
                                self.set_globe_style(gstyle.as_key());
                            }
                        }
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Ctrl+Shift+U switches between ZeroNet and v2rayN live without disconnecting.")
                            .font(theme::mono(10.0))
                            .color(tokens.muted),
                    );
                });
                ui.add_space(14.0);

                let column_width = (ui.available_width() - 14.0) * 0.5;
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(column_width);
                        settings_card(ui, &tokens, "CONNECTION", |ui| {
                            port_row(ui, &tokens, "SOCKS port", &mut self.socks_text, "local proxy, e.g. browsers");
                            port_row(ui, &tokens, "HTTP port", &mut self.http_text, "for apps with an HTTP proxy field");
                            port_row(ui, &tokens, "TUN MTU", &mut self.mtu_text, "1500 is the usual Ethernet value");
                            ui.add_space(6.0);
                            changed |= switch_row(ui, &tokens, "TUN mode", &mut self.settings.tun_enabled, "Route the whole device, not just proxy-aware apps. Needs administrator rights; without them the engine runs in proxy mode and says so.");
                            changed |= switch_row(ui, &tokens, "Allow LAN devices", &mut self.settings.allow_lan, "Bind the proxy to every interface. Anyone on your network could use it unless a password is set — one is generated and kept for you.");
                            changed |= switch_row(ui, &tokens, "UDP over SOCKS", &mut self.settings.udp_enabled, "Games and voice calls need UDP associate.");
                            changed |= switch_row(ui, &tokens, "IPv6", &mut self.settings.ipv6_enabled, "Carry IPv6 through the tunnel when the network offers it.");
                        });
                    });

                    ui.add_space(14.0);
                    ui.vertical(|ui| {
                        ui.set_width(column_width);
                        settings_card(ui, &tokens, "BEHAVIOUR", |ui| {
                            changed |= switch_row(ui, &tokens, "Connect on open", &mut self.settings.auto_connect, "Start the active profile as soon as the window opens.");
                            let mut anims = self.settings.animations;
                            if switch_row(ui, &tokens, "Animations", &mut anims, "Orb motion and page transitions. Off freezes them; states still change colour.") {
                                persist_inplace = true;
                            }
                            self.settings.animations = anims;
                            changed |= switch_row(ui, &tokens, "Allow insecure certificates", &mut self.settings.allow_insecure, "Reaches more servers (self-signed, expired, wrong name) — and lets anyone on the path pose as them. Off unless you turn it on.");
                        });

                        ui.add_space(14.0);
                        settings_card(ui, &tokens, "ADVANCED ENGINE", |ui| {
                            changed |= switch_row(ui, &tokens, "Sniffing", &mut self.settings.sniffing_enabled, "Look at the first bytes of a connection to route by domain name.");
                            changed |= switch_row(ui, &tokens, "Mux", &mut self.settings.mux_enabled, "Multiplex streams over one connection where the server supports it.");
                            changed |= switch_row(ui, &tokens, "TLS fragmentation", &mut self.settings.fragment_enabled, "Split the ClientHello across packets — helps on networks that DPI-fingerprint its shape.");
                        });
                    });
                });

                ui.add_space(14.0);
                // Theme picker.
                settings_card(ui, &tokens, "THEME — SHARED WITH THE TERMINAL APP", |ui| {
                    // Four to a row at desktop widths (7 palettes = 4 + 3,
                    // no orphan), wide enough that a blurb never spills
                    // past its own card.
                    let card_w = ((ui.available_width() - 18.0) / 4.0).clamp(120.0, 210.0);
                    ui.horizontal_wrapped(|ui| {
                        for (key, name, blurb) in theme::PALETTES {
                            let t = Tokens::of(key);
                            let active = self.settings.theme == key;
                            let (rect, hit) = ui.allocate_exact_size(Vec2::new(card_w, 64.0), Sense::click());
                            let painter = ui.painter();
                            painter.rect_filled(
                                rect,
                                CornerRadius::same(12),
                                if active { mix(tokens.surface_hi, t.accent, 0.18) } else { tokens.surface_hi },
                            );
                            painter.rect_stroke(
                                rect,
                                CornerRadius::same(12),
                                Stroke::new(1.5, if active { tokens.accent } else { tokens.border }),
                                StrokeKind::Inside,
                            );
                            if hit.hovered() {
                                ctx.set_cursor_icon(CursorIcon::PointingHand);
                            }
                            painter.circle_filled(Pos2::new(rect.left() + 16.0, rect.top() + 18.0), 8.0, t.accent);
                            painter.circle_filled(Pos2::new(rect.left() + 34.0, rect.top() + 18.0), 8.0, t.bg);
                            painter.circle_stroke(Pos2::new(rect.left() + 34.0, rect.top() + 18.0), 8.0, Stroke::new(1.0, t.border));
                            painter.text(
                                Pos2::new(rect.left() + 10.0, rect.bottom() - 22.0),
                                Align2::LEFT_BOTTOM,
                                name,
                                theme::display(12.0),
                                tokens.text,
                            );
                            painter.text(
                                Pos2::new(rect.left() + 10.0, rect.bottom() - 8.0),
                                Align2::LEFT_BOTTOM,
                                blurb,
                                theme::mono(8.5),
                                tokens.muted,
                            );
                            if hit.clicked() {
                                theme_pick = Some(key.to_string());
                            }
                            ui.add_space(6.0);
                        }
                    });
                });

                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    if ui.add(Button::new(RichText::new("Save settings").strong().font(theme::display(14.0)).color(tokens.on_accent)).fill(tokens.accent).corner_radius(CornerRadius::same(12))).clicked() {
                        save = true;
                    }
                    ui.label(RichText::new("Switches and theme save immediately; ports apply on the next connect.").font(theme::mono(10.5)).color(alpha(tokens.muted, 0.85)));
                });
                ui.add_space(24.0);
                ui.label(
                    RichText::new(format!(
                        "ZeroNet v{} · engine Zray · database {}",
                        env!("CARGO_PKG_VERSION"),
                        self.db.path().display()
                    ))
                    .font(theme::mono(10.5))
                    .color(alpha(tokens.muted, 0.75)),
                );
            });

        if let Some(key) = theme_pick {
            self.persist_theme(ctx, &key);
        }
        if changed || persist_inplace {
            // Switches save at once (a toggle that waits for a Save button
            // on another card is a toggle that lies about being saved);
            // ports are the exception and use the button below.
            if self.settings.allow_lan && self.settings.lan_password.is_empty() {
                self.settings.lan_password = new_lan_credential().pass;
            }
            if let Err(e) = self.db.save_settings(&self.settings) {
                self.say(format!("Could not save that setting: {e}"), false);
            }
        }
        if save {
            self.save_settings(ctx);
        }
    }

    pub(crate) fn notice_bar(&mut self, ui: &mut egui::Ui) {
        let Some(notice) = self.notice.as_ref() else {
            return;
        };
        let tokens = self.tokens;
        let edge = if notice.good {
            tokens.accent
        } else {
            tokens.err
        };
        let age = notice.at.elapsed();
        let fade = if age > Duration::from_secs(8) {
            1.0 - (age.as_secs_f32() - 8.0)
        } else {
            1.0
        };
        if fade <= 0.0 {
            self.notice = None;
            return;
        }
        let mut dismiss = false;
        egui::Frame::new()
            .fill(alpha(tokens.surface, fade))
            .stroke(Stroke::new(1.0, alpha(edge, 0.65 * fade)))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::new(10.0, 10.0), Sense::hover());
                    ui.painter()
                        .circle_filled(rect.center(), 3.5, alpha(edge, fade));
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(notice.text.clone())
                                .font(theme::display(12.5))
                                .color(alpha(tokens.text, fade)),
                        )
                        .wrap_mode(egui::TextWrapMode::Wrap),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ghost_button(ui, &tokens, "Dismiss").clicked() {
                            dismiss = true;
                        }
                    });
                });
            });
        ui.add_space(12.0);
        if dismiss {
            self.notice = None;
        }
    }

    fn maybe_capture(&mut self, ctx: &egui::Context) {
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        if !capture.requested && self.started.elapsed().as_millis() >= capture.settle_ms {
            capture.requested = true;
            let path = capture.path.clone();
            ctx.request_screenshot(move |image| {
                // image: egui::ColorImage (rgba, unmultiplied)
                let w = image.size[0] as u32;
                let h = image.size[1] as u32;
                let img = image::RgbaImage::from_raw(
                    w,
                    h,
                    image
                        .pixels
                        .iter()
                        .flat_map(|c| [c.r(), c.g(), c.b(), c.a()])
                        .collect(),
                )
                .expect("screenshot buffer");
                match img.save(&path) {
                    Ok(()) => eprintln!("capture: wrote {} ({}x{})", path.display(), w, h),
                    Err(e) => eprintln!("capture: could not write {}: {e}", path.display()),
                }
                std::process::exit(0);
            });
        }
        ctx.request_repaint_after(Duration::from_millis(16));
    }
    /// Render one frame of the desktop UI (called by both `eframe::App::ui`
    /// and headless E2E tests).
    pub fn render_ui(&mut self, root: &mut egui::Ui, ctx: &egui::Context) {
        self.step_anims(ctx);
        self.poll();

        if !self.shutting_down && ctx.input(|i| i.viewport().close_requested()) {
            self.shutting_down = true;
            let daemon = self.daemon.clone();
            // Bounded inside `shutdown`; run it without freezing the last
            // frame for long by doing it synchronously — it waits at most
            // a few seconds for the engine to release its ports.
            self.runtime.block_on(daemon.shutdown());
        }

        let wants_text = ctx.egui_wants_keyboard_input();
        let ctrl_shift = egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT);
        if ctx.input_mut(|i| i.consume_key(ctrl_shift, egui::Key::U)) {
            self.toggle_ui_style();
        }
        if !wants_text && self.settings.ui_style == "zeronet" {
            if ctx.input(|i| i.key_pressed(egui::Key::Space)) {
                self.toggle();
            }
            for (idx, (tab, _)) in Tab::ALL.iter().enumerate() {
                let key = match idx {
                    0 => egui::Key::Num1,
                    1 => egui::Key::Num2,
                    2 => egui::Key::Num3,
                    3 => egui::Key::Num4,
                    _ => egui::Key::Num5,
                };
                if ctx.input(|i| i.key_pressed(key)) {
                    self.goto(*tab);
                }
            }
            if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::V)) {
                self.paste_from_clipboard();
            }
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.notice = None;
                self.delete_confirm = None;
            }
        }

        if self.settings.ui_style == "v2rayn" {
            v2rayn::draw_v2rayn(self, root, ctx);
        } else {
            self.sidebar(root, ctx);

            let is_home = self.tab == Tab::Home;
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(self.tokens.bg)
                        .inner_margin(if is_home {
                            Margin::ZERO
                        } else {
                            Margin::symmetric(20, 16)
                        }),
                )
                .show(root, |ui| {
                    if is_home {
                        if self.notice.is_some() {
                            egui::Frame::new()
                                .inner_margin(Margin::symmetric(16, 8))
                                .show(ui, |ui| self.notice_bar(ui));
                        }
                        self.home(ui, ctx);
                    } else {
                        self.notice_bar(ui);
                        let rise = if self.settings.animations {
                            (1.0 - self.page_in) * 14.0
                        } else {
                            0.0
                        };
                        if rise > 0.1 {
                            ui.add_space(rise);
                        }
                        match self.tab {
                            Tab::Home => self.home(ui, ctx),
                            Tab::Engines => {
                                crate::engines_view::draw_engines(
                                    ui,
                                    self.tokens,
                                    &mut self.engines,
                                );
                            }
                            Tab::Profiles => self.profiles(ui, ctx),
                            Tab::Activity => {
                                egui::ScrollArea::vertical()
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| self.activity(ui));
                            }
                            Tab::Settings => self.settings(ui, ctx),
                        }
                    }
                });
        }

        self.maybe_capture(ctx);

        // Battery-friendly adaptive repaint cadence: 60fps only while focused and
        // actively animating the globe/orb or transitioning pages; slow cadence
        // when idle or unfocused.
        let focused = ctx.input(|i| i.focused);
        let animating_home = self.settings.ui_style == "zeronet" && self.tab == Tab::Home;
        let interval = if !focused {
            500
        } else if !self.settings.animations {
            250
        } else if self.stats.status == ConnectionStatus::Connecting
            || (self.is_live() && animating_home)
            || self.tab_since.elapsed() < Duration::from_millis(400)
        {
            16
        } else {
            250
        };
        ctx.request_repaint_after(Duration::from_millis(interval));
    }
}

impl eframe::App for App {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = root.ctx().clone();
        self.render_ui(root, &ctx);
    }
}

// ------------------------------------------------------------ widgets -----

#[allow(clippy::too_many_arguments)]
fn icon_pill_btn(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    tokens: &Tokens,
    width: f32,
    height: f32,
    glyph: ShieldGlyph,
    label: &str,
    busy: bool,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    if resp.hovered() {
        ctx.set_cursor_icon(CursorIcon::PointingHand);
    }
    let fill = if busy {
        alpha(tokens.accent, 0.16)
    } else if resp.hovered() {
        tokens.surface_hi
    } else {
        tokens.surface
    };
    let border = if busy || resp.hovered() {
        alpha(tokens.accent, 0.55)
    } else {
        tokens.border
    };
    let fg = if busy { tokens.accent_bright } else { tokens.text };
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(10), fill);
    p.rect_stroke(rect, CornerRadius::same(10), Stroke::new(1.0, border), StrokeKind::Inside);
    flags::draw_shield_glyph(
        p,
        Pos2::new(rect.left() + 18.0, rect.center().y),
        14.0,
        glyph,
        if busy || resp.hovered() { tokens.accent_bright } else { tokens.muted },
    );
    p.text(
        Pos2::new(rect.left() + 33.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        theme::display(12.0),
        fg,
    );
    resp
}

fn shield_tile(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    tokens: &Tokens,
    width: f32,
    glyph: ShieldGlyph,
    label: &str,
    active: bool,
) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 44.0), Sense::click());
    if resp.hovered() {
        ctx.set_cursor_icon(CursorIcon::PointingHand);
    }
    let fill = if active {
        alpha(tokens.ok, if resp.hovered() { 0.18 } else { 0.12 })
    } else if resp.hovered() {
        tokens.surface_hi
    } else {
        tokens.surface
    };
    let border = if active {
        alpha(tokens.ok, 0.55)
    } else {
        tokens.border
    };
    let icon_c = if active { tokens.ok } else { tokens.muted };
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(11), fill);
    p.rect_stroke(rect, CornerRadius::same(11), Stroke::new(1.0, border), StrokeKind::Inside);
    flags::draw_shield_glyph(
        p,
        Pos2::new(rect.left() + 19.0, rect.center().y),
        16.0,
        glyph,
        icon_c,
    );
    p.text(
        Pos2::new(rect.left() + 36.0, rect.center().y - 5.5),
        Align2::LEFT_CENTER,
        label,
        theme::display(11.5),
        if active { tokens.text } else { mix(tokens.text, tokens.muted, 0.28) },
    );
    p.text(
        Pos2::new(rect.left() + 36.0, rect.center().y + 8.0),
        Align2::LEFT_CENTER,
        if active { "ENABLED" } else { "OFF" },
        theme::mono(8.5),
        if active { tokens.ok } else { alpha(tokens.muted, 0.72) },
    );
    resp.clicked()
}

fn draw_standby_waveform(
    painter: &egui::Painter,
    rect: Rect,
    tokens: &Tokens,
    socks_port: u16,
    http_port: u16,
    clock: f32,
) {
    // Subtle oscilloscope grid.
    for k in 1..=3 {
        let y = rect.top() + rect.height() * (k as f32 / 4.0);
        painter.line_segment(
            [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
            Stroke::new(0.8, alpha(tokens.border, 0.35)),
        );
    }
    // Calm standby telemetry line.
    let steps = 40;
    let base_y = rect.bottom() - rect.height() * 0.28;
    let pts: Vec<Pos2> = (0..=steps)
        .map(|i| {
            let f = i as f32 / steps as f32;
            let wave = (f * 9.0 + clock * 1.4).sin() * 2.2 + (f * 21.0 - clock * 0.9).cos() * 1.1;
            Pos2::new(rect.left() + f * rect.width(), base_y + wave)
        })
        .collect();
    painter.add(egui::Shape::line(
        pts,
        Stroke::new(1.3, alpha(tokens.accent_bright, 0.42)),
    ));
    painter.text(
        Pos2::new(rect.left() + 2.0, rect.top() + 8.0),
        Align2::LEFT_CENTER,
        "LIVE TELEMETRY · STANDBY",
        theme::mono(8.5),
        alpha(tokens.muted, 0.85),
    );
    painter.text(
        Pos2::new(rect.right() - 2.0, rect.top() + 8.0),
        Align2::RIGHT_CENTER,
        format!("SOCKS :{socks_port} · HTTP :{http_port}"),
        theme::mono(8.5),
        alpha(tokens.muted, 0.78),
    );
}

fn ghost_button(ui: &mut egui::Ui, tokens: &Tokens, text: &str) -> egui::Response {
    ui.add(
        Button::new(
            RichText::new(text)
                .font(theme::display(12.5))
                .color(tokens.text),
        )
        .fill(tokens.surface_hi)
        .stroke(Stroke::new(1.0, tokens.border))
        .corner_radius(CornerRadius::same(10)),
    )
}

fn settings_card(ui: &mut egui::Ui, tokens: &Tokens, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(tokens.surface)
        .stroke(Stroke::new(1.0, tokens.border))
        .corner_radius(CornerRadius::same(18))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(title)
                    .font(theme::label())
                    .color(tokens.muted),
            );
            ui.add_space(10.0);
            add(ui);
        });
    ui.add_space(2.0);
}

fn port_row(ui: &mut egui::Ui, tokens: &Tokens, label: &str, value: &mut String, hint: &str) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(label)
                .font(theme::display(13.0))
                .color(tokens.text),
        );
        ui.add_space(8.0);
        ui.add(
            egui::TextEdit::singleline(value)
                .desired_width(90.0)
                .font(theme::mono(12.5)),
        );
        ui.label(
            RichText::new(hint)
                .font(theme::mono(10.0))
                .color(alpha(tokens.muted, 0.85)),
        );
    });
    ui.add_space(8.0);
}

/// A labelled switch. Returns true when the value changed this frame.
fn switch_row(
    ui: &mut egui::Ui,
    tokens: &Tokens,
    label: &str,
    value: &mut bool,
    desc: &str,
) -> bool {
    let mut changed = false;
    ui.horizontal_top(|ui| {
        let (rect, hit) = ui.allocate_exact_size(Vec2::new(46.0, 26.0), Sense::click());
        if hit.clicked() {
            *value = !*value;
            changed = true;
        }
        if hit.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        let ease = ui
            .ctx()
            .animate_bool_with_time(ui.scope_id().with(label), *value, 0.18);
        let bg = if *value {
            mix(tokens.surface_hi, tokens.accent, ease)
        } else {
            tokens.surface_hi
        };
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(13), bg);
        painter.rect_stroke(
            rect,
            CornerRadius::same(13),
            Stroke::new(
                1.0,
                if *value {
                    alpha(tokens.accent_bright, 0.7)
                } else {
                    tokens.border
                },
            ),
            StrokeKind::Inside,
        );
        let knob_x = rect.left() + 13.0 + ease * 20.0;
        painter.circle_filled(
            Pos2::new(knob_x, rect.center().y),
            9.5,
            if *value {
                tokens.on_accent
            } else {
                tokens.muted
            },
        );
        ui.add_space(10.0);
        ui.vertical(|ui| {
            ui.label(
                RichText::new(label)
                    .font(theme::display(13.0))
                    .color(tokens.text),
            );
            ui.label(
                RichText::new(desc)
                    .font(theme::display(11.5))
                    .color(tokens.muted),
            );
        });
    });
    ui.add_space(10.0);
    changed
}

fn nav_glyph(painter: &egui::Painter, tab: Tab, center: Pos2, color: Color32) {
    let s = 8.0;
    let stroke = Stroke::new(1.7, color);
    match tab {
        Tab::Home => {
            // House: roof chevron + walls + door.
            let roof_l = Pos2::new(center.x - s, center.y - 1.0);
            let roof_t = Pos2::new(center.x, center.y - s);
            let roof_r = Pos2::new(center.x + s, center.y - 1.0);
            painter.line_segment([roof_l, roof_t], stroke);
            painter.line_segment([roof_t, roof_r], stroke);
            let bl = Pos2::new(center.x - s + 2.0, center.y - 0.5);
            let tl = Pos2::new(center.x - s + 2.0, center.y + s - 1.0);
            let tr = Pos2::new(center.x + s - 2.0, center.y + s - 1.0);
            let br = Pos2::new(center.x + s - 2.0, center.y - 0.5);
            painter.line_segment([bl, tl], stroke);
            painter.line_segment([tl, tr], stroke);
            painter.line_segment([tr, br], stroke);
        }
        Tab::Engines => {
            // Grid of 4 engine tiles.
            for (dx, dy) in [(-4.2f32, -4.2f32), (4.2, -4.2), (-4.2, 4.2), (4.2, 4.2)] {
                let rect = Rect::from_center_size(
                    Pos2::new(center.x + dx, center.y + dy),
                    Vec2::new(6.2, 6.2),
                );
                painter.rect_stroke(rect, CornerRadius::same(1), stroke, StrokeKind::Inside);
            }
        }
        Tab::Profiles => {
            // Two stacked servers with status dots.
            for row in [-4.5f32, 3.5] {
                let rect = Rect::from_center_size(
                    Pos2::new(center.x, center.y + row),
                    Vec2::new(17.0, 6.5),
                );
                painter.rect_stroke(rect, CornerRadius::same(2), stroke, StrokeKind::Inside);
                painter.circle_filled(Pos2::new(rect.left() + 4.0, rect.center().y), 1.4, color);
            }
        }
        Tab::Activity => {
            // Pulse / heartbeat line.
            let pts = [
                Pos2::new(center.x - s - 1.0, center.y),
                Pos2::new(center.x - 3.0, center.y),
                Pos2::new(center.x - 1.0, center.y - s),
                Pos2::new(center.x + 2.0, center.y + s - 1.0),
                Pos2::new(center.x + 4.0, center.y),
                Pos2::new(center.x + s + 1.0, center.y),
            ];
            for w in pts.windows(2) {
                painter.line_segment([w[0], w[1]], stroke);
            }
        }
        Tab::Settings => {
            // Sliders.
            for (i, y) in [-5.0f32, 0.0, 5.0].iter().enumerate() {
                let yy = center.y + y;
                painter.line_segment(
                    [Pos2::new(center.x - s, yy), Pos2::new(center.x + s, yy)],
                    stroke,
                );
                let knob_x = center.x + [-3.0, 3.5, -1.0][i];
                painter.circle_filled(Pos2::new(knob_x, yy), 2.6, color);
            }
        }
    }
}

fn load_brand(cc: &eframe::CreationContext<'_>) -> Option<egui::TextureHandle> {
    const ICON: &[u8] = include_bytes!("../../../packaging/icons/zeronet.png");
    let img = image::load_from_memory(ICON).ok()?.to_rgba8();
    let (w, h) = (img.width() as usize, img.height() as usize);
    let mut rgba = img.into_raw();
    for px in rgba.as_chunks_mut::<4>().0 {
        let mv = px[0].max(px[1]).max(px[2]);
        if mv < 22 {
            px[3] = (mv as u16 * 12).min(255) as u8;
        }
    }
    let image = egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba);
    Some(
        cc.egui_ctx
            .load_texture("zeronet-brand", image, egui::TextureOptions::LINEAR),
    )
}

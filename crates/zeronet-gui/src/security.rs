//! First-launch onboarding, the idle lock, and the security settings (v2).
//!
//! Desktop-only promises, stated the way the code behaves:
//! * onboarding says carrying means listener-accepted plus counters moved -
//!   this window does not verify a handshake, and no longer claims to;
//! * the idle lock is a screen lock behind an Argon2id PIN hash; it does not
//!   encrypt anything on disk, and says so on the lock card;
//! * kill switch and split tunnelling are stored preferences. The engine
//!   applies them (or not); this window never draws them as applied.

use std::time::{Duration, Instant};

use eframe::egui::{self, Align, CornerRadius, Layout, RichText, Vec2};

use zero_vpn::split::SplitMode;

use crate::theme::{self, alpha};
use crate::widgets::{
    caption, ghost, heading, primary, primary_full, secondary, segmented, switch,
};
use crate::Gui;

const ONBOARD_WIDTH: f32 = 560.0;

/// Everything the lock needs to remember between frames.
pub struct LockUi {
    pub locked: bool,
    pub pin: String,
    pub error: Option<String>,
    pub last_activity: Instant,
    pub setup_pin: String,
    pub setup_confirm: String,
    pub setup_note: Option<(String, bool)>,
}

impl Default for LockUi {
    fn default() -> Self {
        Self {
            locked: false,
            pin: String::new(),
            error: None,
            last_activity: Instant::now(),
            setup_pin: String::new(),
            setup_confirm: String::new(),
            setup_note: None,
        }
    }
}

impl Gui {
    pub fn tick_lock(&mut self, ctx: &egui::Context) {
        let active = ctx.input(|i| i.pointer.any_down() || !i.events.is_empty());
        if active {
            self.lock.last_activity = Instant::now();
        }
        let minutes = self.settings.auto_lock_minutes;
        if !self.lock.locked
            && minutes > 0
            && !self.settings.lock_pin_hash.is_empty()
            && self.lock.last_activity.elapsed() >= Duration::from_secs(minutes as u64 * 60)
        {
            self.lock.locked = true;
            self.lock.pin.clear();
            self.lock.error = None;
        }
    }

    pub fn save_settings(&mut self) {
        if let Err(error) = self.db.save_settings(&self.settings) {
            self.notice(format!("Could not save settings: {error}"), false);
        }
    }

    fn begin_onboarding(&mut self) {
        self.settings.onboarding_done = true;
        self.onboarding = false;
        self.save_settings();
    }

    pub fn onboarding_card(&mut self, ctx: &egui::Context) {
        let tokens = self.tokens;
        let rect = ctx.content_rect();
        let step = self.onboarding_step;
        let profile = self
            .profile()
            .map(|record| record.remark.clone())
            .filter(|name| !name.trim().is_empty());
        let mut advance = false;
        let mut connect_now = false;
        let mut finish = false;
        egui::Area::new(egui::Id::unique("onboarding")).order(egui::Order::Foreground).fixed_pos(rect.min).show(ctx, |ui| {
            ui.set_min_size(rect.size());
            ui.painter().rect_filled(rect, CornerRadius::ZERO, tokens.bg);
            let width = ONBOARD_WIDTH.min(rect.width() - 80.0);
            ui.allocate_ui_with_layout(Vec2::new(rect.width(), rect.height()), Layout::top_down(Align::Center), |ui| {
                ui.add_space((rect.height() - 380.0).max(40.0) * 0.45);
                egui::Frame::new().fill(tokens.surface).stroke(tokens.frame()).corner_radius(CornerRadius::same(16)).inner_margin(egui::Margin::same(28)).show(ui, |ui| {
                    ui.set_width(width);
                    ui.horizontal(|ui| {
                        if let Some(brand) = &self.brand {
                            crate::widgets::icon_image(ui, brand.id(), 36.0);
                        } else {
                            let (mark, _) = ui.allocate_exact_size(Vec2::new(34.0, 34.0), egui::Sense::hover());
                            let painter = ui.painter();
                            painter.rect_filled(mark, CornerRadius::same(9), tokens.accent);
                            painter.text(mark.center(), egui::Align2::CENTER_CENTER, "Z", theme::display(17.0), tokens.on_accent);
                        }
                        ui.add_space(10.0);
                        ui.label(RichText::new("ZeroNet").strong().font(theme::display(19.0)).color(tokens.text));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            for dot in 0..2 {
                                let on = dot == step;
                                let (d, _) = ui.allocate_exact_size(Vec2::new(10.0, 10.0), egui::Sense::hover());
                                ui.painter().circle_filled(d.center(), 4.0, if on { tokens.accent } else { tokens.border });
                                ui.add_space(4.0);
                            }
                        });
                    });
                    ui.add_space(16.0);
                    if step == 0 {
                        heading(ui, &tokens, "A connection that tells the truth");
                        ui.add_space(12.0);
                        for (title, body) in [
                            ("Nothing is sent until you connect.", "The window opens offline. No request leaves this machine before you use it."),
                            ("Keys stay on this device.", "Profiles live in a local database. There is no telemetry and no analytics in this window."),
                            ("Carrying is measured, not a handshake claim.", "This window says carrying only after the local listener accepted a connection and the engine counters moved. It does not verify a handshake, and anything unchecked is labelled not checked."),
                        ] {
                            ui.label(RichText::new(title).font(theme::display(14.0)).color(tokens.text));
                            ui.add_space(3.0);
                            ui.add(egui::Label::new(RichText::new(body).font(theme::display(12.5)).color(tokens.muted)).wrap_mode(egui::TextWrapMode::Wrap));
                            ui.add_space(12.0);
                        }
                        if primary(ui, &tokens, "Continue").clicked() { advance = true; }
                    } else {
                        heading(ui, &tokens, "Where to start");
                        ui.add_space(12.0);
                        match &profile {
                            Some(name) => {
                                ui.add(egui::Label::new(RichText::new(format!("The active profile is {}. Connecting binds a local listener first; the diagram route is an illustration, never a location lookup.", crate::display_name(name))).font(theme::display(12.5)).color(tokens.muted)).wrap_mode(egui::TextWrapMode::Wrap));
                            }
                            None => {
                                ui.add(egui::Label::new(RichText::new("No profile is stored yet. Import one in the terminal app (Ctrl+V), then come back. This window reads the same database.").font(theme::display(12.5)).color(tokens.muted)).wrap_mode(egui::TextWrapMode::Wrap));
                            }
                        }
                        ui.add_space(16.0);
                        ui.horizontal(|ui| {
                            if profile.is_some() && primary(ui, &tokens, "Connect now").clicked() { connect_now = true; }
                            ui.add_space(8.0);
                            if secondary(ui, &tokens, "Open the window").clicked() { finish = true; }
                        });
                    }
                    ui.add_space(14.0);
                    ui.label(RichText::new("no telemetry / loopback only / keys are masked here").font(theme::mono(10.0)).color(alpha(tokens.muted, 0.85)));
                });
            });
        });
        if advance {
            self.onboarding_step = 1;
        }
        if finish || connect_now {
            self.begin_onboarding();
            if connect_now {
                self.connect();
            }
        }
    }

    pub fn lock_card(&mut self, ctx: &egui::Context) {
        let tokens = self.tokens;
        let rect = ctx.content_rect();
        let mut unlock = false;
        let mut quit = false;
        egui::Area::new(egui::Id::unique("lock")).order(egui::Order::Foreground).fixed_pos(rect.min).show(ctx, |ui| {
            ui.set_min_size(rect.size());
            ui.painter().rect_filled(rect, CornerRadius::ZERO, tokens.bg);
            ui.allocate_ui_with_layout(Vec2::new(rect.width(), rect.height()), Layout::top_down(Align::Center), |ui| {
                ui.add_space((rect.height() - 340.0).max(30.0) * 0.42);
                egui::Frame::new().fill(tokens.surface).stroke(tokens.frame()).corner_radius(CornerRadius::same(16)).inner_margin(egui::Margin::same(28)).show(ui, |ui| {
                    ui.set_width(360.0);
                    if let Some(brand) = &self.brand {
                        crate::widgets::icon_image(ui, brand.id(), 44.0);
                    } else {
                        let (mark, _) = ui.allocate_exact_size(Vec2::new(44.0, 44.0), egui::Sense::hover());
                        ui.painter().rect_filled(mark, CornerRadius::same(11), tokens.accent);
                        ui.painter().text(mark.center(), egui::Align2::CENTER_CENTER, "Z", theme::display(21.0), tokens.on_accent);
                    }
                    ui.add_space(14.0);
                    heading(ui, &tokens, "Locked");
                    ui.add_space(4.0);
                    ui.label(RichText::new("Locked after idle time.").font(theme::display(12.5)).color(tokens.muted));
                    ui.add_space(6.0);
                    caption(ui, &tokens, "This is a screen lock. It does not encrypt profiles or data on disk.");
                    ui.add_space(14.0);
                    let entry = egui::TextEdit::singleline(&mut self.lock.pin).password(true).hint_text("PIN").desired_width(f32::INFINITY).font(theme::display(14.0)).margin(Vec2::new(10.0, 8.0));
                    let response = ui.add(entry);
                    if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) { unlock = true; }
                    ui.add_space(12.0);
                    if primary_full(ui, &tokens, "Unlock").clicked() { unlock = true; }
                    ui.add_space(6.0);
                    if ghost(ui, &tokens, "Quit").clicked() { quit = true; }
                    if let Some(error) = &self.lock.error {
                        ui.add_space(8.0);
                        ui.label(RichText::new(error).font(theme::display(12.5)).color(tokens.err));
                    }
                });
            });
        });
        if quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if unlock {
            if zero_vpn::lock::pin_matches(&self.lock.pin, &self.settings.lock_pin_hash) {
                self.lock.locked = false;
                self.lock.pin.clear();
                self.lock.error = None;
                self.lock.last_activity = Instant::now();
            } else {
                self.lock.error = Some("That PIN does not match.".into());
                self.lock.pin.clear();
            }
        }
    }

    pub fn security_rows(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        let mut kill = self.settings.kill_switch;
        let mut mode = SplitMode::parse(&self.settings.split_tunnel_mode);
        let mut split_text = self.split.apps.join("\n");
        let mut trusted_text = self.trusted.join("\n");
        let mut auto_connect = self.settings.auto_connect;
        let mut login = self.settings.launch_at_login;
        let login_before = login;
        let mut lock_minutes = self.settings.auto_lock_minutes;
        let mut want_pin = false;
        let mut remove_pin = false;
        let mut changed = false;
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Kill switch (TUN mode)")
                    .font(theme::display(14.0))
                    .color(tokens.text),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if switch(ui, &tokens, "kill", &mut kill) {
                    changed = true;
                }
            });
        });
        ui.add_space(4.0);
        caption(
            ui,
            &tokens,
            if kill {
                "Requested. The engine applies this when a TUN tunnel comes up; this window never applies it, and this build creates no TUN device."
            } else {
                "Off. If a tunnel drops, traffic may leave without protection - nothing here blocks that."
            },
        );
        ui.add_space(14.0);
        ui.label(
            RichText::new("Split tunnelling")
                .font(theme::display(13.0))
                .color(tokens.text),
        );
        ui.add_space(4.0);
        let mut index = match mode {
            SplitMode::Off => 0u8,
            SplitMode::Allow => 1,
            SplitMode::Deny => 2,
        };
        if segmented(
            ui,
            &tokens,
            "split",
            &mut index,
            &[("Off", 0), ("Allow only", 1), ("Exclude", 2)],
        ) {
            mode = match index {
                1 => SplitMode::Allow,
                2 => SplitMode::Deny,
                _ => SplitMode::Off,
            };
            changed = true;
        }
        ui.add_space(4.0);
        if mode != SplitMode::Off {
            ui.add(
                egui::TextEdit::multiline(&mut split_text)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .hint_text("One application per line, e.g. /usr/bin/steam")
                    .font(theme::display(12.5)),
            );
            ui.add_space(4.0);
        }
        let split_apps = parse_lines(&split_text);
        let split_error = if mode != SplitMode::Off {
            zero_vpn::SplitTunnel::new(mode, split_apps.clone())
                .normalized()
                .err()
                .map(|e| e.to_string())
        } else {
            None
        };
        match &split_error {
            Some(error) => { ui.label(RichText::new(format!("{error} - not saved until at least one application is listed above.")).font(theme::display(11.5)).color(tokens.err)); }
            None => caption(ui, &tokens, "Stored in the shared database. Per-app routing is an engine feature and is not applied by this window."),
        }
        ui.add_space(14.0);
        ui.label(
            RichText::new("Trusted networks")
                .font(theme::display(13.0))
                .color(tokens.text),
        );
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::singleline(&mut trusted_text)
                .desired_width(f32::INFINITY)
                .hint_text("192.168.0.0/16, 10.0.0.0/8")
                .font(theme::display(12.5)),
        );
        ui.add_space(4.0);
        caption(ui, &tokens, "Stored in the shared database. This window does not skip auto-connect on trusted networks.");
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Auto-connect")
                    .font(theme::display(14.0))
                    .color(tokens.text),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if switch(ui, &tokens, "auto-connect", &mut auto_connect) {
                    changed = true;
                }
            });
        });
        ui.add_space(4.0);
        caption(ui, &tokens, "Connects on start when onboarding is done and a profile is stored. Trusted networks above are not consulted.");
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Launch at login")
                    .font(theme::display(14.0))
                    .color(tokens.text),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if switch(ui, &tokens, "login", &mut login) {
                    changed = true;
                }
            });
        });
        ui.add_space(4.0);
        let platform = zero_vpn::firewall::Platform::current();
        let login_note = match platform {
            zero_vpn::firewall::Platform::Windows => if login { "Saved preference. On Windows the login item is created only after you run the command shown when you toggle it on.".to_string() } else { "Saved preference. No login command is pending.".to_string() },
            _ => format!("Login item present on this machine: {} (checked from disk, not the saved preference).", if self.login_item_on() { "yes" } else { "no" }),
        };
        caption(ui, &tokens, &login_note);
        ui.add_space(14.0);
        ui.label(
            RichText::new("Auto-lock")
                .font(theme::display(13.0))
                .color(tokens.text),
        );
        ui.add_space(4.0);
        let options = [("Off", 0u32), ("5m", 5), ("10m", 10), ("30m", 30)];
        let mut index = options
            .iter()
            .position(|(_, value)| *value == lock_minutes)
            .unwrap_or(2) as u8;
        if segmented(
            ui,
            &tokens,
            "auto-lock",
            &mut index,
            &[("Off", 0), ("5m", 1), ("10m", 2), ("30m", 3)],
        ) {
            lock_minutes = options[index as usize].1;
            changed = true;
        }
        ui.add_space(12.0);
        if self.settings.lock_pin_hash.is_empty() {
            ui.label(
                RichText::new("Lock PIN")
                    .font(theme::display(13.0))
                    .color(tokens.text),
            );
            ui.add_space(4.0);
            caption(
                ui,
                &tokens,
                "Stored only as a hash. Setting one turns auto-lock on at 10 minutes (minimum 5).",
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.lock.setup_pin)
                        .password(true)
                        .hint_text("New PIN (4+)")
                        .desired_width(150.0)
                        .font(theme::display(12.5)),
                );
                ui.add_space(6.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.lock.setup_confirm)
                        .password(true)
                        .hint_text("Confirm")
                        .desired_width(150.0)
                        .font(theme::display(12.5)),
                );
                ui.add_space(6.0);
                if secondary(ui, &tokens, "Set PIN").clicked() {
                    want_pin = true;
                }
            });
        } else {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("A lock PIN is set.")
                        .font(theme::display(13.0))
                        .color(tokens.text),
                );
                ui.add_space(8.0);
                if ghost(ui, &tokens, "Remove PIN").clicked() {
                    remove_pin = true;
                }
            });
            ui.add_space(2.0);
            caption(ui, &tokens, "The window locks after the idle time above. The lock does not encrypt data on disk.");
        }
        if let Some((note, good)) = &self.lock.setup_note {
            ui.add_space(4.0);
            ui.label(
                RichText::new(note)
                    .font(theme::display(12.0))
                    .color(if *good { tokens.text } else { tokens.err }),
            );
        }
        if changed {
            self.settings.auto_lock_minutes = lock_minutes;
            self.settings.kill_switch = kill;
            self.settings.auto_connect = auto_connect;
            self.settings.launch_at_login = login;
            self.settings.trusted_networks =
                serde_json::to_string(&parse_lines(&trusted_text)).unwrap_or_default();
            self.trusted = parse_lines(&trusted_text);
            match &split_error {
                Some(error) => self.notice(format!("Split tunnelling not saved: {error}"), false),
                None => {
                    self.settings.split_tunnel_mode = mode.key().into();
                    self.settings.split_tunnel_apps =
                        serde_json::to_string(&split_apps).unwrap_or_default();
                    self.split = zero_vpn::SplitTunnel::new(mode, split_apps.clone());
                }
            }
            self.save_settings();
            if login != login_before {
                self.apply_login_item(login);
            }
        }
        if want_pin {
            self.set_lock_pin();
        }
        if remove_pin {
            self.settings.lock_pin_hash.clear();
            self.settings.auto_lock_minutes = 0;
            self.lock.setup_note = Some(("PIN removed; auto-lock is off.".into(), true));
            self.save_settings();
        }
    }

    pub fn login_item_on(&self) -> bool {
        let platform = zero_vpn::firewall::Platform::current();
        login_item().is_some_and(|item| item.is_enabled(platform))
    }

    pub fn apply_login_item(&mut self, enable: bool) {
        let Some(item) = login_item() else {
            self.notice("Could not find this executable for launch at login.", false);
            return;
        };
        let platform = zero_vpn::firewall::Platform::current();
        let outcome = if enable {
            item.apply(platform)
        } else {
            item.remove(platform)
        };
        match outcome {
            Ok(Some(command)) => {
                self.settings.launch_at_login = enable;
                self.save_settings();
                self.notice(format!("Run this once to finish: {command}"), true);
            }
            Ok(None) => {
                self.settings.launch_at_login = enable;
                self.save_settings();
                self.notice(
                    if enable {
                        "ZeroNet will start with your session."
                    } else {
                        "ZeroNet no longer starts with your session."
                    },
                    true,
                );
            }
            Err(error) => {
                self.settings.launch_at_login = !enable;
                self.notice(format!("Launch at login failed: {error}"), false);
            }
        }
    }

    fn set_lock_pin(&mut self) {
        if self.lock.setup_pin != self.lock.setup_confirm {
            self.lock.setup_note = Some(("The two PINs do not match.".into(), false));
            return;
        }
        match zero_vpn::lock::pin_hash(&self.lock.setup_pin) {
            Ok(hash) => {
                self.settings.lock_pin_hash = hash;
                if self.settings.auto_lock_minutes == 0 {
                    self.settings.auto_lock_minutes = 10;
                }
                self.settings.auto_lock_minutes = self.settings.auto_lock_minutes.max(5);
                self.lock.setup_pin.clear();
                self.lock.setup_confirm.clear();
                self.lock.setup_note = Some((
                    "PIN saved. The window locks after the idle time above.".into(),
                    true,
                ));
                self.save_settings();
            }
            Err(error) => {
                self.lock.setup_note = Some((error.to_string(), false));
            }
        }
    }
}

pub fn parse_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

fn login_item() -> Option<zero_vpn::autostart::LoginItem> {
    let exe = std::env::current_exe().ok()?;
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from)?;
    Some(zero_vpn::autostart::LoginItem::new(exe, home))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_trimmed_and_empty_ones_dropped() {
        assert_eq!(
            parse_lines("  /usr/bin/steam \n\n firefox\t\n"),
            vec!["/usr/bin/steam", "firefox"]
        );
        assert!(parse_lines(" \n ").is_empty());
    }
}

//! The window's screens: Overview, Profiles, Evidence, Diagnostics, Settings.
//!
//! Deep obsidian charcoal and warm amber-gold instrument surfaces. State words
//! come from the shared machine and ledger, never from a preference. Green is
//! strictly reserved for measured facts (`Carrying`, measured ledger rows, and
//! passing leak checks).

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Layout, Pos2, Rect, RichText, Sense, Stroke,
    StrokeKind, Vec2,
};

use zeronet_tui::evidence::RowId;
use zeronet_tui::machine::Phase;

use crate::globe;
use crate::theme::{self, alpha, mix};
use crate::widgets::{
    self, caption, card, card_min_h, card_pill, detail_row, detail_row_action, dot_pill,
    draw_flag, fact_row, header_pill_btn, heading, icon_btn, plate_height, primary, primary_full,
    secondary, secondary_full, segmented, status_pill, traffic_strip, Icon,
};
use crate::{
    display_name, format_elapsed, has_arabic, mmss, redacted, tag_color, transport_and_security,
    truncate, Gui,
};

/// Draw `text` from `pos`, cut short with an ellipsis until it fits `max_w` pixels.
fn fit_text(
    painter: &egui::Painter,
    pos: Pos2,
    text: &str,
    font: egui::FontId,
    color: Color32,
    max_w: f32,
) {
    let mut galley = painter.layout_no_wrap(text.to_string(), font.clone(), color);
    if galley.size().x > max_w {
        let mut cut = text.to_string();
        while !cut.is_empty() {
            cut.pop();
            galley = painter.layout_no_wrap(format!("{cut}..."), font.clone(), color);
            if galley.size().x <= max_w {
                break;
            }
        }
    }
    painter.galley(pos, galley, color);
}

fn breadcrumb(ui: &mut egui::Ui, tokens: &theme::Tokens, trail: &str) {
    ui.label(
        RichText::new(trail.to_uppercase())
            .font(theme::mono(9.5))
            .color(alpha(tokens.muted, 0.78)),
    );
}

fn badge_palette(
    tokens: &theme::Tokens,
    tone: Color32,
) -> (Color32, Color32, Color32) {
    if tone == tokens.muted {
        (
            tokens.text_soft,
            alpha(tokens.surface_hi, 0.9),
            tokens.border_soft,
        )
    } else {
        (
            if tokens.is_dark {
                mix(tone, Color32::WHITE, 0.18)
            } else {
                tone
            },
            alpha(tone, if tokens.is_dark { 0.14 } else { 0.11 }),
            alpha(tone, if tokens.is_dark { 0.42 } else { 0.35 }),
        )
    }
}

impl Gui {
    pub fn dashboard(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        let phase = self.machine.phase();
        let tint = self.anim.tint.get();
        let mut check_exit = false;
        let mut reload = false;

        // Top header row: breadcrumb + title left, action pills right.
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                breadcrumb(ui, &tokens, "Dashboard / Overview");
                ui.add_space(2.0);
                heading(ui, &tokens, "Overview");
                ui.add_space(2.0);
                caption(
                    ui,
                    &tokens,
                    "Connection state, measured this session. A saved setting is never drawn as a protection applied.",
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if icon_btn(ui, &tokens, Icon::Refresh, "Reload profiles from database").clicked() {
                    reload = true;
                }
                ui.add_space(6.0);
                let pill_label = match phase {
                    Phase::Idle | Phase::Stopped => "Disconnected",
                    Phase::Parsing => "Parsing",
                    Phase::Arming => "Connecting",
                    Phase::Listening => "Listening",
                    Phase::Carrying => "Connected",
                    Phase::Draining => "Draining",
                    Phase::Failed => "Failed",
                };
                let (fg, bg, edge) = badge_palette(&tokens, tint);
                dot_pill(ui, pill_label, fg, bg, edge);
                ui.add_space(6.0);
                let exit_label = if self.exit_in_flight {
                    "Checking..."
                } else {
                    "Check exit IP"
                };
                if header_pill_btn(ui, &tokens, Some(Icon::ExternalLink), exit_label).clicked()
                    && !self.exit_in_flight
                {
                    check_exit = true;
                }
            });
        });

        if reload {
            self.configs = self.db.get_configs().unwrap_or_default();
            self.selected = self
                .configs
                .iter()
                .position(|c| c.is_active)
                .unwrap_or(0);
            self.settings = self.db.load_settings();
            self.rebuild_ledger(std::time::Instant::now());
            self.notice("Reloaded profiles and settings from disk.", true);
        }
        if check_exit {
            self.run_exit_check();
        }

        ui.add_space(12.0);

        egui::ScrollArea::vertical()
            .id_salt("overview_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let gap = 12.0;
                let width = ui.available_width();
                let right_w = 368.0_f32.min(width * 0.36);
                let hero_w = (width - right_w - gap).max(340.0);
                // Right column sums to ~234 (Connection details) + 12 + ~184 (Protection setup) = 430.
                let top_h = 430.0;
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(hero_w, top_h),
                        Layout::top_down(Align::Min),
                        |ui| {
                            self.hero_card(ui, top_h);
                        },
                    );
                    ui.add_space(gap);
                    ui.allocate_ui_with_layout(
                        Vec2::new(right_w, top_h),
                        Layout::top_down(Align::Min),
                        |ui| {
                            self.connection_card(ui);
                            ui.add_space(gap);
                            self.setup_card(ui);
                        },
                    );
                });
                ui.add_space(gap);
                self.traffic_card(ui);
                ui.add_space(gap);
                self.evidence_session_card(ui);
            });
    }

    fn hero_card(&mut self, ui: &mut egui::Ui, min_h: f32) {
        let tokens = self.tokens;
        let phase = self.machine.phase();
        let tint = self.anim.tint.get();
        let mut toggle = false;

        card_min_h(ui, &tokens, "Connection", "", false, min_h, |ui| {
            let inner_w = ui.available_width();
            let globe_side = 278.0_f32.min(inner_w * 0.48).max(210.0);
            let left_w = (inner_w - globe_side - 14.0).max(200.0);

            ui.horizontal_top(|ui| {
                // Status + profile info block.
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, globe_side),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            let (dot, _) =
                                ui.allocate_exact_size(Vec2::new(16.0, 28.0), Sense::hover());
                            ui.painter()
                                .circle_filled(dot.center(), 9.0, alpha(tint, 0.22));
                            ui.painter().circle_filled(dot.center(), 5.0, tint);
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(phase.label().to_uppercase())
                                    .strong()
                                    .font(theme::display(28.0))
                                    .color(if tokens.is_dark {
                                        mix(tint, Color32::WHITE, 0.16)
                                    } else {
                                        tint
                                    }),
                            );
                        });
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(self.machine.reason())
                                    .font(theme::display(12.5))
                                    .color(tokens.text_soft),
                            )
                            .wrap_mode(egui::TextWrapMode::Wrap),
                        );
                        ui.add_space(5.0);
                        let since = mmss(self.machine.elapsed(std::time::Instant::now()).as_secs());
                        let up = self
                            .connected_since
                            .map(|at| format!("up {}", format_elapsed(at)))
                            .unwrap_or_else(|| "not connected".to_string());
                        ui.label(
                            RichText::new(format!("{since} in this phase  ·  {up}"))
                                .font(theme::mono(10.5))
                                .color(tokens.muted),
                        );
                        ui.add_space(18.0);

                        // Sleek inset profile & declared-country card.
                        let profile_name = self
                            .profile()
                            .map(|p| display_name(&p.remark))
                            .unwrap_or_else(|| "No profile stored".to_string());
                        let has_profile = self.profile().is_some();
                        let flag_code = self.country.clone();
                        egui::Frame::new()
                            .fill(tokens.stage)
                            .stroke(tokens.frame_soft())
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(egui::Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(if has_profile {
                                        format!("Profile: {profile_name}")
                                    } else {
                                        profile_name
                                    })
                                    .strong()
                                    .font(theme::display(12.5))
                                    .color(if has_profile {
                                        tokens.text
                                    } else {
                                        tokens.muted
                                    }),
                                );
                                ui.add_space(7.0);
                                ui.horizontal(|ui| {
                                    let (flag_r, _) = ui.allocate_exact_size(
                                        Vec2::new(22.0, 14.0),
                                        Sense::hover(),
                                    );
                                    draw_flag(ui.painter(), flag_r, &flag_code, tokens.border);
                                    ui.add_space(4.0);
                                    let edit = egui::TextEdit::singleline(&mut self.country)
                                        .char_limit(2)
                                        .desired_width(34.0)
                                        .font(theme::mono(11.0))
                                        .align(Align2::CENTER_CENTER)
                                        .hint_text("NL")
                                        .margin(Vec2::new(4.0, 2.0));
                                    let resp = ui.add(edit);
                                    if resp.changed() {
                                        let code = self.country.trim().to_ascii_uppercase();
                                        self.country = code.clone();
                                        match globe::GlobeData::load().country(&code) {
                                            Some(point) => {
                                                self.declared = Some(point);
                                                self.country_known = true;
                                            }
                                            None => {
                                                self.declared = None;
                                                self.country_known = code.is_empty();
                                            }
                                        }
                                        self.rebuild_ledger(std::time::Instant::now());
                                    }
                                    ui.label(
                                        RichText::new("· Server country (declared)")
                                            .font(theme::display(11.0))
                                            .color(tokens.muted),
                                    );
                                });
                                ui.add_space(5.0);
                                let sub = if !self.country_known {
                                    ("Unknown ISO country code".to_string(), tokens.err)
                                } else if let Some((lat, lon)) = self.declared {
                                    (
                                        format!(
                                            "Servers are never geolocated · {lat:.1}, {lon:.1}"
                                        ),
                                        alpha(tokens.muted, 0.78),
                                    )
                                } else {
                                    (
                                        "Servers are never geolocated".to_string(),
                                        alpha(tokens.muted, 0.78),
                                    )
                                };
                                ui.label(
                                    RichText::new(sub.0)
                                        .font(theme::display(10.5))
                                        .color(sub.1),
                                );
                            });
                    },
                );

                ui.add_space(12.0);

                // Floating optical-reticle globe (no heavy box frame).
                let size = Vec2::new(globe_side, globe_side);
                let (rect, response) = ui.allocate_exact_size(size, Sense::click_and_drag());
                let painter = ui.painter().clone();
                if self.style != globe::Style::Off {
                    let radius = (rect.height() * 0.34).min(rect.width() * 0.34);
                    globe::render(&globe::Frame {
                        painter: &painter,
                        rect,
                        camera: globe::Camera::new(self.cam_lat, self.cam_lon),
                        radius,
                        tokens: &tokens,
                        tint,
                        arc: self.anim.arc.get(),
                        style: self.style,
                        route: self.route(),
                        reveal: self.anim.reveal.get(),
                        live: self.anim.orbit.get() > 0.05,
                        t: self.clock,
                        orbit: self.anim.orbit.get(),
                        spin: self.anim.spin,
                        ripple: if self.anim.ripple_on {
                            self.anim.ripple
                        } else {
                            2.0
                        },
                        flow: self.flow(),
                        reduced: self.reduced,
                        press: self.anim.press.get(),
                        reticle: true,
                    });
                } else {
                    painter.text(
                        rect.center(),
                        Align2::CENTER_CENTER,
                        "Globe off",
                        theme::mono(10.5),
                        alpha(tokens.muted, 0.65),
                    );
                }
                if response.dragged() {
                    let delta = response.drag_delta();
                    self.cam_lon -= delta.x * 0.28;
                    self.cam_lat = (self.cam_lat + delta.y * 0.24).clamp(-82.0, 82.0);
                    self.drag_until = self.clock + 5.0;
                }
                self.pressed = response.is_pointer_button_down_on();
                if response.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::Grab);
                }
            });

            ui.add_space(2.0);
            ui.label(
                RichText::new("Declared route only  ·  drag to turn  ·  Not a measured location")
                    .font(theme::display(10.5))
                    .color(alpha(tokens.muted, 0.78)),
            );
            ui.add_space(10.0);

            match phase {
                Phase::Idle | Phase::Stopped => {
                    if primary_full(ui, &tokens, "Connect").clicked() {
                        toggle = true;
                    }
                }
                Phase::Failed => {
                    if primary_full(ui, &tokens, "Retry connection").clicked() {
                        toggle = true;
                    }
                }
                Phase::Draining => {
                    ui.add_enabled(
                        false,
                        egui::Button::new(
                            RichText::new("Draining...")
                                .font(theme::display(14.0))
                                .color(tokens.muted),
                        )
                        .min_size(Vec2::new(ui.available_width(), 46.0))
                        .corner_radius(CornerRadius::same(10)),
                    );
                }
                _ => {
                    if secondary_full(ui, &tokens, "Disconnect").clicked() {
                        toggle = true;
                    }
                }
            }

            ui.add_space(6.0);
            let hint = match phase {
                Phase::Idle => "Nothing is sent until you connect.",
                Phase::Stopped => {
                    "The last session is kept as a frozen frame. Connect to start again."
                }
                Phase::Failed => "The reason is above. Retry starts the engine again.",
                Phase::Draining => "The engine is winding down; the listener closes when it does.",
                _ => "Disconnect stops the listener and keeps the final frame.",
            };
            ui.label(
                RichText::new(hint)
                    .font(theme::display(10.8))
                    .color(alpha(tokens.muted, 0.78)),
            );
        });

        if toggle {
            self.toggle();
        }
    }

    fn connection_card(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        let bound = self.machine.listener().is_some();
        let mut run_exit = false;
        card_pill(ui, &tokens, "Connection details", "loopback only", |ui| {
            let socks_val = self
                .machine
                .listener()
                .map(str::to_string)
                .unwrap_or_else(|| "Not checked".to_string());
            let (s_fg, s_bg, s_edge) = badge_palette(
                &tokens,
                if bound { tokens.ok } else { tokens.accent },
            );
            detail_row(
                ui,
                &tokens,
                Icon::Socket,
                "SOCKS listener",
                if bound {
                    "Accepted a connection from this app"
                } else {
                    "Not bound until the engine accepts on loopback"
                },
                &socks_val,
                if bound { s_fg } else { tokens.text_soft },
                if bound { s_bg } else { tokens.surface_hi },
                if bound { s_edge } else { tokens.border_soft },
                bound,
                true,
            );

            let http_val = format!("127.0.0.1:{}", self.settings.http_port);
            let (h_note, h_tone) = match self.http_bound {
                Some(true) => ("Accepted a connection from this app", tokens.ok),
                Some(false) => ("Probed this session — not accepting", tokens.err),
                None => ("Not checked yet · probed while live", tokens.accent),
            };
            let (h_fg, h_bg, h_edge) = badge_palette(&tokens, h_tone);
            detail_row(
                ui,
                &tokens,
                Icon::Globe,
                "HTTP listener",
                h_note,
                &http_val,
                h_fg,
                h_bg,
                h_edge,
                true,
                true,
            );

            if let Some(ip) = self.exit_ip.clone() {
                let (e_fg, e_bg, e_edge) = badge_palette(&tokens, tokens.ok);
                detail_row(
                    ui,
                    &tokens,
                    Icon::Pin,
                    "Exit IP",
                    "One user-requested check through the listener",
                    &ip,
                    e_fg,
                    e_bg,
                    e_edge,
                    true,
                    true,
                );
            } else if detail_row_action(
                ui,
                &tokens,
                Icon::Pin,
                "Exit IP",
                "Run one check through the listener",
                if self.exit_in_flight {
                    "Checking..."
                } else {
                    "Run exit check"
                },
                "overview-exit-check",
                true,
            ) && !self.exit_in_flight
            {
                run_exit = true;
            }

            let (f_val, f_note, f_tone, f_mono) = match self.first_byte_ms {
                Some(ms) => (
                    zeronet_tui::tokens::Metric::millis(ms),
                    "One test request through the listener",
                    tokens.ok,
                    true,
                ),
                None => ("Not checked".to_string(), "", tokens.muted, false),
            };
            let (f_fg, f_bg, f_edge) = badge_palette(&tokens, f_tone);
            detail_row(
                ui,
                &tokens,
                Icon::Clock,
                "First byte",
                f_note,
                &f_val,
                f_fg,
                f_bg,
                f_edge,
                f_mono,
                false,
            );
        });
        if run_exit {
            self.run_exit_check();
        }
    }

    fn setup_card(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        let kill_on = self.settings.kill_switch;
        let kill_text = if kill_on { "Requested on" } else { "Off" };
        let split_word = match zero_vpn::split::SplitMode::parse(&self.settings.split_tunnel_mode) {
            zero_vpn::split::SplitMode::Off => "Off",
            zero_vpn::split::SplitMode::Allow => "Allow only",
            zero_vpn::split::SplitMode::Deny => "Exclude",
        };
        card_pill(
            ui,
            &tokens,
            "Protection setup",
            "stored, not applied here",
            |ui| {
                let (k_fg, k_bg, k_edge) =
                    badge_palette(&tokens, if kill_on { tokens.accent } else { tokens.muted });
                detail_row(
                    ui,
                    &tokens,
                    Icon::ShieldOff,
                    "Kill switch",
                    "Applied by the engine with a TUN tunnel",
                    kill_text,
                    k_fg,
                    k_bg,
                    k_edge,
                    false,
                    true,
                );
                let (sp_fg, sp_bg, sp_edge) = badge_palette(
                    &tokens,
                    if split_word == "Off" {
                        tokens.muted
                    } else {
                        tokens.accent
                    },
                );
                detail_row(
                    ui,
                    &tokens,
                    Icon::Split,
                    "Split tunnelling",
                    "Per-app routing is an engine feature",
                    split_word,
                    sp_fg,
                    sp_bg,
                    sp_edge,
                    false,
                    true,
                );
                let (d_fg, d_bg, d_edge) = badge_palette(&tokens, tokens.muted);
                detail_row(
                    ui,
                    &tokens,
                    Icon::Dns,
                    "DNS",
                    "No resolver probe exists in this build",
                    "Not checked",
                    d_fg,
                    d_bg,
                    d_edge,
                    false,
                    false,
                );
            },
        );
    }

    fn traffic_card(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        let sent = zeronet_tui::tokens::Metric::bytes(self.stats.upload_bytes, "");
        let got = zeronet_tui::tokens::Metric::bytes(self.stats.download_bytes, "");
        card(
            ui,
            &tokens,
            "Traffic & Network Activity",
            &format!("{sent} out / {got} in"),
            |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Up:")
                            .font(theme::display(12.5))
                            .color(tokens.muted),
                    );
                    ui.label(
                        RichText::new(zeronet_tui::tokens::Metric::rate(
                            self.stats.upload_speed_bps,
                        ))
                        .strong()
                        .font(theme::mono(12.5))
                        .color(tokens.text),
                    );
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new("·")
                            .font(theme::display(12.5))
                            .color(alpha(tokens.muted, 0.55)),
                    );
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new("Down:")
                            .font(theme::display(12.5))
                            .color(tokens.muted),
                    );
                    ui.label(
                        RichText::new(zeronet_tui::tokens::Metric::rate(
                            self.stats.download_speed_bps,
                        ))
                        .strong()
                        .font(theme::mono(12.5))
                        .color(tokens.text),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new("peak per column · p50/p95 dashed")
                                .font(theme::mono(9.5))
                                .color(alpha(tokens.muted, 0.78)),
                        );
                    });
                });
                ui.add_space(8.0);
                traffic_strip(ui, &tokens, &self.traffic, 108.0, self.clock, self.reduced);
                if matches!(
                    self.traffic.state(),
                    zeronet_tui::traffic::StripState::Frozen { .. }
                ) {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("frozen: the final frame of a stopped session")
                            .font(theme::display(11.0))
                            .color(tokens.warn),
                    );
                }
            },
        );
    }

    fn evidence_session_card(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        let measured = self.ledger.tally().measured;
        card_pill(
            ui,
            &tokens,
            "Evidence & session",
            &format!("{measured} measured"),
            |ui| {
                let half = (ui.available_width() - 28.0) * 0.5;
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(self.ledger.headline())
                                        .font(theme::display(12.0))
                                        .color(tokens.muted),
                                )
                                .wrap_mode(egui::TextWrapMode::Wrap),
                            );
                            ui.add_space(8.0);
                            for id in [RowId::Listener, RowId::ExitIp, RowId::FirstByte] {
                                if let Some(row) = self.ledger.row(id) {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(row.id.title())
                                                .font(theme::display(12.5))
                                                .color(tokens.text),
                                        );
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                let col = tag_color(&tokens, &row.measured);
                                                let (fg, bg, edge) = badge_palette(&tokens, col);
                                                status_pill(ui, row.measured.tag(), fg, bg, edge);
                                            },
                                        );
                                    });
                                    ui.add_space(5.0);
                                }
                            }
                            ui.label(
                                RichText::new(
                                    "Full claimed-vs-measured table on the Ledger page.",
                                )
                                .font(theme::display(11.0))
                                .color(alpha(tokens.muted, 0.78)),
                            );
                        },
                    );
                    ui.add_space(28.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(half, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.label(
                                RichText::new("SESSION LOG")
                                    .font(theme::label())
                                    .color(tokens.muted),
                            );
                            ui.add_space(6.0);
                            let entries: Vec<_> = self
                                .machine
                                .log()
                                .filter(|t| !t.note)
                                .map(|t| {
                                    (
                                        t.at.elapsed().as_secs().to_string(),
                                        t.to.label().to_string(),
                                    )
                                })
                                .collect();
                            let shown = entries.iter().skip(entries.len().saturating_sub(5));
                            let mut any = false;
                            for (age, label) in shown {
                                any = true;
                                let color = match label.as_str() {
                                    "carrying traffic" => tokens.ok,
                                    "failed" => tokens.err,
                                    "draining" => tokens.warn,
                                    _ => tokens.muted,
                                };
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("{age}s"))
                                            .font(theme::mono(10.5))
                                            .color(alpha(tokens.muted, 0.8)),
                                    );
                                    ui.add_space(8.0);
                                    ui.label(
                                        RichText::new(label)
                                            .font(theme::display(12.5))
                                            .color(color),
                                    );
                                });
                                ui.add_space(3.0);
                            }
                            if !any {
                                ui.label(
                                    RichText::new("Nothing has run in this window yet.")
                                        .font(theme::display(12.0))
                                        .color(tokens.muted),
                                );
                            }
                        },
                    );
                });
            },
        );
    }
}

impl Gui {
    pub fn profiles(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        breadcrumb(ui, &tokens, "Profiles / Stored");
        ui.add_space(2.0);
        heading(ui, &tokens, "Profiles");
        ui.add_space(2.0);
        caption(
            ui,
            &tokens,
            "What the shared database holds. Secrets stay masked until you ask for three seconds of them.",
        );
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("Filter by name, protocol or address")
                    .desired_width(340.0)
                    .font(theme::display(12.5))
                    .margin(Vec2::new(10.0, 7.0)),
            );
            ui.add_space(10.0);
            status_pill(
                ui,
                &format!("{} stored", self.configs.len()),
                tokens.text_soft,
                tokens.surface_hi,
                tokens.border_soft,
            );
            if self.configs.iter().any(|c| has_arabic(&c.remark)) {
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Arabic names are drawn unshaped in this build")
                        .font(theme::display(11.0))
                        .color(alpha(tokens.muted, 0.85)),
                );
            }
        });
        ui.add_space(12.0);
        let needle = self.search.to_lowercase();
        let rows: Vec<_> = self
            .configs
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                needle.is_empty()
                    || c.remark.to_lowercase().contains(&needle)
                    || c.protocol.to_lowercase().contains(&needle)
                    || c.address.to_lowercase().contains(&needle)
            })
            .map(|(i, _)| i)
            .collect();
        let row_h = if self.compact { 42.0 } else { 52.0 };
        let list_h = (ui.available_height() * 0.36).max(162.0);
        let mut pick = None;
        let mut activate = None;
        let configs_len = self.configs.len();
        card(
            ui,
            &tokens,
            "Stored profiles",
            "click to select · double-click to set active",
            |ui| {
                let width = ui.available_width();
                let (rect, _) = ui.allocate_exact_size(Vec2::new(width, list_h), Sense::hover());
                let mut child = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(rect)
                        .layout(Layout::top_down(Align::Min)),
                );
                egui::ScrollArea::vertical()
                    .id_salt("profiles_list")
                    .auto_shrink([false, false])
                    .show(&mut child, |ui| {
                        if configs_len == 0 {
                            ui.label(
                                RichText::new(
                                    "No profiles stored. Import one in the terminal app, then reopen this window.",
                                )
                                .font(theme::display(12.5))
                                .color(tokens.muted),
                            );
                            return;
                        }
                        if rows.is_empty() {
                            ui.label(
                                RichText::new("No profile matches that filter.")
                                    .font(theme::display(12.5))
                                    .color(tokens.muted),
                            );
                            return;
                        }
                        for index in &rows {
                            let config = &self.configs[*index];
                            let (row, hit) = ui.allocate_exact_size(
                                Vec2::new(ui.available_width(), row_h),
                                Sense::click(),
                            );
                            let painter = ui.painter();
                            if self.selected == *index {
                                widgets::rounded_gradient_h(
                                    painter,
                                    row,
                                    8.0,
                                    mix(tokens.surface_hi, tokens.accent, 0.18),
                                    tokens.surface_top,
                                );
                                painter.rect_stroke(
                                    row,
                                    CornerRadius::same(8),
                                    Stroke::new(1.0, alpha(tokens.accent, 0.5)),
                                    StrokeKind::Inside,
                                );
                            } else if hit.hovered() {
                                painter.rect_filled(
                                    row,
                                    CornerRadius::same(8),
                                    alpha(tokens.surface_hi, 0.55),
                                );
                            }
                            if hit.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            // Protocol badge on the left.
                            let proto = config.protocol.to_uppercase();
                            let proto_w = 56.0;
                            let proto_r = Rect::from_min_size(
                                Pos2::new(row.left() + 12.0, row.center().y - 11.0),
                                Vec2::new(proto_w, 22.0),
                            );
                            let p_tone = if config.is_active {
                                tokens.accent
                            } else {
                                tokens.info
                            };
                            widgets::pill(
                                painter,
                                proto_r,
                                alpha(p_tone, 0.14),
                                alpha(p_tone, 0.4),
                                &proto,
                                if tokens.is_dark {
                                    mix(p_tone, Color32::WHITE, 0.15)
                                } else {
                                    p_tone
                                },
                            );
                            painter.text(
                                Pos2::new(row.left() + 80.0, row.center().y - 8.0),
                                Align2::LEFT_CENTER,
                                display_name(&config.remark),
                                theme::display(13.0),
                                tokens.text,
                            );
                            painter.text(
                                Pos2::new(row.left() + 80.0, row.center().y + 9.0),
                                Align2::LEFT_CENTER,
                                format!("{}:{}", config.address, config.port),
                                theme::mono(10.5),
                                alpha(tokens.muted, 0.88),
                            );
                            if config.is_active {
                                let tag = "ACTIVE";
                                let galley = painter.layout_no_wrap(
                                    tag.to_string(),
                                    theme::mono(9.5),
                                    tokens.accent_bright,
                                );
                                let chip_rect = Rect::from_min_size(
                                    Pos2::new(
                                        row.right() - galley.size().x - 28.0,
                                        row.center().y - 10.0,
                                    ),
                                    Vec2::new(galley.size().x + 16.0, 20.0),
                                );
                                widgets::pill(
                                    painter,
                                    chip_rect,
                                    alpha(tokens.accent, 0.16),
                                    alpha(tokens.accent, 0.5),
                                    tag,
                                    tokens.accent_bright,
                                );
                            } else if hit.hovered() {
                                painter.text(
                                    Pos2::new(row.right() - 12.0, row.center().y),
                                    Align2::RIGHT_CENTER,
                                    "double-click to set active",
                                    theme::display(11.0),
                                    tokens.accent_bright,
                                );
                            }
                            if hit.clicked() {
                                pick = Some(*index);
                            }
                            if hit.double_clicked() {
                                activate = Some(config.id);
                            }
                            ui.add_space(4.0);
                        }
                    });
            },
        );
        if let Some(index) = pick {
            self.selected = index;
        }
        if let Some(id) = activate {
            match self.db.set_active_config(id) {
                Ok(()) => {
                    self.configs = self.db.get_configs().unwrap_or_default();
                    self.notice("That profile is now the active profile.", true);
                }
                Err(error) => self.notice(format!("Could not save: {error}"), false),
            }
        }
        ui.add_space(12.0);
        self.profile_detail(ui);
    }

    fn profile_detail(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        let Some(profile) = self.profile().cloned() else {
            card(ui, &tokens, "Profile", "", |ui| {
                ui.label(
                    RichText::new("Nothing selected.")
                        .font(theme::display(12.5))
                        .color(tokens.muted),
                );
            });
            return;
        };
        let (transport, security) = transport_and_security(&profile.raw_content);
        let revealed = self.reveal_until > self.clock;
        let mut toggle_reveal = false;
        card_pill(
            ui,
            &tokens,
            &format!("Profile — {}", display_name(&profile.remark)),
            "as stored",
            |ui| {
                let width = ui.available_width();
                let left_w = (width * 0.42).min(340.0);
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(left_w, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            let last_used = profile
                                .last_used
                                .map(crate::date_utc)
                                .unwrap_or_else(|| "never".to_string());
                            for (label, value) in [
                                ("Name", display_name(&profile.remark)),
                                ("Protocol", profile.protocol.to_uppercase()),
                                ("Endpoint", format!("{}:{}", profile.address, profile.port)),
                                ("Transport", transport.to_uppercase()),
                                ("Security", security.to_uppercase()),
                                ("Origin", profile.origin.to_uppercase()),
                                ("Last used", last_used),
                            ] {
                                fact_row(ui, &tokens, label, &value, tokens.text, "");
                                ui.add_space(6.0);
                            }
                        },
                    );
                    ui.add_space(18.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(width - left_w - 18.0, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("CONFIG AS STORED")
                                        .font(theme::label())
                                        .color(tokens.muted),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let label = if revealed {
                                        format!(
                                            "hides in {:.1}s",
                                            (self.reveal_until - self.clock).max(0.0)
                                        )
                                    } else {
                                        "Reveal for 3 seconds".to_string()
                                    };
                                    if secondary(ui, &tokens, &label).clicked() {
                                        toggle_reveal = true;
                                    }
                                });
                            });
                            ui.add_space(8.0);
                            if revealed {
                                ui.label(
                                    RichText::new("Revealed — secrets visible")
                                        .font(theme::display(11.5))
                                        .color(tokens.warn),
                                );
                                ui.add_space(4.0);
                            }
                            let text = if revealed {
                                profile.raw_content.clone()
                            } else {
                                redacted(&profile.raw_content)
                            };
                            let text_h = (ui.available_height() * 0.58).max(120.0);
                            let (rect, _) = ui.allocate_exact_size(
                                Vec2::new(ui.available_width(), text_h),
                                Sense::hover(),
                            );
                            let painter = ui.painter();
                            painter.rect_filled(rect, CornerRadius::same(8), tokens.stage);
                            painter.rect_stroke(
                                rect,
                                CornerRadius::same(8),
                                tokens.frame_soft(),
                                StrokeKind::Inside,
                            );
                            let mut child = ui.new_child(
                                egui::UiBuilder::new()
                                    .max_rect(rect.shrink(10.0))
                                    .layout(Layout::top_down(Align::Min)),
                            );
                            egui::ScrollArea::vertical()
                                .id_salt("profile_config")
                                .auto_shrink([false, false])
                                .show(&mut child, |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(text).font(theme::mono(10.5)).color(
                                                if revealed { tokens.warn } else { tokens.muted },
                                            ),
                                        )
                                        .wrap_mode(egui::TextWrapMode::Wrap),
                                    );
                                });
                        },
                    );
                });
            },
        );
        if toggle_reveal {
            if revealed {
                self.reveal_until = 0.0;
            } else {
                self.reveal_until = self.clock + 3.0;
            }
        }
    }
}

impl Gui {
    pub fn ledger_screen(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        let mut check = false;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                breadcrumb(ui, &tokens, "Ledger / Evidence");
                ui.add_space(2.0);
                heading(ui, &tokens, "Evidence");
                ui.add_space(2.0);
                caption(
                    ui,
                    &tokens,
                    "Claimed is what the profile says. Measured is what this session watched happen. There is no third column.",
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.exit_in_flight {
                    status_pill(
                        ui,
                        "Checking...",
                        tokens.accent_bright,
                        alpha(tokens.accent, 0.14),
                        alpha(tokens.accent, 0.42),
                    );
                } else if header_pill_btn(ui, &tokens, Some(Icon::ExternalLink), "Check exit IP")
                    .clicked()
                {
                    check = true;
                }
            });
        });
        if check {
            self.run_exit_check();
        }
        ui.add_space(10.0);
        ui.label(
            RichText::new(self.ledger.headline())
                .font(theme::display(12.5))
                .color(tokens.text_soft),
        );
        ui.add_space(10.0);
        let rows = self.ledger.rows().to_vec();
        let height = ui.available_height().max(200.0);
        plate_height(ui, &tokens, "Claimed vs measured", "", height, |ui| {
            let width = ui.available_width();
            let (hdr, _) = ui.allocate_exact_size(Vec2::new(width, 16.0), Sense::hover());
            let hp = ui.painter();
            hp.text(
                Pos2::new(hdr.left() + 12.0, hdr.center().y),
                Align2::LEFT_CENTER,
                "ROW / WHAT IT PROVES",
                theme::label(),
                tokens.muted,
            );
            hp.text(
                Pos2::new(hdr.left() + hdr.width() * 0.30, hdr.center().y),
                Align2::LEFT_CENTER,
                "CLAIMED",
                theme::label(),
                tokens.muted,
            );
            hp.text(
                Pos2::new(hdr.left() + hdr.width() * 0.62, hdr.center().y),
                Align2::LEFT_CENTER,
                "MEASURED",
                theme::label(),
                tokens.muted,
            );
            ui.add_space(6.0);
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(Rect::from_min_size(
                        ui.cursor().min,
                        Vec2::new(width, (ui.available_height() - 10.0).max(80.0)),
                    ))
                    .layout(Layout::top_down(Align::Min)),
            );
            egui::ScrollArea::vertical()
                .id_salt("ledger_rows")
                .auto_shrink([false, false])
                .show(&mut child, |ui| {
                    for row in &rows {
                        let (line, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 58.0),
                            Sense::hover(),
                        );
                        let painter = ui.painter();
                        let color = tag_color(&tokens, &row.measured);
                        painter.rect_filled(line, CornerRadius::same(8), tokens.stage);
                        painter.rect_stroke(
                            line,
                            CornerRadius::same(8),
                            tokens.frame_soft(),
                            StrokeKind::Inside,
                        );
                        painter.text(
                            Pos2::new(line.left() + 12.0, line.top() + 9.0),
                            Align2::LEFT_TOP,
                            row.id.title(),
                            theme::display(12.5),
                            tokens.text,
                        );
                        fit_text(
                            painter,
                            Pos2::new(line.left() + 12.0, line.top() + 28.0),
                            row.proves,
                            theme::display(10.5),
                            alpha(tokens.muted, 0.82),
                            line.width() * 0.26,
                        );
                        let claimed_x = line.left() + line.width() * 0.30;
                        let measured_x = line.left() + line.width() * 0.62;
                        let claimed_w = line.width() * 0.28;
                        let measured_w = (line.right() - measured_x - 116.0).max(60.0);
                        fit_text(
                            painter,
                            Pos2::new(claimed_x, line.top() + 9.0),
                            &row.claimed,
                            theme::mono(10.5),
                            tokens.text_soft,
                            claimed_w,
                        );
                        fit_text(
                            painter,
                            Pos2::new(claimed_x, line.top() + 28.0),
                            row.limits,
                            theme::display(10.5),
                            alpha(tokens.muted, 0.82),
                            claimed_w,
                        );
                        fit_text(
                            painter,
                            Pos2::new(measured_x, line.top() + 9.0),
                            &row.measured.text(),
                            theme::mono(10.5),
                            color,
                            measured_w,
                        );
                        let tag = row.measured.tag();
                        let (fg, bg, edge) = badge_palette(&tokens, color);
                        let galley = painter.layout_no_wrap(tag.to_string(), theme::mono(9.5), fg);
                        let chip_rect = Rect::from_min_size(
                            Pos2::new(line.right() - galley.size().x - 28.0, line.top() + 10.0),
                            Vec2::new(galley.size().x + 16.0, 20.0),
                        );
                        widgets::pill(painter, chip_rect, bg, edge, tag, fg);
                        ui.add_space(5.0);
                    }
                });
        });
    }
}

impl Gui {
    pub fn leak_panel(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        let report = self
            .leak
            .clone()
            .unwrap_or_else(|| zero_vpn::leak::LeakReport {
                dns: zero_vpn::leak::LeakCheck::unchecked(
                    "DNS",
                    "not run yet: press Run leak test",
                ),
                ipv6: zero_vpn::leak::LeakCheck::unchecked(
                    "IPv6",
                    "not run yet: press Run leak test",
                ),
                public_ip: zero_vpn::leak::LeakCheck::unchecked(
                    "Public IP",
                    "not run yet: press Run leak test",
                ),
            });
        let running = self.leak_in_flight;
        let mut run = false;
        card_pill(
            ui,
            &tokens,
            "Leak test",
            "dials out on demand only",
            |ui| {
                ui.horizontal(|ui| {
                    if running {
                        status_pill(
                            ui,
                            "Running...",
                            tokens.accent_bright,
                            alpha(tokens.accent, 0.14),
                            alpha(tokens.accent, 0.42),
                        );
                    } else if primary(ui, &tokens, "Run leak test").clicked() {
                        run = true;
                    }
                    ui.add_space(10.0);
                    let word = match report.overall() {
                        zero_vpn::leak::Verdict::Pass => "every measured row passed",
                        zero_vpn::leak::Verdict::Fail => "a row failed",
                        zero_vpn::leak::Verdict::Unchecked => "nothing conclusive yet",
                    };
                    ui.label(
                        RichText::new(format!("{} of 3 measured · {}", report.measured(), word))
                            .font(theme::mono(10.5))
                            .color(tokens.muted),
                    );
                });
                ui.add_space(10.0);
                for (idx, check) in report.checks().iter().enumerate() {
                    let (tone, tag) = match check.verdict {
                        zero_vpn::leak::Verdict::Pass => (tokens.ok, "Pass"),
                        zero_vpn::leak::Verdict::Fail => (tokens.err, "Fail"),
                        zero_vpn::leak::Verdict::Unchecked => (tokens.muted, "Not checked"),
                    };
                    let (fg, bg, edge) = badge_palette(&tokens, tone);
                    let icon = match check.name.as_str() {
                        "DNS" => Icon::Dns,
                        "IPv6" => Icon::Globe,
                        _ => Icon::Pin,
                    };
                    detail_row(
                        ui,
                        &tokens,
                        icon,
                        &check.name,
                        &check.detail,
                        tag,
                        fg,
                        bg,
                        edge,
                        false,
                        idx < 2,
                    );
                }
                ui.add_space(6.0);
                caption(
                    ui,
                    &tokens,
                    "Asks api.ipify.org through the listener and directly, then dials one IPv6 literal both ways. DNS stays unmeasured until a resolver probe exists — the overall result can never pass on DNS evidence.",
                );
            },
        );
        if run {
            self.run_leak_test();
        }
    }

    pub fn diagnostics_screen(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        breadcrumb(ui, &tokens, "Diagnostics / Checks");
        ui.add_space(2.0);
        heading(ui, &tokens, "Diagnostics");
        ui.add_space(2.0);
        caption(
            ui,
            &tokens,
            "Local checks: listener ports, the stored profile, MTU. DNS reachability and clock skew are not measured by this window — those rows stay unrun.",
        );
        ui.add_space(12.0);
        let mut run = false;
        let mut export = false;
        ui.horizontal(|ui| {
            if primary(ui, &tokens, "Run local checks").clicked() {
                run = true;
            }
            ui.add_space(8.0);
            if secondary(ui, &tokens, "Export bundle").clicked() {
                export = true;
            }
            ui.add_space(10.0);
            ui.label(
                RichText::new(
                    self.diagnostics
                        .as_ref()
                        .map(|r| r.headline())
                        .unwrap_or_else(|| "no report yet".to_string()),
                )
                .font(theme::mono(10.5))
                .color(tokens.muted),
            );
        });
        if run {
            self.run_diagnostics();
        }
        if export {
            self.export_bundle();
        }
        ui.add_space(12.0);
        self.leak_panel(ui);
        ui.add_space(12.0);
        let rows: Vec<_> = self
            .diagnostics
            .as_ref()
            .map(|report| {
                report
                    .checks
                    .iter()
                    .map(|check| {
                        (
                            check.id.title().to_string(),
                            check.status,
                            check.detail.clone(),
                            check.fix.clone(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let height = if rows.is_empty() {
            116.0
        } else {
            ui.available_height().max(220.0)
        };
        plate_height(ui, &tokens, "Local checks", "", height, |ui| {
            let width = ui.available_width();
            let (hdr, _) = ui.allocate_exact_size(Vec2::new(width, 16.0), Sense::hover());
            let hp = ui.painter();
            hp.text(
                Pos2::new(hdr.left() + 12.0, hdr.center().y),
                Align2::LEFT_CENTER,
                "CHECK",
                theme::label(),
                tokens.muted,
            );
            hp.text(
                Pos2::new(hdr.left() + hdr.width() * 0.36, hdr.center().y),
                Align2::LEFT_CENTER,
                "OBSERVED",
                theme::label(),
                tokens.muted,
            );
            hp.text(
                Pos2::new(hdr.right() - 12.0, hdr.center().y),
                Align2::RIGHT_CENTER,
                "NEXT",
                theme::label(),
                tokens.muted,
            );
            ui.add_space(6.0);
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(Rect::from_min_size(
                        ui.cursor().min,
                        Vec2::new(width, (ui.available_height() - 10.0).max(60.0)),
                    ))
                    .layout(Layout::top_down(Align::Min)),
            );
            egui::ScrollArea::vertical()
                .id_salt("diagnostics_rows")
                .auto_shrink([false, false])
                .show(&mut child, |ui| {
                    if rows.is_empty() {
                        ui.label(
                            RichText::new(
                                "Nothing has run. Run the local checks to fill this card.",
                            )
                            .font(theme::display(12.5))
                            .color(tokens.muted),
                        );
                        return;
                    }
                    for (title, status, detail, fix) in &rows {
                        let (line, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 52.0),
                            Sense::hover(),
                        );
                        let painter = ui.painter();
                        let color = match status {
                            zeronet_tui::diagnostics::Status::Pass => tokens.ok,
                            zeronet_tui::diagnostics::Status::Warn => tokens.warn,
                            zeronet_tui::diagnostics::Status::Fail => tokens.err,
                            zeronet_tui::diagnostics::Status::Unrun => tokens.muted,
                        };
                        painter.rect_filled(line, CornerRadius::same(8), tokens.stage);
                        painter.rect_stroke(
                            line,
                            CornerRadius::same(8),
                            tokens.frame_soft(),
                            StrokeKind::Inside,
                        );
                        painter.text(
                            Pos2::new(line.left() + 12.0, line.top() + 8.0),
                            Align2::LEFT_TOP,
                            title,
                            theme::display(12.5),
                            tokens.text,
                        );
                        painter.text(
                            Pos2::new(line.left() + 12.0, line.top() + 28.0),
                            Align2::LEFT_TOP,
                            status.label(),
                            theme::mono(10.0),
                            color,
                        );
                        painter.text(
                            Pos2::new(line.left() + line.width() * 0.36, line.top() + 9.0),
                            Align2::LEFT_TOP,
                            truncate(detail, 64),
                            theme::display(11.5),
                            tokens.muted,
                        );
                        if !fix.is_empty() {
                            painter.text(
                                Pos2::new(line.right() - 12.0, line.top() + 9.0),
                                Align2::RIGHT_TOP,
                                truncate(fix, 40),
                                theme::display(11.5),
                                tokens.accent_bright,
                            );
                        }
                        ui.add_space(5.0);
                    }
                });
        });
    }
}

impl Gui {
    pub fn settings_screen(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        breadcrumb(ui, &tokens, "Settings / Preferences");
        ui.add_space(2.0);
        heading(ui, &tokens, "Settings");
        ui.add_space(2.0);
        caption(
            ui,
            &tokens,
            "Saved preferences. Each row says where it takes effect — a saved switch is not a protection applied.",
        );
        ui.add_space(12.0);
        let mut mode = self.mode;
        let mut reduced = self.reduced;
        let mut style = self.style;
        let mut compact = self.compact;
        let socks = self.settings.socks_port;
        let http = self.settings.http_port;
        let mtu = self.settings.tun_mtu;
        let database = self.db.path().display().to_string();
        egui::ScrollArea::vertical()
            .id_salt("settings_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let page_w = ui.available_width().min(860.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(page_w, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        card_pill(ui, &tokens, "Appearance", "live, not saved", |ui| {
                            ui.label(
                                RichText::new("Theme")
                                    .font(theme::display(12.5))
                                    .color(tokens.text),
                            );
                            ui.add_space(4.0);
                            segmented(
                                ui,
                                &tokens,
                                "theme",
                                &mut mode,
                                &[
                                    ("Dark", theme::Mode::Dark),
                                    ("Light", theme::Mode::Light),
                                ],
                            );
                            ui.add_space(12.0);
                            ui.label(
                                RichText::new("Motion")
                                    .font(theme::display(12.5))
                                    .color(tokens.text),
                            );
                            ui.add_space(4.0);
                            let mut motion = u8::from(reduced);
                            if segmented(
                                ui,
                                &tokens,
                                "motion",
                                &mut motion,
                                &[("Standard", 0), ("Reduced", 1)],
                            ) {
                                reduced = motion == 1;
                            }
                            ui.add_space(12.0);
                            ui.label(
                                RichText::new("Globe")
                                    .font(theme::display(12.5))
                                    .color(tokens.text),
                            );
                            ui.add_space(4.0);
                            let mut index = match style {
                                globe::Style::Wireframe => 0u8,
                                globe::Style::Ink => 1,
                                globe::Style::Off => 2,
                            };
                            if segmented(
                                ui,
                                &tokens,
                                "globe",
                                &mut index,
                                &[("Line", 0), ("Ink", 1), ("Off", 2)],
                            ) {
                                style = match index {
                                    1 => globe::Style::Ink,
                                    2 => globe::Style::Off,
                                    _ => globe::Style::Wireframe,
                                };
                            }
                            ui.add_space(12.0);
                            ui.label(
                                RichText::new("Density")
                                    .font(theme::display(12.5))
                                    .color(tokens.text),
                            );
                            ui.add_space(2.0);
                            caption(ui, &tokens, "Profile rows only.");
                            ui.add_space(4.0);
                            let mut density = u8::from(compact);
                            if segmented(
                                ui,
                                &tokens,
                                "density",
                                &mut density,
                                &[("Comfortable", 0), ("Compact", 1)],
                            ) {
                                compact = density == 1;
                            }
                        });
                        ui.add_space(12.0);
                        card_pill(
                            ui,
                            &tokens,
                            "Security & privacy",
                            "saved in shared database",
                            |ui| {
                                self.security_rows(ui);
                            },
                        );
                        ui.add_space(12.0);
                        card_pill(ui, &tokens, "Connection facts", "not settings", |ui| {
                            fact_row(
                                ui,
                                &tokens,
                                "SOCKS",
                                &format!("127.0.0.1:{socks}"),
                                tokens.text,
                                "configured port — bound state is on Overview",
                            );
                            ui.add_space(8.0);
                            fact_row(
                                ui,
                                &tokens,
                                "HTTP",
                                &format!("127.0.0.1:{http}"),
                                tokens.text,
                                "",
                            );
                            ui.add_space(8.0);
                            fact_row(
                                ui,
                                &tokens,
                                "MTU",
                                &format!("{mtu}"),
                                tokens.text,
                                "this build creates no TUN device",
                            );
                            ui.add_space(8.0);
                            fact_row(
                                ui,
                                &tokens,
                                "Database",
                                &truncate(&database, 56),
                                tokens.text,
                                "",
                            );
                            ui.add_space(8.0);
                            fact_row(
                                ui,
                                &tokens,
                                "Version",
                                &format!("v{}", env!("CARGO_PKG_VERSION")),
                                tokens.text,
                                "",
                            );
                            ui.add_space(8.0);
                            fact_row(
                                ui,
                                &tokens,
                                "Session",
                                &format_elapsed(self.started),
                                tokens.text,
                                "this window only",
                            );
                        });
                        ui.add_space(12.0);
                        card_pill(ui, &tokens, "Keyboard", "always on", |ui| {
                            for (keys, what) in [
                                ("Space", "Connect or disconnect"),
                                ("1–5", "Switch section"),
                                ("Esc", "Clear the message banner"),
                            ] {
                                ui.horizontal(|ui| {
                                    widgets::key_hint(ui, &tokens, keys);
                                    ui.add_space(8.0);
                                    ui.label(
                                        RichText::new(what)
                                            .font(theme::display(12.5))
                                            .color(tokens.muted),
                                    );
                                });
                                ui.add_space(6.0);
                            }
                        });
                        ui.add_space(12.0);
                        card(ui, &tokens, "How this window reports", "", |ui| {
                            caption(
                                ui,
                                &tokens,
                                "This window binds loopback only and has no telemetry, analytics or remote endpoint of its own. Values are measured this session, copied from the shared database, or labelled not checked.",
                            );
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                status_pill(
                                    ui,
                                    "LOOPBACK ONLY",
                                    tokens.accent_bright,
                                    alpha(tokens.accent, 0.14),
                                    alpha(tokens.accent, 0.42),
                                );
                                ui.add_space(6.0);
                                status_pill(
                                    ui,
                                    "NO TELEMETRY",
                                    tokens.accent_bright,
                                    alpha(tokens.accent, 0.14),
                                    alpha(tokens.accent, 0.42),
                                );
                                ui.add_space(6.0);
                                status_pill(
                                    ui,
                                    "UNCHECKED SAYS SO",
                                    tokens.text_soft,
                                    tokens.surface_hi,
                                    tokens.border_soft,
                                );
                            });
                        });
                    },
                );
            });
        if mode != self.mode {
            let ctx = ui.ctx().clone();
            self.set_mode(&ctx, mode);
        }
        self.reduced = reduced;
        self.style = style;
        self.compact = compact;
    }
}

impl Gui {
    /// Easter egg: the sidebar mark's fifth click opens a live test card.
    pub fn calibration_card(&mut self, ctx: &egui::Context) {
        if !self.calibration {
            return;
        }
        let tokens = self.tokens;
        let clock = self.clock;
        let reduced = self.reduced;
        let frames = self.frames;
        let profiles = self.configs.len();
        let transitions = self.machine.log().count();
        let samples = self.traffic.len();
        let uptime = mmss(self.started.elapsed().as_secs());
        let rect = ctx.content_rect();
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::unique("calibration"),
        ));
        painter.rect_filled(rect, CornerRadius::ZERO, tokens.bg);

        let mut y = rect.top();
        while y < rect.bottom() {
            painter.line_segment(
                [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
                Stroke::new(1.0, alpha(Color32::WHITE, 0.018)),
            );
            y += 4.0;
        }
        let sweep = rect.left() + (clock * 0.22 % 1.0) * rect.width();
        painter.line_segment(
            [
                Pos2::new(sweep, rect.top()),
                Pos2::new(sweep, rect.bottom()),
            ],
            Stroke::new(1.0, alpha(tokens.accent, 0.16)),
        );

        let bracket = 26.0;
        for (corner, dx, dy) in [
            (rect.left_top(), 1.0, 1.0),
            (rect.right_top(), -1.0, 1.0),
            (rect.left_bottom(), 1.0, -1.0),
            (rect.right_bottom(), -1.0, -1.0),
        ] {
            let c = Pos2::new(corner.x + 18.0 * dx, corner.y + 18.0 * dy);
            painter.line_segment(
                [c, Pos2::new(c.x + bracket * dx, c.y)],
                Stroke::new(1.0, alpha(tokens.accent, 0.5)),
            );
            painter.line_segment(
                [c, Pos2::new(c.x, c.y + bracket * dy)],
                Stroke::new(1.0, alpha(tokens.accent, 0.5)),
            );
        }

        let bars = [
            Color32::WHITE,
            Color32::from_rgb(232, 232, 40),
            Color32::from_rgb(40, 220, 230),
            Color32::from_rgb(40, 210, 90),
            Color32::from_rgb(230, 60, 220),
            Color32::from_rgb(230, 60, 50),
            Color32::from_rgb(50, 90, 230),
            Color32::from_rgb(12, 12, 14),
        ];
        let bar_w = 70.0;
        for (index, color) in bars.iter().enumerate() {
            painter.rect_filled(
                Rect::from_min_size(
                    Pos2::new(
                        rect.left() + 18.0 + bar_w * index as f32,
                        rect.bottom() - 44.0,
                    ),
                    Vec2::new(bar_w, 26.0),
                ),
                CornerRadius::ZERO,
                *color,
            );
        }
        painter.text(
            Pos2::new(rect.left() + 18.0, rect.bottom() - 52.0),
            Align2::LEFT_BOTTOM,
            "COLOUR REFERENCE · NOT A THEME SWATCH",
            theme::mono(8.0),
            alpha(tokens.muted, 0.7),
        );

        let size = 250.0_f32;
        let globe_rect = Rect::from_center_size(
            Pos2::new(rect.center().x, rect.top() + rect.height() * 0.28),
            Vec2::splat(size),
        );
        globe::render(&globe::Frame {
            painter: &painter,
            rect: globe_rect,
            camera: globe::Camera::new(14.0, clock * 14.0),
            radius: size * 0.34,
            tokens: &tokens,
            tint: tokens.accent,
            arc: tokens.accent,
            style: globe::Style::Wireframe,
            route: None,
            reveal: 0.0,
            live: false,
            t: clock,
            orbit: 1.0,
            spin: clock * 0.8,
            ripple: 2.0,
            flow: 0.0,
            reduced,
            press: 0.0,
            reticle: true,
        });

        let base = rect.center().y + 34.0;
        painter.text(
            Pos2::new(rect.center().x, base),
            Align2::CENTER_TOP,
            "C A L I B R A T I O N",
            egui::FontId::monospace(24.0),
            tokens.accent,
        );
        for (offset, text, font, color) in [
            (
                36.0,
                "you found the mark's fifth click".to_string(),
                theme::mono(11.0),
                tokens.text,
            ),
            (
                60.0,
                format!(
                    "zeronet desktop {}  ·  eframe/egui 0.37  ·  {}",
                    env!("CARGO_PKG_VERSION"),
                    std::env::consts::ARCH
                ),
                theme::mono(10.0),
                tokens.muted,
            ),
            (
                78.0,
                format!(
                    "uptime {uptime}  ·  {frames} frames  ·  {profiles} profiles  ·  {transitions} transitions  ·  {samples} samples"
                ),
                theme::mono(10.0),
                tokens.muted,
            ),
            (
                104.0,
                "no telemetry  ·  nothing leaves this machine  ·  loopback only".to_string(),
                theme::mono(10.0),
                tokens.ok,
            ),
            (
                132.0,
                "click anywhere or press esc to return".to_string(),
                theme::mono(9.0),
                alpha(tokens.muted, 0.8),
            ),
        ] {
            painter.text(
                Pos2::new(rect.center().x, base + offset),
                Align2::CENTER_TOP,
                text,
                font,
                color,
            );
        }

        if clock - self.calibration_opened > 0.35 && ctx.input(|i| i.pointer.any_click()) {
            self.calibration = false;
        }
    }
}

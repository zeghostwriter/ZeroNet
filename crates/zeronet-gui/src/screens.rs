//! The window's screens: the globe stage, the instrument column, the proof
//! rail, and the four plates behind it.

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, Layout, Pos2, Rect, RichText, Sense,
    Stroke, StrokeKind, Vec2,
};

use zeronet_tui::evidence::RowId;
use zeronet_tui::machine::Phase;

use crate::globe;
use crate::theme::{self, alpha};
use crate::widgets::{self, action, caption, corner_ticks, heading, plate, segmented, traffic_strip};
use crate::{
    display_name, format_elapsed, has_arabic, mmss, redacted, tag_color, transport_and_security,
    truncate, Gui,
};

impl Gui {
    pub fn dashboard(&mut self, ui: &mut egui::Ui) {
        let available = ui.available_size();
        let proof_h = 74.0;
        let gap = 10.0;
        let body_h = (available.y - proof_h - gap).max(320.0);
        let col_w = 372.0;
        let stage_w = (available.x - col_w - gap).max(360.0);

        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(
                Vec2::new(stage_w, body_h),
                Layout::top_down(Align::Min),
                |ui| {
                    self.stage(ui, body_h - 38.0);
                    ui.add_space(8.0);
                    self.route_row(ui);
                },
            );
            ui.add_space(gap);
            ui.allocate_ui_with_layout(
                Vec2::new(col_w, body_h),
                Layout::top_down(Align::Min),
                |ui| {
                    self.instruments(ui, body_h);
                },
            );
        });
        ui.add_space(gap);
        self.proof_rail(ui, proof_h);
    }

    pub fn stage(&mut self, ui: &mut egui::Ui, height: f32) {
        let tokens = self.tokens;
        let width = ui.available_width();
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(width, height), Sense::click_and_drag());
        let painter = ui.painter().clone();
        let phase = self.machine.phase();
        let tint = self.anim.tint.get();

        painter.rect_filled(rect, CornerRadius::same(2), tokens.stage);
        painter.rect_stroke(rect, CornerRadius::same(2), tokens.frame(), StrokeKind::Inside);
        corner_ticks(&painter, rect, alpha(tokens.border, 0.9));

        // A field grid, 44 px, so the globe sits in a measured room.
        let step = 44.0;
        let mut x = rect.left() + step;
        while x < rect.right() - 1.0 {
            painter.line_segment(
                [Pos2::new(x, rect.top()), Pos2::new(x, rect.bottom())],
                Stroke::new(1.0, alpha(tokens.border, 0.16)),
            );
            x += step;
        }
        let mut y = rect.top() + step;
        while y < rect.bottom() - 1.0 {
            painter.line_segment(
                [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
                Stroke::new(1.0, alpha(tokens.border, 0.16)),
            );
            y += step;
        }

        let radius = (rect.height() * 0.33)
            .min(rect.width() * 0.29)
            .clamp(72.0, 268.0);
        let center = Pos2::new(rect.center().x, rect.center().y - 14.0);

        // A breath of glow under the sphere.
        let mut glow = egui::Mesh::default();
        glow.colored_vertex(center, alpha(tint, 0.10));
        for k in 0..=32 {
            let angle = k as f32 / 32.0 * std::f32::consts::TAU;
            glow.colored_vertex(
                Pos2::new(
                    center.x + angle.cos() * radius * 2.1,
                    center.y + angle.sin() * radius * 2.1,
                ),
                alpha(tint, 0.0),
            );
        }
        for k in 0..32u32 {
            glow.add_triangle(0, k + 1, k + 2);
        }
        painter.add(egui::Shape::mesh(glow));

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
            ripple: if self.anim.ripple_on { self.anim.ripple } else { 2.0 },
            flow: self.flow(),
            reduced: self.reduced,
            press: self.anim.press.get(),
        });

        // The label: what the control will do, in the machine's words.
        let (label, hint) = match phase {
            Phase::Idle => (
                "BIND LISTENER".to_string(),
                "Click the globe to start. Nothing is sent until you do.",
            ),
            Phase::Stopped => (
                "BIND LISTENER".to_string(),
                "The last session is kept as a frozen frame. Click to start again.",
            ),
            Phase::Failed => (
                "RETRY".to_string(),
                "The machine failed. The reason is on the plate to the right.",
            ),
            Phase::Draining => (
                "DRAINING".to_string(),
                "The engine is winding down; the listener closes when it does.",
            ),
            _ => (
                "STOP LISTENER".to_string(),
                "Click the globe to stop and keep the final frame.",
            ),
        };
        let pill_text = format!("{}  {}", phase.glyph(), label);
        let galley = painter.layout_no_wrap(pill_text.clone(), theme::mono(11.0), tokens.text);
        let pill_rect = Rect::from_center_size(
            Pos2::new(center.x, center.y + radius + 42.0),
            Vec2::new(galley.size().x + 34.0, 26.0),
        );
        painter.rect_filled(pill_rect, CornerRadius::same(13), alpha(tokens.bg, 0.92));
        painter.rect_stroke(
            pill_rect,
            CornerRadius::same(13),
            Stroke::new(1.0, alpha(tint, 0.7)),
            StrokeKind::Inside,
        );
        painter.text(
            pill_rect.center(),
            Align2::CENTER_CENTER,
            pill_text,
            theme::mono(11.0),
            if phase == Phase::Idle {
                tokens.text
            } else {
                tint
            },
        );
        painter.text(
            Pos2::new(center.x, pill_rect.bottom() + 9.0),
            Align2::CENTER_TOP,
            hint,
            theme::mono(9.5),
            alpha(tokens.muted, 0.9),
        );

        // The plate's own labels.
        painter.text(
            rect.left_top() + Vec2::new(13.0, 10.0),
            Align2::LEFT_TOP,
            "CONNECTION",
            theme::label(),
            alpha(tokens.muted, 0.85),
        );
        // Where the sphere is pointing, along the left edge: a fact about the
        // view, and the only place the assumption is written.
        widgets::vertical(
            &painter,
            Pos2::new(rect.left() + 17.0, center.y + 92.0),
            &format!(
                "VIEW {:.1}{} {:.1}{}  ·  ASSUMED ORIGIN",
                self.cam_lat.abs(),
                if self.cam_lat >= 0.0 { "N" } else { "S" },
                self.cam_lon.abs(),
                if self.cam_lon >= 0.0 { "E" } else { "W" },
            ),
            theme::mono(8.5),
            alpha(tokens.muted, 0.55),
            -std::f32::consts::FRAC_PI_2,
        );
        painter.text(
            rect.right_bottom() + Vec2::new(-13.0, -10.0),
            Align2::RIGHT_BOTTOM,
            "DRAG TO TURN",
            theme::mono(8.5),
            alpha(tokens.muted, 0.55),
        );
        painter.text(
            rect.right_top() + Vec2::new(-13.0, 10.0),
            Align2::RIGHT_TOP,
            match phase {
                Phase::Listening | Phase::Carrying => {
                    format!("ON {}", self.machine.listener().unwrap_or("loopback"))
                }
                _ => "NO LISTENER".to_string(),
            },
            theme::label(),
            alpha(tokens.muted, 0.7),
        );

        if response.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        self.pressed = response.is_pointer_button_down_on();
        if response.dragged() {
            let delta = response.drag_delta();
            self.cam_lon -= delta.x * 0.28;
            self.cam_lat = (self.cam_lat + delta.y * 0.24).clamp(-82.0, 82.0);
            self.drag_until = self.clock + 5.0;
        }
        if response.clicked() {
            self.toggle();
        }
    }

    fn route_row(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("ROUTE")
                    .font(theme::label())
                    .color(alpha(tokens.muted, 0.9)),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new("35.7N 51.4E →")
                    .font(theme::mono(10.5))
                    .color(tokens.muted),
            );
            ui.add_space(2.0);
            let edit = egui::TextEdit::singleline(&mut self.country)
                .char_limit(2)
                .desired_width(30.0)
                .font(theme::mono(11.0))
                .hint_text("--")
                .margin(Vec2::new(4.0, 4.0));
            let response = ui.add(edit);
            if response.changed() {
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
            ui.add_space(8.0);
            if !self.country_known {
                ui.label(
                    RichText::new("unknown country code")
                        .font(theme::mono(9.0))
                        .color(tokens.err),
                );
            } else if let Some((lat, lon)) = self.declared {
                ui.label(
                    RichText::new(format!("{lat:.1}, {lon:.1} · illustration only"))
                        .font(theme::mono(9.0))
                        .color(alpha(tokens.muted, 0.8)),
                );
            } else {
                ui.label(
                    RichText::new("declare the server's country; servers are never geolocated")
                        .font(theme::mono(9.0))
                        .color(alpha(tokens.muted, 0.8)),
                );
            }
        });
    }

    pub fn instruments(&mut self, ui: &mut egui::Ui, height: f32) {
        let tokens = self.tokens;
        let phase = self.machine.phase();
        let tint = self.anim.tint.get();
        let since = mmss(self.machine.elapsed(std::time::Instant::now()).as_secs());
        // A short window gets shorter plates, not clipped ones.
        let tight = height < 600.0;
        let state_h = if tight { 112.0 } else { 128.0 };
        let listeners_h = if tight { 88.0 } else { 100.0 };
        let traffic_h = if tight { 172.0 } else { 208.0 };

        plate(ui, &tokens, "STATE", &format!("{since} in this phase"), state_h, |ui| {
            ui.label(
                RichText::new(format!("{} {}", phase.glyph(), phase.label().to_uppercase()))
                    .font(theme::mono(if tight { 17.0 } else { 20.0 }))
                    .color(tint),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(self.machine.reason())
                    .font(theme::display(11.5))
                    .color(tokens.muted),
            );
            ui.add_space(6.0);
            let up = self
                .connected_since
                .map(|at| format!("up {}", format_elapsed(at)))
                .unwrap_or_else(|| "not connected".into());
            ui.label(
                RichText::new(format!("{up}  ·  {}", self.machine.primary_action()))
                    .font(theme::mono(9.0))
                    .color(alpha(tokens.muted, 0.85)),
            );
        });
        ui.add_space(8.0);

        plate(ui, &tokens, "LISTENERS", "loopback only", listeners_h, |ui| {
            let bound = self.machine.listener().is_some();
            let ports = [
                ("SOCKS", self.settings.socks_port, bound),
                ("HTTP", self.settings.http_port, false),
            ];
            for (name, port, is_bound) in ports {
                let (row, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.0), Sense::hover());
                let painter = ui.painter();
                painter.text(
                    row.left_center(),
                    Align2::LEFT_CENTER,
                    name,
                    theme::mono(9.5),
                    tokens.muted,
                );
                painter.text(
                    row.right_center() - Vec2::new(12.0, 0.0),
                    Align2::RIGHT_CENTER,
                    format!("127.0.0.1:{port}"),
                    theme::mono(11.0),
                    tokens.text,
                );
                painter.circle_filled(
                    Pos2::new(row.right() - 3.0, row.center().y),
                    2.4,
                    if is_bound {
                        tokens.ok
                    } else {
                        alpha(tokens.muted, 0.5)
                    },
                );
            }
            if !tight {
                ui.add_space(2.0);
                ui.label(
                    RichText::new(if bound {
                        "This socket accepted a connection from this app."
                    } else {
                        "Not bound until the engine accepts on loopback."
                    })
                    .font(theme::mono(8.5))
                    .color(alpha(tokens.muted, 0.8)),
                );
            }
        });
        ui.add_space(8.0);

        plate(ui, &tokens, "TRAFFIC", "peak per column", traffic_h, |ui| {
            ui.horizontal(|ui| {
                let up = zeronet_tui::tokens::Metric::rate(self.stats.upload_speed_bps);
                let down = zeronet_tui::tokens::Metric::rate(self.stats.download_speed_bps);
                ui.label(
                    RichText::new("↑")
                        .font(theme::mono(11.0))
                        .color(tokens.accent),
                );
                ui.label(
                    RichText::new(up)
                        .font(theme::mono(12.0))
                        .color(tokens.text),
                );
                ui.add_space(10.0);
                ui.label(
                    RichText::new("↓")
                        .font(theme::mono(11.0))
                        .color(tokens.info),
                );
                ui.label(
                    RichText::new(down)
                        .font(theme::mono(12.0))
                        .color(tokens.text),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let sent = zeronet_tui::tokens::Metric::bytes(self.stats.upload_bytes, "");
                    let got = zeronet_tui::tokens::Metric::bytes(self.stats.download_bytes, "");
                    ui.label(
                        RichText::new(format!("{sent} out · {got} in"))
                            .font(theme::mono(9.0))
                            .color(alpha(tokens.muted, 0.8)),
                    );
                });
            });
            ui.add_space(6.0);
            let strip_h = ui.available_height().max(60.0);
            let _ = traffic_strip(ui, &tokens, &self.traffic, strip_h, self.clock, self.reduced);
            if matches!(
                self.traffic.state(),
                zeronet_tui::traffic::StripState::Frozen { .. }
            ) {
                ui.label(
                    RichText::new("frozen: the final frame of a stopped session")
                        .font(theme::mono(8.5))
                        .color(alpha(tokens.warn, 0.9)),
                );
            }
        });
        ui.add_space(8.0);

        let evidence_h = (ui.available_height() - 2.0).max(110.0);
        let _ = height;
        plate(
            ui,
            &tokens,
            "EVIDENCE",
            &format!("{} measured", self.ledger.tally().measured),
            evidence_h,
            |ui| {
                ui.label(
                    RichText::new(self.ledger.headline())
                        .font(theme::display(11.0))
                        .color(tokens.muted),
                );
                ui.add_space(5.0);
                let ids: &[RowId] = if evidence_h < 150.0 {
                    &[RowId::Listener, RowId::ExitIp]
                } else {
                    &[RowId::Listener, RowId::ExitIp, RowId::FirstByte]
                };
                for id in ids.iter().copied() {
                    if let Some(row) = self.ledger.row(id) {
                        let (line, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 17.0),
                            Sense::hover(),
                        );
                        let painter = ui.painter();
                        painter.text(
                            line.left_center(),
                            Align2::LEFT_CENTER,
                            row.id.title(),
                            theme::mono(9.0),
                            tokens.muted,
                        );
                        painter.text(
                            line.right_center(),
                            Align2::RIGHT_CENTER,
                            row.measured.tag(),
                            theme::mono(9.0),
                            tag_color(&tokens, &row.measured),
                        );
                    }
                }
                if evidence_h > 150.0 {
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new("03 lists what each row proves, and what it does not")
                            .font(theme::mono(8.0))
                            .color(alpha(tokens.muted, 0.7)),
                    );
                }
            },
        );
    }

    fn proof_rail(&mut self, ui: &mut egui::Ui, height: f32) {
        let tokens = self.tokens;
        let width = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(2), tokens.surface);
        painter.rect_stroke(rect, CornerRadius::same(2), tokens.frame(), StrokeKind::Inside);
        corner_ticks(painter, rect, alpha(tokens.border, 0.9));

        let bound = self.machine.listener().map(str::to_string);
        let exit = self.exit_ip.clone();
        let first = self.first_byte_ms;
        let up = zeronet_tui::tokens::Metric::bytes(self.stats.upload_bytes, "");
        let down = zeronet_tui::tokens::Metric::bytes(self.stats.download_bytes, "");
        let cols: [(String, String, Color32, String); 4] = [
            (
                "LISTENER".into(),
                bound.clone().unwrap_or_else(|| "not bound".into()),
                if bound.is_some() {
                    tokens.ok
                } else {
                    tokens.muted
                },
                if bound.is_some() {
                    "measured this session".into()
                } else {
                    "click the globe".into()
                },
            ),
            (
                "EXIT IP".into(),
                exit.clone().unwrap_or_else(|| "not checked".into()),
                if exit.is_some() {
                    tokens.ok
                } else {
                    tokens.muted
                },
                if exit.is_some() {
                    "user-requested check".into()
                } else {
                    "run it in 03".into()
                },
            ),
            (
                "FIRST BYTE".into(),
                first
                    .map(zeronet_tui::tokens::Metric::millis)
                    .unwrap_or_else(|| "not checked".into()),
                if first.is_some() {
                    tokens.ok
                } else {
                    tokens.muted
                },
                "one test request".into(),
            ),
            (
                "MOVED".into(),
                format!("{up} ↑  {down} ↓"),
                if self.stats.upload_bytes + self.stats.download_bytes > 0 {
                    tokens.text
                } else {
                    tokens.muted
                },
                "from the engine's counters".into(),
            ),
        ];

        let cell_w = rect.width() / 4.0;
        for (index, (label, value, color, note)) in cols.iter().enumerate() {
            let cell = Rect::from_min_size(
                Pos2::new(rect.left() + cell_w * index as f32, rect.top()),
                Vec2::new(cell_w, rect.height()),
            );
            if index > 0 {
                painter.line_segment(
                    [
                        Pos2::new(cell.left(), cell.top() + 12.0),
                        Pos2::new(cell.left(), cell.bottom() - 12.0),
                    ],
                    Stroke::new(1.0, tokens.hairline),
                );
            }
            let inner = cell.shrink2(Vec2::new(15.0, 12.0));
            painter.text(
                inner.left_top(),
                Align2::LEFT_TOP,
                label.clone(),
                theme::label(),
                alpha(tokens.muted, 0.9),
            );
            painter.text(
                Pos2::new(inner.left(), inner.top() + 18.0),
                Align2::LEFT_TOP,
                value,
                theme::mono(13.0),
                *color,
            );
            painter.text(
                Pos2::new(inner.left(), inner.bottom()),
                Align2::LEFT_BOTTOM,
                note,
                theme::mono(8.5),
                alpha(tokens.muted, 0.8),
            );
        }
    }
}

// -------------------------------------------------------------- profiles ---

impl Gui {
    pub fn profiles(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        heading(ui, &tokens, "Profiles");
        caption(
            ui,
            &tokens,
            "What the database holds. A secret stays masked until you ask for three seconds of it.",
        );
        ui.add_space(10.0);

        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("filter by name, protocol or address")
                    .desired_width(280.0)
                    .font(theme::mono(11.0))
                    .margin(Vec2::new(6.0, 5.0)),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new(format!("{} stored", self.configs.len()))
                    .font(theme::mono(9.5))
                    .color(tokens.muted),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some((text, good)) = &self.notice {
                    ui.label(
                        RichText::new(text)
                            .font(theme::mono(9.5))
                            .color(if *good { tokens.ok } else { tokens.err }),
                    );
                }
            });
        });
        ui.add_space(8.0);

        let row_h = if self.compact { 34.0 } else { 44.0 };
        let list_h = (ui.available_height() * 0.46).max(180.0);
        let width = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, list_h), Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(2), tokens.surface);
        ui.painter()
            .rect_stroke(rect, CornerRadius::same(2), tokens.frame(), StrokeKind::Inside);
        corner_ticks(ui.painter(), rect, alpha(tokens.border, 0.9));
        ui.painter().text(
            rect.left_top() + Vec2::new(13.0, 10.0),
            Align2::LEFT_TOP,
            "STORED PROFILES",
            theme::label(),
            alpha(tokens.muted, 0.9),
        );
        if self.configs.iter().any(|config| has_arabic(&config.remark)) {
            ui.painter().text(
                Pos2::new(rect.right() - 13.0, rect.top() + 10.0),
                Align2::RIGHT_TOP,
                "names in Arabic script are drawn unshaped: no bidi shaper in this build",
                theme::mono(8.0),
                alpha(tokens.muted, 0.75),
            );
        }

        let needle = self.search.to_lowercase();
        let rows: Vec<usize> = self
            .configs
            .iter()
            .enumerate()
            .filter(|(_, config)| {
                needle.is_empty()
                    || config.remark.to_lowercase().contains(&needle)
                    || config.protocol.to_lowercase().contains(&needle)
                    || config.address.to_lowercase().contains(&needle)
            })
            .map(|(index, _)| index)
            .collect();

        let body = Rect::from_min_max(
            rect.min + Vec2::new(1.0, 26.0),
            rect.max - Vec2::new(1.0, 1.0),
        );
        let mut pick: Option<usize> = None;
        let mut activate: Option<i64> = None;
        {
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(body)
                    .layout(Layout::top_down(Align::Min)),
            );
            let configs = &self.configs;
            let selected = self.selected;
            egui::ScrollArea::vertical()
                .id_salt("profiles_list")
                .auto_shrink([false, false])
                .show(&mut child, |ui| {
                    if rows.is_empty() {
                        ui.add_space(14.0);
                        ui.label(
                            RichText::new("No profile matches that filter.")
                                .font(theme::mono(10.0))
                                .color(tokens.muted),
                        );
                        return;
                    }
                    for index in &rows {
                        let config = &configs[*index];
                        let (row, hit) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), row_h),
                            Sense::click(),
                        );
                        let is_selected = selected == *index;
                        let painter = ui.painter();
                        if is_selected {
                            painter.rect_filled(row, CornerRadius::ZERO, tokens.surface_hi);
                            painter.rect_filled(
                                Rect::from_min_size(row.left_top(), Vec2::new(2.0, row.height())),
                                CornerRadius::ZERO,
                                tokens.accent,
                            );
                        } else if hit.hovered() {
                            painter.rect_filled(
                                row,
                                CornerRadius::ZERO,
                                alpha(tokens.surface_hi, 0.4),
                            );
                        }
                        painter.line_segment(
                            [row.left_bottom(), row.right_bottom()],
                            Stroke::new(1.0, tokens.hairline),
                        );
                        painter.text(
                            Pos2::new(row.left() + 12.0, row.center().y),
                            Align2::LEFT_CENTER,
                            format!("{:02}", index + 1),
                            theme::mono(10.0),
                            alpha(tokens.muted, 0.7),
                        );
                        painter.text(
                            Pos2::new(row.left() + 42.0, row.center().y - 7.0),
                            Align2::LEFT_CENTER,
                            &display_name(&config.remark),
                            theme::display(12.5),
                            tokens.text,
                        );
                        painter.text(
                            Pos2::new(row.left() + 42.0, row.center().y + 7.0),
                            Align2::LEFT_CENTER,
                            format!(
                                "{}  ·  {}:{}",
                                config.protocol.to_uppercase(),
                                config.address,
                                config.port
                            ),
                            theme::mono(9.0),
                            alpha(tokens.muted, 0.9),
                        );
                        if config.is_active {
                            painter.text(
                                Pos2::new(row.right() - 14.0, row.center().y),
                                Align2::RIGHT_CENTER,
                                "ACTIVE",
                                theme::mono(8.5),
                                tokens.ok,
                            );
                        } else if hit.hovered() {
                            painter.text(
                                Pos2::new(row.right() - 14.0, row.center().y),
                                Align2::RIGHT_CENTER,
                                "double-click to set active",
                                theme::mono(8.5),
                                tokens.accent,
                            );
                        }
                        if hit.clicked() {
                            pick = Some(*index);
                        }
                        if hit.double_clicked() {
                            activate = Some(config.id);
                        }
                    }
                });
        }
        if let Some(index) = pick {
            self.selected = index;
        }
        if let Some(id) = activate {
            match self.db.set_active_config(id) {
                Ok(()) => {
                    self.configs = self.db.get_configs().unwrap_or_default();
                    self.notice("That profile is what the globe connects with.", true);
                }
                Err(error) => self.notice(format!("Could not save: {error}"), false),
            }
        }

        ui.add_space(8.0);

        // Detail: what the app knows, and what it does not.
        let Some(profile) = self.profile().cloned() else {
            return;
        };
        let (transport, security) = transport_and_security(&profile.raw_content);
        let detail_h = (ui.available_height() - 4.0).max(150.0);
        let width = ui.available_width();
        let (detail, _) = ui.allocate_exact_size(Vec2::new(width, detail_h), Sense::hover());
        let painter = ui.painter();
        painter.rect_filled(detail, CornerRadius::same(2), tokens.surface);
        painter.rect_stroke(detail, CornerRadius::same(2), tokens.frame(), StrokeKind::Inside);
        corner_ticks(painter, detail, alpha(tokens.border, 0.9));
        painter.text(
            detail.left_top() + Vec2::new(13.0, 10.0),
            Align2::LEFT_TOP,
            "PROFILE DETAIL",
            theme::label(),
            alpha(tokens.muted, 0.9),
        );

        let facts = [
            ("REMARK", display_name(&profile.remark)),
            ("PROTOCOL", profile.protocol.to_uppercase()),
            ("ENDPOINT", format!("{}:{}", profile.address, profile.port)),
            ("TRANSPORT", transport.to_uppercase()),
            ("SECURITY", security.to_uppercase()),
            ("ORIGIN", profile.origin.to_uppercase()),
            (
                "LAST USED",
                profile
                    .last_used
                    .map(crate::date_utc)
                    .unwrap_or_else(|| "never".into()),
            ),
        ];
        let mut y = detail.top() + 30.0;
        for (label, value) in facts {
            painter.text(
                Pos2::new(detail.left() + 14.0, y),
                Align2::LEFT_TOP,
                label,
                theme::label(),
                alpha(tokens.muted, 0.85),
            );
            painter.text(
                Pos2::new(detail.left() + 96.0, y - 1.0),
                Align2::LEFT_TOP,
                value,
                theme::mono(10.5),
                tokens.text,
            );
            y += 19.0;
        }

        painter.text(
            Pos2::new(detail.right() - 14.0, detail.top() + 48.0),
            Align2::RIGHT_TOP,
            "THE CONFIG, AS STORED",
            theme::label(),
            alpha(tokens.muted, 0.7),
        );
        let revealed = self.clock < self.reveal_until;
        let text = if revealed {
            profile.raw_content.clone()
        } else {
            redacted(&profile.raw_content)
        };
        let area = Rect::from_min_max(
            Pos2::new(detail.left() + 14.0, detail.top() + 168.0),
            Pos2::new(detail.right() - 14.0, detail.bottom() - 12.0),
        );
        {
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(area)
                    .layout(Layout::top_down(Align::Min)),
            );
            egui::ScrollArea::vertical()
                .id_salt("profile_config")
                .auto_shrink([false, false])
                .show(&mut child, |ui| {
                    ui.label(
                        RichText::new(text)
                            .font(theme::mono(9.5))
                            .color(if revealed { tokens.warn } else { tokens.muted }),
                    );
                });
        }

        let button_rect = Rect::from_min_size(
            Pos2::new(detail.right() - 130.0, detail.top() + 20.0),
            Vec2::new(116.0, 22.0),
        );
        let hit = ui.interact(button_rect, egui::Id::unique("reveal"), Sense::click());
        let label = if revealed {
            format!("hides in {:.1}s", (self.reveal_until - self.clock).max(0.0))
        } else {
            "reveal 3 s".to_string()
        };
        widgets::pill(
            ui.painter(),
            button_rect,
            if hit.hovered() {
                tokens.surface_hi
            } else {
                tokens.bg
            },
            alpha(
                if revealed {
                    tokens.warn
                } else {
                    tokens.accent_dim
                },
                0.8,
            ),
            &label,
            if revealed { tokens.warn } else { tokens.muted },
        );
        if hit.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        if hit.clicked() {
            if revealed {
                self.reveal_until = 0.0;
            } else {
                self.reveal_until = self.clock + 3.0;
            }
        }
    }
}

// ---------------------------------------------------------------- ledger ---

impl Gui {
    pub fn ledger_screen(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        heading(ui, &tokens, "Evidence");
        caption(
            ui,
            &tokens,
            "Claimed is what the profile says. Measured is what this session watched happen. There is no third column.",
        );
        ui.add_space(10.0);

        let mut check = false;
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(self.ledger.headline())
                    .font(theme::mono(10.5))
                    .color(tokens.text),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if action(ui, &tokens, "check exit ip", false).clicked() {
                    check = true;
                }
                ui.label(
                    RichText::new(if self.exit_in_flight {
                        "checking, one request"
                    } else {
                        "one request, through the listener"
                    })
                    .font(theme::mono(8.5))
                    .color(alpha(tokens.muted, 0.8)),
                );
            });
        });
        if check {
            self.run_exit_check();
        }
        ui.add_space(8.0);

        let width = ui.available_width();
        let height = ui.available_height();
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(2), tokens.surface);
        painter.rect_stroke(rect, CornerRadius::same(2), tokens.frame(), StrokeKind::Inside);
        corner_ticks(painter, rect, alpha(tokens.border, 0.9));

        // Column heads.
        for (x, label, anchor) in [
            (14.0, "ROW / WHAT IT PROVES", Align2::LEFT_TOP),
            (rect.width() * 0.28, "CLAIMED", Align2::LEFT_TOP),
            (rect.width() * 0.55, "MEASURED / WHAT IT DOES NOT", Align2::LEFT_TOP),
        ] {
            painter.text(
                Pos2::new(rect.left() + x, rect.top() + 10.0),
                anchor,
                label,
                theme::label(),
                tokens.muted,
            );
        }
        painter.text(
            Pos2::new(rect.right() - 14.0, rect.top() + 10.0),
            Align2::RIGHT_TOP,
            "STATUS",
            theme::label(),
            tokens.muted,
        );

        let body = Rect::from_min_max(
            rect.min + Vec2::new(1.0, 28.0),
            rect.max - Vec2::new(1.0, 1.0),
        );
        {
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(body)
                    .layout(Layout::top_down(Align::Min)),
            );
            let rows = self.ledger.rows().to_vec();
            egui::ScrollArea::vertical()
                .id_salt("ledger_rows")
                .auto_shrink([false, false])
                .show(&mut child, |ui| {
                    for row in rows {
                        let (line, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 56.0),
                            Sense::hover(),
                        );
                        let painter = ui.painter();
                        painter.line_segment(
                            [line.left_bottom(), line.right_bottom()],
                            Stroke::new(1.0, tokens.hairline),
                        );
                        painter.text(
                            Pos2::new(line.left() + 14.0, line.top() + 9.0),
                            Align2::LEFT_TOP,
                            row.id.title(),
                            theme::mono(10.0),
                            tokens.text,
                        );
                        painter.text(
                            Pos2::new(line.left() + 14.0, line.top() + 24.0),
                            Align2::LEFT_TOP,
                            truncate(row.proves, 74),
                            theme::mono(8.0),
                            alpha(tokens.muted, 0.75),
                        );
                        painter.text(
                            Pos2::new(line.left() + line.width() * 0.28, line.top() + 9.0),
                            Align2::LEFT_TOP,
                            truncate(&row.claimed, 46),
                            theme::mono(9.5),
                            tokens.muted,
                        );
                        painter.text(
                            Pos2::new(line.left() + line.width() * 0.55, line.top() + 8.0),
                            Align2::LEFT_TOP,
                            truncate(&row.measured.text(), 66),
                            theme::mono(10.0),
                            tag_color(&tokens, &row.measured),
                        );
                        painter.text(
                            Pos2::new(line.left() + line.width() * 0.55, line.top() + 24.0),
                            Align2::LEFT_TOP,
                            truncate(row.limits, 74),
                            theme::mono(8.0),
                            alpha(tokens.muted, 0.75),
                        );
                        painter.text(
                            Pos2::new(line.right() - 14.0, line.top() + 9.0),
                            Align2::RIGHT_TOP,
                            row.measured.tag(),
                            theme::mono(9.0),
                            tag_color(&tokens, &row.measured),
                        );
                    }
                });
        }
    }
}

// ----------------------------------------------------------- diagnostics ---

impl Gui {
    pub fn diagnostics_screen(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        heading(ui, &tokens, "Diagnostics");
        caption(
            ui,
            &tokens,
            "Local checks only: ports, the profile, DNS reachability, MTU, clock. Nothing leaves the machine.",
        );
        ui.add_space(10.0);

        let mut run = false;
        let mut export = false;
        ui.horizontal(|ui| {
            if action(ui, &tokens, "run local checks", true).clicked() {
                run = true;
            }
            ui.add_space(8.0);
            if action(ui, &tokens, "export bundle", false).clicked() {
                export = true;
            }
            ui.add_space(8.0);
            ui.label(
                RichText::new(
                    self.diagnostics
                        .as_ref()
                        .map(|report| report.headline())
                        .unwrap_or_else(|| "no report yet".into()),
                )
                .font(theme::mono(9.5))
                .color(tokens.muted),
            );
        });
        if run {
            self.run_diagnostics();
        }
        if export {
            self.export_bundle();
        }
        ui.add_space(10.0);

        let width = ui.available_width();
        let height = ui.available_height();
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(2), tokens.surface);
        painter.rect_stroke(rect, CornerRadius::same(2), tokens.frame(), StrokeKind::Inside);
        corner_ticks(painter, rect, alpha(tokens.border, 0.9));
        for (x, label) in [
            (14.0, "CHECK"),
            (rect.width() * 0.36, "OBSERVED"),
        ] {
            painter.text(
                Pos2::new(rect.left() + x, rect.top() + 10.0),
                Align2::LEFT_TOP,
                label,
                theme::label(),
                tokens.muted,
            );
        }
        painter.text(
            Pos2::new(rect.right() - 14.0, rect.top() + 10.0),
            Align2::RIGHT_TOP,
            "NEXT",
            theme::label(),
            tokens.muted,
        );

        let rows: Vec<(String, zeronet_tui::diagnostics::Status, String, String)> = self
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

        let body = Rect::from_min_max(
            rect.min + Vec2::new(1.0, 28.0),
            rect.max - Vec2::new(1.0, 1.0),
        );
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(body)
                .layout(Layout::top_down(Align::Min)),
        );
        egui::ScrollArea::vertical()
            .id_salt("diagnostics_rows")
            .auto_shrink([false, false])
            .show(&mut child, |ui| {
                if rows.is_empty() {
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new("Nothing has run. Run the checks to fill this plate.")
                            .font(theme::mono(10.5))
                            .color(tokens.muted),
                    );
                    return;
                }
                for (title, status, detail, fix) in rows {
                    let (line, _) = ui.allocate_exact_size(
                        Vec2::new(ui.available_width(), 40.0),
                        Sense::hover(),
                    );
                    let painter = ui.painter();
                    painter.line_segment(
                        [line.left_bottom(), line.right_bottom()],
                        Stroke::new(1.0, tokens.hairline),
                    );
                    let color = match status {
                        zeronet_tui::diagnostics::Status::Pass => tokens.ok,
                        zeronet_tui::diagnostics::Status::Warn => tokens.warn,
                        zeronet_tui::diagnostics::Status::Fail => tokens.err,
                        zeronet_tui::diagnostics::Status::Unrun => tokens.muted,
                    };
                    painter.text(
                        Pos2::new(line.left() + 14.0, line.top() + 10.0),
                        Align2::LEFT_TOP,
                        title,
                        theme::mono(10.0),
                        tokens.text,
                    );
                    painter.text(
                        Pos2::new(line.left() + 14.0, line.top() + 24.0),
                        Align2::LEFT_TOP,
                        status.label(),
                        theme::mono(8.0),
                        color,
                    );
                    painter.text(
                        Pos2::new(line.left() + line.width() * 0.36, line.top() + 12.0),
                        Align2::LEFT_TOP,
                        truncate(&detail, 78),
                        theme::mono(9.5),
                        tokens.muted,
                    );
                    if !fix.is_empty() {
                        painter.text(
                            Pos2::new(line.right() - 14.0, line.top() + 12.0),
                            Align2::RIGHT_TOP,
                            truncate(&fix, 46),
                            theme::mono(9.0),
                            alpha(tokens.accent, 0.9),
                        );
                    }
                }
            });
    }
}

// -------------------------------------------------------------- settings ---

impl Gui {
    pub fn settings_screen(&mut self, ui: &mut egui::Ui) {
        let tokens = self.tokens;
        heading(ui, &tokens, "Settings");
        caption(
            ui,
            &tokens,
            "Every switch here changes what you are looking at. None of them is decorative.",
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

        ui.horizontal_top(|ui| {
            let col = (ui.available_width() - 12.0) * 0.5;
            ui.allocate_ui_with_layout(
                Vec2::new(col, ui.available_height()),
                Layout::top_down(Align::Min),
                |ui| {
                    plate(ui, &tokens, "APPEARANCE", "live", 268.0, |ui| {
                        ui.label(
                            RichText::new("Theme")
                                .font(theme::mono(9.5))
                                .color(tokens.muted),
                        );
                        ui.add_space(4.0);
                        segmented(
                            ui,
                            &tokens,
                            "theme",
                            &mut mode,
                            &[("dark", crate::theme::Mode::Dark), ("light", crate::theme::Mode::Light)],
                        );
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("Motion")
                                .font(theme::mono(9.5))
                                .color(tokens.muted),
                        );
                        ui.add_space(4.0);
                        let mut motion = u8::from(reduced);
                        if segmented::<u8>(
                            ui,
                            &tokens,
                            "motion",
                            &mut motion,
                            &[("standard", 0), ("reduced", 1)],
                        ) {
                            reduced = motion == 1;
                        }
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("Globe")
                                .font(theme::mono(9.5))
                                .color(tokens.muted),
                        );
                        ui.add_space(4.0);
                        let mut index = match style {
                            globe::Style::Wireframe => 0u8,
                            globe::Style::Ink => 1,
                            globe::Style::Off => 2,
                        };
                        if segmented::<u8>(
                            ui,
                            &tokens,
                            "globe",
                            &mut index,
                            &[("wireframe", 0), ("ink", 1), ("off", 2)],
                        ) {
                            style = match index {
                                1 => globe::Style::Ink,
                                2 => globe::Style::Off,
                                _ => globe::Style::Wireframe,
                            };
                        }
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("Density")
                                .font(theme::mono(9.5))
                                .color(tokens.muted),
                        );
                        ui.add_space(4.0);
                        let mut density = u8::from(compact);
                        if segmented::<u8>(
                            ui,
                            &tokens,
                            "density",
                            &mut density,
                            &[("comfortable", 0), ("compact", 1)],
                        ) {
                            compact = density == 1;
                        }
                    });
                    ui.add_space(10.0);
                    plate(ui, &tokens, "FACTS", "not settings", 150.0, |ui| {
                        for (label, value) in [
                            ("SOCKS", format!("127.0.0.1:{socks}")),
                            ("HTTP", format!("127.0.0.1:{http}")),
                            ("MTU", format!("{mtu} (this build draws no tunnel)")),
                            ("DATABASE", database.clone()),
                        ] {
                            let (row, _) = ui.allocate_exact_size(
                                Vec2::new(ui.available_width(), 22.0),
                                Sense::hover(),
                            );
                            let painter = ui.painter();
                            painter.text(
                                row.left_center(),
                                Align2::LEFT_CENTER,
                                label,
                                theme::label(),
                                tokens.muted,
                            );
                            painter.text(
                                row.right_center(),
                                Align2::RIGHT_CENTER,
                                truncate(&value, 52),
                                theme::mono(9.5),
                                tokens.text,
                            );
                        }
                    });
                },
            );
            ui.add_space(12.0);
            ui.allocate_ui_with_layout(
                Vec2::new(col, ui.available_height()),
                Layout::top_down(Align::Min),
                |ui| {
                    plate(ui, &tokens, "KEYS", "always on", 128.0, |ui| {
                        for (keys, what) in [
                            ("SPACE", "bind or stop the listener"),
                            ("1 — 5", "switch section"),
                            ("ESC", "close the calibration card"),
                        ] {
                            let (row, _) = ui.allocate_exact_size(
                                Vec2::new(ui.available_width(), 24.0),
                                Sense::hover(),
                            );
                            let painter = ui.painter();
                            painter.text(
                                row.left_center(),
                                Align2::LEFT_CENTER,
                                keys,
                                theme::mono(9.5),
                                tokens.accent,
                            );
                            painter.text(
                                row.right_center(),
                                Align2::RIGHT_CENTER,
                                what,
                                theme::mono(9.5),
                                tokens.muted,
                            );
                        }
                    });
                    ui.add_space(10.0);
                    plate(ui, &tokens, "HONESTY", "the spine", 132.0, |ui| {
                        ui.label(
                            RichText::new(
                                "This window binds loopback only. It has no telemetry, no analytics and no remote endpoint. Every value on the plates is measured this session, cached with its timestamp, or labelled unavailable.",
                            )
                            .font(theme::display(11.5))
                            .color(tokens.muted),
                        );
                        ui.add_space(6.0);
                        widgets::key_hint(ui, &tokens, "no fourth category");
                    });
                    ui.add_space(10.0);
                    let preview_h = ui.available_height().max(120.0);
                    plate(
                        ui,
                        &tokens,
                        "PREVIEW",
                        "the stage, at quarter size",
                        preview_h,
                        |ui| {
                            let rect = ui.max_rect();
                            let radius = (rect.height() * 0.34)
                                .min(rect.width() * 0.22)
                                .max(30.0);
                            globe::render(&globe::Frame {
                                painter: ui.painter(),
                                rect,
                                camera: globe::Camera::new(28.0, 24.0),
                                radius,
                                tokens: &tokens,
                                tint: tokens.accent,
                                arc: tokens.accent_bright,
                                style,
                                route: None,
                                reveal: 0.0,
                                live: false,
                                t: self.clock,
                                orbit: 0.0,
                                spin: self.clock * 0.3,
                                ripple: 2.0,
                                reduced: self.reduced,
                                flow: 0.0,
                                press: 0.0,
                            });
                        },
                    );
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

    /// The easter egg: the wordmark's fifth click opens a test card. Everything
    /// on it is a real fact about this process.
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
        painter.rect_filled(rect, CornerRadius::ZERO, Color32::from_rgb(5, 6, 8));

        // Scanlines and a sweeping bar: a test card, not a modal.
        let mut y = rect.top();
        while y < rect.bottom() {
            painter.line_segment(
                [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
                Stroke::new(1.0, alpha(Color32::WHITE, 0.022)),
            );
            y += 4.0;
        }
        let sweep = rect.left() + (clock * 0.22 % 1.0) * rect.width();
        painter.line_segment(
            [Pos2::new(sweep, rect.top()), Pos2::new(sweep, rect.bottom())],
            Stroke::new(1.0, alpha(tokens.accent, 0.16)),
        );

        // Corner brackets, so the card reads as a frame and not a page.
        let bracket = 26.0;
        for (corner, dx, dy) in [
            (rect.left_top(), 1.0, 1.0),
            (rect.right_top(), -1.0, 1.0),
            (rect.left_bottom(), 1.0, -1.0),
            (rect.right_bottom(), -1.0, -1.0),
        ] {
            let c = Pos2::new(
                corner.x + 18.0 * dx,
                corner.y + 18.0 * dy,
            );
            painter.line_segment([c, Pos2::new(c.x + bracket * dx, c.y)], Stroke::new(1.0, alpha(tokens.accent, 0.5)));
            painter.line_segment([c, Pos2::new(c.x, c.y + bracket * dy)], Stroke::new(1.0, alpha(tokens.accent, 0.5)));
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
                    Pos2::new(rect.left() + 18.0 + bar_w * index as f32, rect.bottom() - 44.0),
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

        // A small globe, still orthographic, turning.
        let size = 240.0_f32;
        let globe_rect = Rect::from_center_size(
            Pos2::new(rect.center().x, rect.top() + rect.height() * 0.27),
            Vec2::splat(size),
        );
        globe::render(&globe::Frame {
            painter: &painter,
            rect: globe_rect,
            camera: globe::Camera::new(14.0, clock * 14.0),
            radius: size * 0.40,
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
        });

        let base = rect.center().y + 30.0;
        painter.text(
            Pos2::new(rect.center().x, base),
            Align2::CENTER_TOP,
            "C A L I B R A T I O N",
            egui::FontId::monospace(24.0),
            tokens.accent,
        );
        for (offset, text, font, color) in [
            (
                34.0,
                "you found the wordmark's fifth click".to_string(),
                theme::mono(11.0),
                tokens.text,
            ),
            (
                58.0,
                format!(
                    "zeronet desktop {}  ·  eframe/egui 0.37  ·  {}",
                    env!("CARGO_PKG_VERSION"),
                    std::env::consts::ARCH
                ),
                theme::mono(10.0),
                tokens.muted,
            ),
            (
                76.0,
                format!(
                    "uptime {uptime}  ·  {frames} frames  ·  {profiles} profiles  ·  {transitions} transitions  ·  {samples} samples"
                ),
                theme::mono(10.0),
                tokens.muted,
            ),
            (
                102.0,
                "no telemetry  ·  nothing leaves this machine  ·  loopback only".to_string(),
                theme::mono(10.0),
                tokens.ok,
            ),
            (
                130.0,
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

        // A click closes the card, but not the click that opened it.
        if clock - self.calibration_opened > 0.35 && ctx.input(|i| i.pointer.any_click()) {
            self.calibration = false;
        }
    }
}

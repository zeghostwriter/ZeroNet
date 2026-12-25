//! v2rayN-styled desktop interface with full hotkey parity, multi-selection,
//! classic menu bar, subscription groups, right-click context menu, inline
//! server editor, and live core console — sharing the live daemon, SQLite
//! store, and settings with the ZeroNet consumer interface.

use eframe::egui::{
    self, Align, Align2, Button, Color32, CornerRadius, CursorIcon, Key, Layout, Margin, Pos2, Rect,
    RichText, Sense, Stroke, StrokeKind, Vec2,
};

use zeronet_tui::daemon::ConnectionStatus;
use zeronet_tui::db::ConfigRecord;

use crate::app::{App, LogKind};
use crate::flags::{self, ShieldGlyph};
use crate::format;
use crate::globe;
use crate::orb;
use crate::theme::{self, alpha, mix};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V2RayNCol {
    Active,
    Protocol,
    Remarks,
    Address,
    Port,
    Security,
    Delay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V2RayNFilter {
    All,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    WireGuard,
    Quic,
    Working,
}

impl V2RayNFilter {
    pub const ALL: [(V2RayNFilter, &'static str); 8] = [
        (V2RayNFilter::All, "All"),
        (V2RayNFilter::Vless, "VLESS"),
        (V2RayNFilter::Vmess, "VMess"),
        (V2RayNFilter::Trojan, "Trojan"),
        (V2RayNFilter::Shadowsocks, "SS"),
        (V2RayNFilter::WireGuard, "WG"),
        (V2RayNFilter::Quic, "HY2/TUIC"),
        (V2RayNFilter::Working, "Working"),
    ];

    pub fn matches(self, record: &ConfigRecord) -> bool {
        let proto = record.protocol.to_ascii_lowercase();
        match self {
            V2RayNFilter::All => true,
            V2RayNFilter::Vless => proto == "vless",
            V2RayNFilter::Vmess => proto == "vmess",
            V2RayNFilter::Trojan => proto == "trojan",
            V2RayNFilter::Shadowsocks => proto == "ss" || proto == "shadowsocks",
            V2RayNFilter::WireGuard => proto == "wireguard" || proto == "wg" || proto == "amnezia-wg",
            V2RayNFilter::Quic => matches!(proto.as_str(), "hysteria2" | "hysteria" | "tuic" | "juicity"),
            V2RayNFilter::Working => record.ping_ms.is_some_and(|ms| ms >= 0.0),
        }
    }
}

/// Canonical v2rayN keyboard shortcuts exposed in menus and the `F1` cheatsheet.
pub const SHORTCUTS: [(&str, &str, &str); 21] = [
    ("Server List", "Enter", "Set selected server active & connect"),
    ("Server List", "↑ / ↓ / Home / End", "Move row selection (hold Shift for range)"),
    ("Server List", "Ctrl+A", "Select all visible servers"),
    ("Server List", "Ctrl+V", "Import links / subscription / JSON from clipboard"),
    ("Server List", "Ctrl+C", "Copy share link(s) of selected servers"),
    ("Server List", "Ctrl+D", "Duplicate selected server(s)"),
    ("Server List", "F2", "Edit selected server remark inline"),
    ("Server List", "Delete / Backspace", "Delete selected server(s)"),
    ("Server List", "Ctrl+I / Ctrl+N", "Toggle Add / Import Server drawer"),
    ("Server List", "Ctrl+F", "Focus live search box"),
    ("Server List", "Ctrl+E", "Sort by latency (Delay ascending)"),
    ("Tests & Core", "Ctrl+P", "TCP Ping selected servers (or all)"),
    ("Tests & Core", "Ctrl+O / Ctrl+R", "Real through-tunnel delay test"),
    ("Tests & Core", "Ctrl+T", "Exit IP & route verification"),
    ("Tests & Core", "Ctrl+Shift+F", "Smart Fastest Connect (race endpoints)"),
    ("Tests & Core", "Space / Ctrl+Shift+C", "Connect or disconnect active server"),
    ("Proxy & UI", "Ctrl+Shift+S", "Cycle System Proxy (Off → Manual → PAC)"),
    ("Proxy & UI", "Ctrl+Shift+T", "Toggle TUN mode"),
    ("Proxy & UI", "Ctrl+Shift+R", "Cycle Routing profile"),
    ("Proxy & UI", "Ctrl+L / Ctrl+, / F5", "Toggle Logs / Settings / Refresh list"),
    ("Proxy & UI", "Ctrl+Shift+U / F1", "Switch v2rayN ↔ ZeroNet UI / Shortcuts"),
];

fn transport_summary(raw: &str) -> String {
    if let Some(label) = zeronet_tui::sharelink::transport_label(raw) {
        if !label.is_empty() {
            return label;
        }
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return String::new();
    };
    let ob = val
        .get("outbounds")
        .and_then(|o| o.as_array())
        .and_then(|a| a.first())
        .unwrap_or(&val);
    let stream = ob.get("streamSettings").unwrap_or(&serde_json::Value::Null);
    let net = stream.get("network").and_then(|v| v.as_str()).unwrap_or("");
    let sec = stream.get("security").and_then(|v| v.as_str()).unwrap_or("");
    match (net.is_empty(), sec.is_empty() || sec == "none") {
        (true, true) => String::new(),
        (false, true) => net.to_string(),
        (true, false) => sec.to_string(),
        (false, false) => format!("{net}+{sec}"),
    }
}

struct TableCols {
    x_active: f32,
    x_proto: f32,
    x_remarks: f32,
    x_addr: f32,
    x_port: f32,
    x_sec: f32,
    signal_left: f32,
    delay_right: f32,
    actions_left: f32,
}

impl TableCols {
    fn from_rect(rect: Rect) -> Self {
        let actions_left = (rect.right() - 208.0).max(rect.left() + 540.0);
        let delay_right = actions_left - 16.0;
        let signal_left = delay_right - 76.0;
        let x_active = rect.left() + 14.0;
        let x_proto = rect.left() + 38.0;
        let x_remarks = rect.left() + 114.0;
        let usable_end = (signal_left - 14.0).max(x_remarks + 240.0);
        let x_sec = (usable_end - 110.0).max(x_remarks + 160.0);
        let x_port = (x_sec - 58.0).max(x_remarks + 120.0);
        let x_addr = (x_port - 152.0).max(x_remarks + 80.0);
        Self {
            x_active,
            x_proto,
            x_remarks,
            x_addr,
            x_port,
            x_sec,
            signal_left,
            delay_right,
            actions_left,
        }
    }
}

pub fn filter_and_sort_records(
    configs: &[ConfigRecord],
    filter: V2RayNFilter,
    query: &str,
    col: V2RayNCol,
    asc: bool,
) -> Vec<ConfigRecord> {
    filter_group_and_sort(configs, None, filter, query, col, asc)
}

/// Filter by subscription/group (`None` = All, `Some(0)` = Manual/Local,
/// `Some(id)` = subscription id), protocol chip, and search query, then sort.
pub fn filter_group_and_sort(
    configs: &[ConfigRecord],
    group: Option<i64>,
    filter: V2RayNFilter,
    query: &str,
    col: V2RayNCol,
    asc: bool,
) -> Vec<ConfigRecord> {
    let q = query.trim().to_ascii_lowercase();
    let mut rows: Vec<ConfigRecord> = configs
        .iter()
        .filter(|r| match group {
            None => true,
            Some(0) => r.subscription_id.is_none(),
            Some(sub_id) => r.subscription_id == Some(sub_id),
        })
        .filter(|r| filter.matches(r))
        .filter(|r| {
            q.is_empty()
                || r.remark.to_ascii_lowercase().contains(&q)
                || r.address.to_ascii_lowercase().contains(&q)
                || r.protocol.to_ascii_lowercase().contains(&q)
                || transport_summary(&r.raw_content).to_ascii_lowercase().contains(&q)
        })
        .cloned()
        .collect();

    rows.sort_by(|a, b| {
        let ord = match col {
            V2RayNCol::Active => b.is_active.cmp(&a.is_active),
            V2RayNCol::Protocol => a.protocol.to_ascii_lowercase().cmp(&b.protocol.to_ascii_lowercase()),
            V2RayNCol::Remarks => a.remark.to_ascii_lowercase().cmp(&b.remark.to_ascii_lowercase()),
            V2RayNCol::Address => a.address.to_ascii_lowercase().cmp(&b.address.to_ascii_lowercase()),
            V2RayNCol::Port => a.port.cmp(&b.port),
            V2RayNCol::Security => transport_summary(&a.raw_content).cmp(&transport_summary(&b.raw_content)),
            V2RayNCol::Delay => {
                let da = a.ping_ms.filter(|v| *v >= 0.0).unwrap_or(f64::MAX);
                let db = b.ping_ms.filter(|v| *v >= 0.0).unwrap_or(f64::MAX);
                da.partial_cmp(&db).unwrap_or(std::cmp::Ordering::Equal)
            }
        };
        if asc { ord } else { ord.reverse() }
    });
    rows
}

fn effective_selected_ids(app: &App) -> Vec<i64> {
    if !app.v2n_selected_ids.is_empty() {
        app.v2n_selected_ids.clone()
    } else if let Some(id) = app.selected_id {
        vec![id]
    } else {
        Vec::new()
    }
}

fn move_selection(app: &mut App, visible_ids: &[i64], delta: isize, extend: bool) {
    if visible_ids.is_empty() {
        return;
    }
    let cur_idx = app
        .selected_id
        .and_then(|id| visible_ids.iter().position(|x| *x == id))
        .unwrap_or(0);
    let next_idx = if delta == isize::MIN {
        0
    } else if delta == isize::MAX {
        visible_ids.len() - 1
    } else {
        (cur_idx as isize + delta).clamp(0, (visible_ids.len() - 1) as isize) as usize
    };
    let next_id = visible_ids[next_idx];
    app.selected_id = Some(next_id);
    if extend {
        let (lo, hi) = if cur_idx <= next_idx {
            (cur_idx, next_idx)
        } else {
            (next_idx, cur_idx)
        };
        for &id in &visible_ids[lo..=hi] {
            if !app.v2n_selected_ids.contains(&id) {
                app.v2n_selected_ids.push(id);
            }
        }
    } else {
        app.v2n_selected_ids = vec![next_id];
    }
}

fn begin_inline_edit(app: &mut App, id: i64) {
    if let Some(cfg) = app.configs.iter().find(|c| c.id == id).cloned() {
        app.v2n_edit_id = Some(cfg.id);
        app.v2n_edit_remark = cfg.remark;
        app.v2n_import_open = false;
        app.v2n_settings_open = false;
    }
}

fn handle_v2rayn_hotkeys(app: &mut App, ctx: &egui::Context, visible_ids: &[i64]) {
    let wants_text = ctx.egui_wants_keyboard_input();
    let none = egui::Modifiers::NONE;
    let shift = egui::Modifiers::SHIFT;
    let cmd = egui::Modifiers::COMMAND;
    let cmd_shift = egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT);

    // Global v2rayN shortcuts that work even while a text field has focus.
    let (
        esc,
        f1,
        f5,
        ctrl_f,
        ctrl_l,
        ctrl_comma,
        ctrl_shift_s,
        ctrl_shift_t,
        ctrl_shift_r,
        ctrl_shift_f,
        ctrl_shift_c,
    ) = ctx.input_mut(|i| {
        (
            i.consume_key(none, Key::Escape),
            i.consume_key(none, Key::F1),
            i.consume_key(none, Key::F5),
            i.consume_key(cmd, Key::F),
            i.consume_key(cmd, Key::L),
            i.consume_key(cmd, Key::Comma),
            i.consume_key(cmd_shift, Key::S),
            i.consume_key(cmd_shift, Key::T),
            i.consume_key(cmd_shift, Key::R),
            i.consume_key(cmd_shift, Key::F),
            i.consume_key(cmd_shift, Key::C),
        )
    });

    if esc {
        if app.v2n_shortcuts_open {
            app.v2n_shortcuts_open = false;
        } else if app.v2n_edit_id.is_some() {
            app.v2n_edit_id = None;
        } else if app.v2n_import_open {
            app.v2n_import_open = false;
        } else if app.v2n_settings_open {
            app.v2n_settings_open = false;
        } else if !app.search.is_empty() {
            app.search.clear();
        } else if app.v2n_selected_ids.len() > 1 {
            app.v2n_selected_ids = app.selected_id.into_iter().collect();
        } else {
            app.notice = None;
            app.delete_confirm = None;
        }
        return;
    }
    if f1 {
        app.v2n_shortcuts_open = !app.v2n_shortcuts_open;
    }
    if ctrl_f {
        app.v2n_settings_open = false;
        app.v2n_focus_search = true;
    }
    if ctrl_l {
        app.v2n_logs_open = !app.v2n_logs_open;
    }
    if ctrl_comma {
        app.v2n_settings_open = !app.v2n_settings_open;
        app.v2n_import_open = false;
        app.v2n_edit_id = None;
    }
    if f5 {
        app.reload_configs();
        app.say("Reloaded profiles and subscriptions.", true);
    }
    if ctrl_shift_s {
        app.cycle_system_proxy();
    }
    if ctrl_shift_t {
        app.toggle_tun_mode();
    }
    if ctrl_shift_r {
        app.cycle_routing_profile();
    }
    if ctrl_shift_f {
        app.smart_connect();
    }
    if ctrl_shift_c {
        app.toggle();
    }

    if wants_text || app.v2n_settings_open {
        return;
    }

    // Table & server shortcuts when not typing in an input box.
    let (
        enter,
        space,
        nav,
        del,
        f2,
        question,
        ctrl_a,
        ctrl_c,
        ctrl_v,
        ctrl_d,
        ctrl_p,
        ctrl_o,
        ctrl_r,
        ctrl_t,
        ctrl_e,
        ctrl_i,
        ctrl_n,
    ) = ctx.input_mut(|i| {
        let nav = if i.consume_key(shift, Key::ArrowUp) {
            Some((-1isize, true))
        } else if i.consume_key(none, Key::ArrowUp) {
            Some((-1, false))
        } else if i.consume_key(shift, Key::ArrowDown) {
            Some((1, true))
        } else if i.consume_key(none, Key::ArrowDown) {
            Some((1, false))
        } else if i.consume_key(shift, Key::Home) {
            Some((isize::MIN, true))
        } else if i.consume_key(none, Key::Home) {
            Some((isize::MIN, false))
        } else if i.consume_key(shift, Key::End) {
            Some((isize::MAX, true))
        } else if i.consume_key(none, Key::End) {
            Some((isize::MAX, false))
        } else if i.consume_key(shift, Key::PageUp) {
            Some((-10, true))
        } else if i.consume_key(none, Key::PageUp) {
            Some((-10, false))
        } else if i.consume_key(shift, Key::PageDown) {
            Some((10, true))
        } else if i.consume_key(none, Key::PageDown) {
            Some((10, false))
        } else {
            None
        };
        (
            i.consume_key(none, Key::Enter),
            i.consume_key(none, Key::Space),
            nav,
            i.consume_key(none, Key::Delete) || i.consume_key(none, Key::Backspace),
            i.consume_key(none, Key::F2),
            i.consume_key(shift, Key::Slash) || i.consume_key(none, Key::Questionmark),
            i.consume_key(cmd, Key::A),
            i.consume_key(cmd, Key::C),
            i.consume_key(cmd, Key::V),
            i.consume_key(cmd, Key::D),
            i.consume_key(cmd, Key::P),
            i.consume_key(cmd, Key::O),
            i.consume_key(cmd, Key::R),
            i.consume_key(cmd, Key::T),
            i.consume_key(cmd, Key::E),
            i.consume_key(cmd, Key::I),
            i.consume_key(cmd, Key::N),
        )
    });

    if question {
        app.v2n_shortcuts_open = !app.v2n_shortcuts_open;
    }
    if let Some((delta, extend)) = nav {
        move_selection(app, visible_ids, delta, extend);
    }

    if enter {
        if let Some(id) = app.selected_id.or_else(|| visible_ids.first().copied()) {
            app.selected_id = Some(id);
            app.activate(id);
        }
    } else if space {
        app.toggle();
    }

    if ctrl_a {
        app.v2n_selected_ids = visible_ids.to_vec();
        if app.selected_id.is_none() {
            app.selected_id = visible_ids.first().copied();
        }
        app.say(format!("Selected {} server(s).", app.v2n_selected_ids.len()), true);
    }
    if ctrl_v {
        app.paste_from_clipboard();
    }
    if ctrl_c {
        let targets = effective_selected_ids(app);
        app.copy_share_links(ctx, &targets);
    }
    if ctrl_d {
        let targets = effective_selected_ids(app);
        app.duplicate_configs(&targets);
    }
    if ctrl_p {
        let targets = effective_selected_ids(app);
        if targets.is_empty() {
            app.test_pings();
        } else {
            app.ping_targets(&targets);
        }
    }
    if ctrl_o || ctrl_r {
        let targets = effective_selected_ids(app);
        app.run_real_delay(&targets);
    }
    if ctrl_t {
        app.run_exit_check();
    }
    if ctrl_e {
        app.v2n_sort_col = V2RayNCol::Delay;
        app.v2n_sort_asc = true;
        app.say("Sorted servers by latency (Delay ▲).", true);
    }
    if ctrl_i || ctrl_n {
        app.v2n_import_open = !app.v2n_import_open;
        app.v2n_edit_id = None;
    }
    if f2 {
        if let Some(id) = app.selected_id.or_else(|| visible_ids.first().copied()) {
            begin_inline_edit(app, id);
        }
    }
    if del {
        let targets = effective_selected_ids(app);
        app.delete_configs_batch(&targets);
    }
}

pub fn draw_v2rayn(app: &mut App, root: &mut egui::Ui, ctx: &egui::Context) {
    let tokens = app.tokens;

    // Pre-compute visible rows once so keyboard shortcuts & table stay in lockstep.
    let initial_rows = filter_group_and_sort(
        &app.configs,
        app.v2n_group,
        app.v2n_filter,
        &app.search,
        app.v2n_sort_col,
        app.v2n_sort_asc,
    );
    let visible_ids: Vec<i64> = initial_rows.iter().map(|r| r.id).collect();
    handle_v2rayn_hotkeys(app, ctx, &visible_ids);

    // Classic v2rayN Top Menu Bar.
    draw_menu_bar(app, root, ctx);

    // Action command toolbar.
    egui::Panel::top("v2rayn_toolbar")
        .frame(
            egui::Frame::new()
                .fill(tokens.surface)
                .stroke(Stroke::new(1.0, tokens.border))
                .inner_margin(Margin::symmetric(14, 8)),
        )
        .show(root, |ui| {
            ui.horizontal_wrapped(|ui| {
                let live = app.is_live();
                let (conn_label, conn_fill, conn_fg) = if live {
                    ("Disconnect", tokens.err, Color32::WHITE)
                } else {
                    ("Connect", tokens.accent, tokens.on_accent)
                };
                let (conn_rect, conn_hit) =
                    ui.allocate_exact_size(Vec2::new(108.0, 28.0), Sense::click());
                if conn_hit.hovered() {
                    ctx.set_cursor_icon(CursorIcon::PointingHand);
                }
                let p = ui.painter();
                let fill = if conn_hit.hovered() {
                    mix(conn_fill, Color32::WHITE, 0.10)
                } else {
                    conn_fill
                };
                p.rect_filled(conn_rect, CornerRadius::same(8), fill);
                p.rect_stroke(
                    conn_rect,
                    CornerRadius::same(8),
                    Stroke::new(1.0, alpha(Color32::WHITE, 0.22)),
                    StrokeKind::Inside,
                );
                orb::power_glyph(
                    p,
                    Pos2::new(conn_rect.left() + 18.0, conn_rect.center().y),
                    7.5,
                    conn_fg,
                    app.orb_state(),
                );
                p.text(
                    Pos2::new(conn_rect.left() + 33.0, conn_rect.center().y),
                    Align2::LEFT_CENTER,
                    conn_label,
                    theme::display(12.5),
                    conn_fg,
                );
                if conn_hit.clicked() {
                    app.toggle();
                }

                // Smart Fastest pill with bolt glyph.
                let (fast_rect, fast_hit) =
                    ui.allocate_exact_size(Vec2::new(100.0, 28.0), Sense::click());
                if fast_hit.hovered() {
                    ctx.set_cursor_icon(CursorIcon::PointingHand);
                }
                let fp = ui.painter();
                fp.rect_filled(
                    fast_rect,
                    CornerRadius::same(8),
                    if app.smart_in_flight {
                        alpha(tokens.accent, 0.16)
                    } else if fast_hit.hovered() {
                        tokens.surface_hi
                    } else {
                        mix(tokens.surface, tokens.surface_hi, 0.5)
                    },
                );
                fp.rect_stroke(
                    fast_rect,
                    CornerRadius::same(8),
                    Stroke::new(
                        1.0,
                        if app.smart_in_flight || fast_hit.hovered() {
                            alpha(tokens.accent, 0.55)
                        } else {
                            tokens.border
                        },
                    ),
                    StrokeKind::Inside,
                );
                flags::draw_shield_glyph(
                    fp,
                    Pos2::new(fast_rect.left() + 16.0, fast_rect.center().y),
                    13.0,
                    ShieldGlyph::Bolt,
                    tokens.accent_bright,
                );
                fp.text(
                    Pos2::new(fast_rect.left() + 29.0, fast_rect.center().y),
                    Align2::LEFT_CENTER,
                    if app.smart_in_flight { "Racing…" } else { "Fastest" },
                    theme::display(11.5),
                    tokens.text,
                );
                if fast_hit.clicked() {
                    app.smart_connect();
                }
                if toolbar_btn(ui, &tokens, "Paste", false)
                    .on_hover_text("Import from clipboard (Ctrl+V)")
                    .clicked()
                {
                    app.paste_from_clipboard();
                }
                if toolbar_btn(ui, &tokens, "Import", app.v2n_import_open)
                    .on_hover_text("Add / Import Server (Ctrl+I)")
                    .clicked()
                {
                    app.v2n_import_open = !app.v2n_import_open;
                    app.v2n_settings_open = false;
                    app.v2n_edit_id = None;
                }
                let ping_label = if app.ping_in_flight > 0 {
                    format!("Ping ({})…", app.ping_in_flight)
                } else {
                    "TCP Ping".into()
                };
                if toolbar_btn(ui, &tokens, &ping_label, app.ping_in_flight > 0)
                    .on_hover_text("TCP ping selected or all servers (Ctrl+P)")
                    .clicked()
                {
                    let targets = effective_selected_ids(app);
                    if targets.len() > 1 {
                        app.ping_targets(&targets);
                    } else {
                        app.test_pings();
                    }
                }
                let real_label = if app.real_delay_in_flight {
                    "Delay…"
                } else {
                    "Real Delay"
                };
                if toolbar_btn(ui, &tokens, real_label, app.real_delay_in_flight)
                    .on_hover_text("Measure real through-tunnel delay (Ctrl+O / Ctrl+R)")
                    .clicked()
                {
                    let targets = effective_selected_ids(app);
                    app.run_real_delay(&targets);
                }

                ui.separator();

                let proxy_mode =
                    zeronet_tui::sysproxy::SystemProxyMode::parse(&app.settings.system_proxy_mode)
                        .unwrap_or_default();
                let proxy_label = format!("SysProxy: {}", proxy_mode.chip_label());
                if toolbar_btn(
                    ui,
                    &tokens,
                    &proxy_label,
                    matches!(
                        proxy_mode,
                        zeronet_tui::sysproxy::SystemProxyMode::Manual
                            | zeronet_tui::sysproxy::SystemProxyMode::Pac
                    ),
                )
                .on_hover_text("Cycle System Proxy mode (Ctrl+Shift+S)")
                .clicked()
                {
                    app.cycle_system_proxy();
                }

                if toolbar_btn(
                    ui,
                    &tokens,
                    if app.settings.tun_enabled { "TUN: On" } else { "TUN: Off" },
                    app.settings.tun_enabled,
                )
                .on_hover_text("Toggle TUN mode (Ctrl+Shift+T)")
                .clicked()
                {
                    app.toggle_tun_mode();
                }

                if toolbar_btn(ui, &tokens, "Logs", app.v2n_logs_open)
                    .on_hover_text("Toggle live console log (Ctrl+L)")
                    .clicked()
                {
                    app.v2n_logs_open = !app.v2n_logs_open;
                }
                if toolbar_btn(ui, &tokens, "Settings", app.v2n_settings_open)
                    .on_hover_text("Open Settings (Ctrl+,)")
                    .clicked()
                {
                    app.v2n_settings_open = !app.v2n_settings_open;
                    app.v2n_import_open = false;
                    app.v2n_edit_id = None;
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let (sw_rect, sw_hit) =
                        ui.allocate_exact_size(Vec2::new(124.0, 28.0), Sense::click());
                    if sw_hit.hovered() {
                        ctx.set_cursor_icon(CursorIcon::PointingHand);
                    }
                    let sp = ui.painter();
                    sp.rect_filled(
                        sw_rect,
                        CornerRadius::same(8),
                        alpha(tokens.accent, if sw_hit.hovered() { 0.22 } else { 0.14 }),
                    );
                    sp.rect_stroke(
                        sw_rect,
                        CornerRadius::same(8),
                        Stroke::new(1.0, alpha(tokens.accent, 0.55)),
                        StrokeKind::Inside,
                    );
                    flags::draw_shield_glyph(
                        sp,
                        Pos2::new(sw_rect.left() + 17.0, sw_rect.center().y),
                        14.0,
                        ShieldGlyph::Globe,
                        tokens.accent_bright,
                    );
                    sp.text(
                        Pos2::new(sw_rect.left() + 31.0, sw_rect.center().y),
                        Align2::LEFT_CENTER,
                        "ZeroNet Globe",
                        theme::display(11.5),
                        tokens.accent_bright,
                    );
                    if sw_hit
                        .on_hover_text("Switch live to ZeroNet consumer UI (Ctrl+Shift+U)")
                        .clicked()
                    {
                        app.set_ui_style("zeronet");
                    }
                });
            });
        });

    // Bottom classic v2rayN status bar with interactive Routing / System Proxy / Hotkeys strip.
    egui::Panel::bottom("v2rayn_status")
        .frame(
            egui::Frame::new()
                .fill(tokens.surface)
                .stroke(Stroke::new(1.0, tokens.border))
                .inner_margin(Margin::symmetric(14, 7)),
        )
        .show(root, |ui| {
            ui.horizontal(|ui| {
                let dot_color = match app.stats.status {
                    ConnectionStatus::Connected => tokens.ok,
                    ConnectionStatus::Connecting | ConnectionStatus::Reconnecting => tokens.accent_bright,
                    ConnectionStatus::Error => tokens.err,
                    ConnectionStatus::Disconnected => tokens.muted,
                };
                let (drect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                ui.painter().circle_filled(drect.center(), 4.0, dot_color);
                if let Some(sel) = app.selected() {
                    let cc = globe::infer_country_code(&sel.remark, &sel.address);
                    let (frect, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                    flags::draw_flag_badge(
                        ui.painter(),
                        frect.center(),
                        7.0,
                        cc.as_deref(),
                        &tokens,
                    );
                }
                let status_label = match app.stats.status {
                    ConnectionStatus::Connected => format!("Connected · {}", app.stats.active_node_name),
                    ConnectionStatus::Connecting => "Connecting…".into(),
                    ConnectionStatus::Reconnecting => "Reconnecting…".into(),
                    ConnectionStatus::Error => "Error".into(),
                    ConnectionStatus::Disconnected => app
                        .selected()
                        .map(|p| format!("Ready · {}", format::display_name(&p.remark)))
                        .unwrap_or_else(|| "Not connected".into()),
                };
                ui.label(
                    RichText::new(format::truncate(&status_label, 34))
                        .font(theme::display(12.0))
                        .color(tokens.text),
                );
                if app.v2n_selected_ids.len() > 1 {
                    ui.label(
                        RichText::new(format!("({} selected)", app.v2n_selected_ids.len()))
                            .font(theme::mono(10.0))
                            .color(tokens.accent_bright),
                    );
                }
                ui.separator();
                ui.label(
                    RichText::new(format!(
                        "SOCKS :{}   HTTP :{}",
                        app.settings.socks_port, app.settings.http_port
                    ))
                    .font(theme::mono(10.5))
                    .color(tokens.muted),
                );
                ui.separator();
                let route_name = if app.settings.routing_profile.is_empty() {
                    "Default".to_string()
                } else {
                    format::truncate(&app.settings.routing_profile, 14)
                };
                if ui
                    .add(
                        Button::new(
                            RichText::new(format!("Route: {route_name}"))
                                .font(theme::mono(10.0))
                                .color(tokens.muted),
                        )
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::NONE),
                    )
                    .on_hover_text("Cycle routing profile (Ctrl+Shift+R)")
                    .clicked()
                {
                    app.cycle_routing_profile();
                }
                ui.separator();
                ui.label(
                    RichText::new(format!(
                        "↑ {}   ↓ {}",
                        format::human_bytes(app.stats.upload_speed_bps, true),
                        format::human_bytes(app.stats.download_speed_bps, true)
                    ))
                    .font(theme::mono(10.5))
                    .color(if app.is_live() { tokens.ok } else { tokens.muted }),
                );

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let exit_label = if app.exit_in_flight {
                        "Checking exit…".to_string()
                    } else if let Some(res) = &app.exit_result {
                        format::truncate(res, 36)
                    } else {
                        "Exit IP (Ctrl+T)".to_string()
                    };
                    if ui
                        .add(
                            Button::new(RichText::new(exit_label).font(theme::mono(10.5)).color(tokens.accent_bright))
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::NONE),
                        )
                        .clicked()
                    {
                        app.run_exit_check();
                    }
                    ui.separator();
                    if ui
                        .add(
                            Button::new(RichText::new("F1 Shortcuts").font(theme::mono(10.0)).color(tokens.muted))
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::NONE),
                        )
                        .clicked()
                    {
                        app.v2n_shortcuts_open = !app.v2n_shortcuts_open;
                    }
                });
            });
        });

    // Optional collapsible live console logs panel above status bar (`Ctrl+L`).
    if app.v2n_logs_open {
        egui::Panel::bottom("v2rayn_logs")
            .resizable(true)
            .default_size(140.0)
            .min_size(90.0)
            .frame(
                egui::Frame::new()
                    .fill(tokens.bg)
                    .stroke(Stroke::new(1.0, tokens.border))
                    .inner_margin(Margin::symmetric(14, 8)),
            )
            .show(root, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("CORE & EVENT CONSOLE (Ctrl+L)").font(theme::label()).color(tokens.muted));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if toolbar_btn(ui, &tokens, "Clear", false).clicked() {
                            app.logs.clear();
                        }
                        if toolbar_btn(ui, &tokens, "Copy", false).clicked() {
                            let all = app
                                .logs
                                .iter()
                                .map(|l| l.text.as_str())
                                .collect::<Vec<_>>()
                                .join("\n");
                            let _ = app.clipboard.copy(&all);
                            ctx.copy_text(all);
                            app.say("Copied event log.", true);
                        }
                    });
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for entry in &app.logs {
                            let color = match entry.kind {
                                LogKind::Good => tokens.ok,
                                LogKind::Error => tokens.err,
                                LogKind::Info => tokens.muted,
                            };
                            ui.label(RichText::new(&entry.text).font(theme::mono(10.5)).color(color));
                        }
                    });
            });
    }

    // Main central area: either inline Settings view or v2rayN server table.
    egui::CentralPanel::default()
        .frame(
            egui::Frame::new()
                .fill(tokens.bg)
                .inner_margin(Margin::symmetric(14, 10)),
        )
        .show(root, |ui| {
            app.notice_bar(ui);

            if app.v2n_settings_open {
                ui.horizontal(|ui| {
                    if toolbar_btn(ui, &tokens, "← Back to Servers (Esc)", false).clicked() {
                        app.v2n_settings_open = false;
                    }
                    ui.label(RichText::new("Settings").strong().font(theme::display(16.0)).color(tokens.text));
                });
                ui.add_space(8.0);
                app.settings(ui, ctx);
                return;
            }

            if app.v2n_import_open {
                draw_inline_import(app, ui);
                ui.add_space(8.0);
            }

            if app.v2n_edit_id.is_some() {
                draw_inline_edit(app, ui);
                ui.add_space(8.0);
            }

            // Subscription / Group tabs strip when subscriptions exist (plus All / Manual).
            if !app.subscriptions.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    let subs = app.subscriptions.clone();
                    if group_tab_btn(ui, &tokens, "All Groups", app.v2n_group.is_none()).clicked() {
                        app.v2n_group = None;
                    }
                    if group_tab_btn(ui, &tokens, "Manual", app.v2n_group == Some(0)).clicked() {
                        app.v2n_group = Some(0);
                    }
                    for sub in subs {
                        let label = if sub.remark.trim().is_empty() {
                            format!("Sub #{}", sub.id)
                        } else {
                            format!("{} ({})", format::truncate(&sub.remark, 18), sub.node_count)
                        };
                        if group_tab_btn(ui, &tokens, &label, app.v2n_group == Some(sub.id)).clicked() {
                            app.v2n_group = Some(sub.id);
                        }
                    }
                });
                ui.add_space(6.0);
            }

            // Filter & Search bar (`Ctrl+F` focuses the TextEdit).
            ui.horizontal_wrapped(|ui| {
                for (f, label) in V2RayNFilter::ALL {
                    let selected = app.v2n_filter == f;
                    if toolbar_btn(ui, &tokens, label, selected).clicked() {
                        app.v2n_filter = f;
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let count_text = format!("{} total", app.configs.len());
                    ui.label(RichText::new(count_text).font(theme::mono(10.5)).color(tokens.muted));
                    let search_resp = ui.add(
                        egui::TextEdit::singleline(&mut app.search)
                            .id_salt("v2rayn_search_box")
                            .desired_width(230.0)
                            .hint_text("Search remarks, host, protocol… (Ctrl+F)"),
                    );
                    if app.v2n_focus_search {
                        search_resp.request_focus();
                        app.v2n_focus_search = false;
                    }
                });
            });

            ui.add_space(8.0);
            let rows = filter_group_and_sort(
                &app.configs,
                app.v2n_group,
                app.v2n_filter,
                &app.search,
                app.v2n_sort_col,
                app.v2n_sort_asc,
            );
            let row_ids: Vec<i64> = rows.iter().map(|r| r.id).collect();

            // Column header strip.
            draw_table_header(app, ui, ctx);
            ui.add_space(2.0);

            let mut activate_id: Option<i64> = None;
            let mut click_select: Option<(i64, bool, bool)> = None;
            let mut ping_ids: Option<Vec<i64>> = None;
            let mut real_delay_ids: Option<Vec<i64>> = None;
            let mut copy_ids: Option<Vec<i64>> = None;
            let mut duplicate_ids: Option<Vec<i64>> = None;
            let mut delete_ids: Option<Vec<i64>> = None;
            let mut edit_id: Option<i64> = None;
            let mut remove_dups = false;
            let mut remove_invalid = false;

            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if rows.is_empty() {
                        ui.add_space(28.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new("No matching profiles. Press Ctrl+V to paste links or Ctrl+I to import.")
                                    .font(theme::display(13.0))
                                    .color(tokens.muted),
                            );
                        });
                        return;
                    }
                    let mods = ctx.input(|i| i.modifiers);
                    for (idx, row) in rows.iter().enumerate() {
                        let is_focused = app.selected_id == Some(row.id);
                        let is_multi = app.v2n_selected_ids.contains(&row.id);
                        let is_selected = is_focused || is_multi;
                        let is_connected = app.is_live() && row.is_active;
                        let bg = if is_connected {
                            alpha(tokens.ok, 0.12)
                        } else if is_selected {
                            alpha(tokens.accent, if is_focused { 0.14 } else { 0.09 })
                        } else if idx % 2 == 0 {
                            tokens.surface
                        } else {
                            mix(tokens.surface, tokens.bg, 0.45)
                        };

                        let (rect, hit) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 38.0),
                            Sense::click(),
                        );
                        let painter = ui.painter();
                        painter.rect_filled(rect, CornerRadius::same(7), bg);
                        if is_connected || is_selected {
                            let bar_color = if is_connected { tokens.ok } else { tokens.accent };
                            painter.rect_filled(
                                Rect::from_min_size(
                                    Pos2::new(rect.left(), rect.top() + 4.0),
                                    Vec2::new(3.5, rect.height() - 8.0),
                                ),
                                CornerRadius::same(2),
                                bar_color,
                            );
                        } else if hit.hovered() {
                            painter.rect_stroke(
                                rect,
                                CornerRadius::same(7),
                                Stroke::new(1.0, tokens.border),
                                StrokeKind::Inside,
                            );
                        }
                        if hit.hovered() {
                            ctx.set_cursor_icon(CursorIcon::PointingHand);
                        }

                        // Shared column geometry matching draw_table_header pixel-for-pixel.
                        let cols = TableCols::from_rect(rect);

                        if is_connected {
                            painter.circle_filled(
                                Pos2::new(cols.x_active + 4.0, rect.center().y),
                                4.5,
                                tokens.ok,
                            );
                        } else if row.is_active {
                            painter.circle_filled(
                                Pos2::new(cols.x_active + 4.0, rect.center().y),
                                4.0,
                                tokens.accent,
                            );
                        }

                        // Tinted protocol pill badge.
                        let p_color = format::protocol_color(&tokens, &row.protocol);
                        let proto_rect = Rect::from_min_size(
                            Pos2::new(cols.x_proto, rect.center().y - 10.0),
                            Vec2::new(62.0, 20.0),
                        );
                        painter.rect_filled(proto_rect, CornerRadius::same(5), alpha(p_color, 0.14));
                        painter.rect_stroke(
                            proto_rect,
                            CornerRadius::same(5),
                            Stroke::new(0.8, alpha(p_color, 0.40)),
                            StrokeKind::Inside,
                        );
                        painter.text(
                            proto_rect.center(),
                            Align2::CENTER_CENTER,
                            format::truncate(&row.protocol.to_ascii_uppercase(), 7),
                            theme::mono(9.2),
                            p_color,
                        );

                        // Painted vector country flag + remark title.
                        let cc = globe::infer_country_code(&row.remark, &row.address);
                        flags::draw_flag_badge(
                            painter,
                            Pos2::new(cols.x_remarks + 10.0, rect.center().y),
                            9.5,
                            cc.as_deref(),
                            &tokens,
                        );
                        let remark_budget =
                            (((cols.x_addr - (cols.x_remarks + 34.0)) / 7.2) as usize).clamp(14, 42);
                        painter.text(
                            Pos2::new(cols.x_remarks + 26.0, rect.center().y),
                            Align2::LEFT_CENTER,
                            format::truncate(&format::display_name(&row.remark), remark_budget),
                            theme::display(12.5),
                            tokens.text,
                        );

                        // Endpoint address & port.
                        painter.text(
                            Pos2::new(cols.x_addr, rect.center().y),
                            Align2::LEFT_CENTER,
                            format::truncate(&row.address, 20),
                            theme::mono(10.5),
                            tokens.muted,
                        );
                        painter.text(
                            Pos2::new(cols.x_port, rect.center().y),
                            Align2::LEFT_CENTER,
                            row.port.to_string(),
                            theme::mono(10.5),
                            tokens.muted,
                        );

                        // Transport / Security chip.
                        let sec_text = transport_summary(&row.raw_content);
                        if !sec_text.is_empty() {
                            let sec_short = format::truncate(&sec_text, 13);
                            let chip_w = (sec_short.len() as f32 * 6.2 + 12.0).clamp(44.0, 98.0);
                            let chip_rect = Rect::from_min_size(
                                Pos2::new(cols.x_sec, rect.center().y - 9.5),
                                Vec2::new(chip_w, 19.0),
                            );
                            painter.rect_filled(
                                chip_rect,
                                CornerRadius::same(5),
                                alpha(tokens.surface_hi, 0.85),
                            );
                            painter.rect_stroke(
                                chip_rect,
                                CornerRadius::same(5),
                                Stroke::new(0.8, alpha(tokens.border, 0.85)),
                                StrokeKind::Inside,
                            );
                            painter.text(
                                chip_rect.center(),
                                Align2::CENTER_CENTER,
                                sec_short,
                                theme::mono(9.2),
                                mix(tokens.text, tokens.muted, 0.28),
                            );
                        }

                        // Signal strength bars + right-aligned latency cleanly clear of actions.
                        let srect = Rect::from_min_size(
                            Pos2::new(cols.signal_left, rect.center().y - 5.5),
                            Vec2::new(18.0, 11.0),
                        );
                        flags::draw_signal_bars(painter, srect, row.ping_ms, &tokens);
                        let ping_color = format::latency_color(&tokens, row.ping_ms);
                        let ping_str = row
                            .ping_ms
                            .filter(|v| *v >= 0.0)
                            .map(|v| format!("{v:.0} ms"))
                            .unwrap_or_else(|| "—".into());
                        painter.text(
                            Pos2::new(cols.delay_right, rect.center().y),
                            Align2::RIGHT_CENTER,
                            ping_str,
                            theme::mono(10.5),
                            ping_color,
                        );

                        // Inline action buttons in reserved right-edge column.
                        let actions_rect = Rect::from_min_max(
                            Pos2::new(cols.actions_left, rect.top() + 4.0),
                            Pos2::new(rect.right() - 6.0, rect.bottom() - 4.0),
                        );
                        let mut cell_ui = ui.new_child(egui::UiBuilder::new().max_rect(actions_rect));
                        cell_ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if row_action_btn(ui, &tokens, "Del", tokens.err).clicked() {
                                delete_ids = Some(vec![row.id]);
                            }
                            if row_action_btn(ui, &tokens, "Copy", tokens.muted).clicked() {
                                copy_ids = Some(vec![row.id]);
                            }
                            if row_action_btn(ui, &tokens, "Ping", tokens.accent_bright).clicked() {
                                ping_ids = Some(vec![row.id]);
                            }
                            if row_action_btn(ui, &tokens, if is_connected { "Live" } else { "Use" }, tokens.ok).clicked() {
                                activate_id = Some(row.id);
                            }
                        });

                        // Right-click classic v2rayN context menu.
                        let ctx_targets = if is_multi && app.v2n_selected_ids.len() > 1 {
                            app.v2n_selected_ids.clone()
                        } else {
                            vec![row.id]
                        };
                        hit.context_menu(|ui| {
                            ui.set_min_width(220.0);
                            if menu_item(ui, &tokens, "Set Active & Connect", "Enter").clicked() {
                                activate_id = Some(row.id);
                                ui.close();
                            }
                            if menu_item(ui, &tokens, "Edit Server Remark", "F2").clicked() {
                                edit_id = Some(row.id);
                                ui.close();
                            }
                            ui.separator();
                            if menu_item(ui, &tokens, "TCP Ping Selected", "Ctrl+P").clicked() {
                                ping_ids = Some(ctx_targets.clone());
                                ui.close();
                            }
                            if menu_item(ui, &tokens, "Real Delay Test", "Ctrl+O").clicked() {
                                real_delay_ids = Some(ctx_targets.clone());
                                ui.close();
                            }
                            ui.separator();
                            if menu_item(ui, &tokens, "Copy Share Link(s)", "Ctrl+C").clicked() {
                                copy_ids = Some(ctx_targets.clone());
                                ui.close();
                            }
                            if menu_item(ui, &tokens, "Duplicate Server(s)", "Ctrl+D").clicked() {
                                duplicate_ids = Some(ctx_targets.clone());
                                ui.close();
                            }
                            ui.separator();
                            if menu_item(ui, &tokens, "Remove Unreachable", "").clicked() {
                                remove_invalid = true;
                                ui.close();
                            }
                            if menu_item(ui, &tokens, "Remove Duplicates", "").clicked() {
                                remove_dups = true;
                                ui.close();
                            }
                            if menu_item(ui, &tokens, "Delete Selected", "Del").clicked() {
                                delete_ids = Some(ctx_targets.clone());
                                ui.close();
                            }
                        });

                        if hit.double_clicked() {
                            activate_id = Some(row.id);
                        } else if hit.clicked() {
                            click_select = Some((row.id, mods.command, mods.shift));
                        }
                        ui.add_space(2.0);
                    }
                });

            if let Some((id, cmd, shift)) = click_select {
                if shift {
                    if let (Some(anchor), Some(target)) = (
                        app.selected_id.and_then(|s| row_ids.iter().position(|x| *x == s)),
                        row_ids.iter().position(|x| *x == id),
                    ) {
                        let (lo, hi) = if anchor <= target { (anchor, target) } else { (target, anchor) };
                        app.v2n_selected_ids = row_ids[lo..=hi].to_vec();
                    } else {
                        app.v2n_selected_ids = vec![id];
                    }
                    app.selected_id = Some(id);
                } else if cmd {
                    if let Some(pos) = app.v2n_selected_ids.iter().position(|x| *x == id) {
                        app.v2n_selected_ids.remove(pos);
                    } else {
                        app.v2n_selected_ids.push(id);
                    }
                    app.selected_id = Some(id);
                } else {
                    app.selected_id = Some(id);
                    app.v2n_selected_ids = vec![id];
                }
            }
            if let Some(id) = activate_id {
                app.selected_id = Some(id);
                app.v2n_selected_ids = vec![id];
                app.activate(id);
            }
            if let Some(id) = edit_id {
                begin_inline_edit(app, id);
            }
            if let Some(ids) = ping_ids {
                app.ping_targets(&ids);
            }
            if let Some(ids) = real_delay_ids {
                app.run_real_delay(&ids);
            }
            if let Some(ids) = copy_ids {
                app.copy_share_links(ctx, &ids);
            }
            if let Some(ids) = duplicate_ids {
                app.duplicate_configs(&ids);
            }
            if let Some(ids) = delete_ids {
                app.delete_configs_batch(&ids);
            }
            if remove_dups {
                app.remove_duplicate_configs();
            }
            if remove_invalid {
                app.remove_invalid_configs();
            }
        });

    // Optional `F1` Keyboard Shortcuts Cheatsheet Overlay.
    if app.v2n_shortcuts_open {
        draw_shortcuts_modal(app, ctx);
    }
}

fn draw_menu_bar(app: &mut App, root: &mut egui::Ui, ctx: &egui::Context) {
    let tokens = app.tokens;
    let bar_bg = if tokens.is_dark {
        mix(tokens.bg, tokens.surface, 0.42)
    } else {
        mix(tokens.surface, tokens.surface_hi, 0.35)
    };
    egui::Panel::top("v2rayn_menubar")
        .frame(
            egui::Frame::new()
                .fill(bar_bg)
                .stroke(Stroke::new(1.0, alpha(tokens.border, 0.65)))
                .inner_margin(Margin::symmetric(12, 4)),
        )
        .show(root, |ui| {
            ui.horizontal(|ui| {
                ui.menu_button(
                    RichText::new("Servers").font(theme::display(11.5)).color(tokens.text),
                    |ui| {
                        ui.set_min_width(240.0);
                        if menu_item(ui, &tokens, "Set Active & Connect", "Enter").clicked() {
                            if let Some(id) = app.selected_id {
                                app.activate(id);
                            }
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Import from Clipboard", "Ctrl+V").clicked() {
                            app.paste_from_clipboard();
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Add / Import Server…", "Ctrl+I").clicked() {
                            app.v2n_import_open = true;
                            app.v2n_settings_open = false;
                            app.v2n_edit_id = None;
                            ui.close();
                        }
                        ui.separator();
                        if menu_item(ui, &tokens, "Edit Selected Remark", "F2").clicked() {
                            if let Some(id) = app.selected_id {
                                begin_inline_edit(app, id);
                            }
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Duplicate Selected", "Ctrl+D").clicked() {
                            let ids = effective_selected_ids(app);
                            app.duplicate_configs(&ids);
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Copy Share Link(s)", "Ctrl+C").clicked() {
                            let ids = effective_selected_ids(app);
                            app.copy_share_links(ctx, &ids);
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Select All Visible", "Ctrl+A").clicked() {
                            let rows = filter_group_and_sort(
                                &app.configs,
                                app.v2n_group,
                                app.v2n_filter,
                                &app.search,
                                app.v2n_sort_col,
                                app.v2n_sort_asc,
                            );
                            app.v2n_selected_ids = rows.iter().map(|r| r.id).collect();
                            ui.close();
                        }
                        ui.separator();
                        if menu_item(ui, &tokens, "Sort by Latency", "Ctrl+E").clicked() {
                            app.v2n_sort_col = V2RayNCol::Delay;
                            app.v2n_sort_asc = true;
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Remove Unreachable", "").clicked() {
                            app.remove_invalid_configs();
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Remove Duplicates", "").clicked() {
                            app.remove_duplicate_configs();
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Delete Selected", "Del").clicked() {
                            let ids = effective_selected_ids(app);
                            app.delete_configs_batch(&ids);
                            ui.close();
                        }
                    },
                );

                ui.menu_button(
                    RichText::new("Tests").font(theme::display(11.5)).color(tokens.text),
                    |ui| {
                        ui.set_min_width(230.0);
                        if menu_item(ui, &tokens, "TCP Ping Selected", "Ctrl+P").clicked() {
                            let ids = effective_selected_ids(app);
                            app.ping_targets(&ids);
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "TCP Ping All Servers", "").clicked() {
                            app.test_pings();
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Real Delay Test", "Ctrl+O").clicked() {
                            let ids = effective_selected_ids(app);
                            app.run_real_delay(&ids);
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Exit IP Check", "Ctrl+T").clicked() {
                            app.run_exit_check();
                            ui.close();
                        }
                        ui.separator();
                        if menu_item(ui, &tokens, "Smart Fastest Connect", "Ctrl+Shift+F").clicked() {
                            app.smart_connect();
                            ui.close();
                        }
                    },
                );

                ui.menu_button(
                    RichText::new("Subscriptions").font(theme::display(11.5)).color(tokens.text),
                    |ui| {
                        ui.set_min_width(220.0);
                        if menu_item(ui, &tokens, "Add Subscription URL…", "Ctrl+I").clicked() {
                            app.v2n_import_open = true;
                            app.v2n_settings_open = false;
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Reload List", "F5").clicked() {
                            app.reload_configs();
                            app.say("Reloaded profiles and subscriptions.", true);
                            ui.close();
                        }
                        if !app.subscriptions.is_empty() {
                            ui.separator();
                            let subs = app.subscriptions.clone();
                            for sub in subs {
                                let name = if sub.remark.trim().is_empty() {
                                    format!("Sub #{}", sub.id)
                                } else {
                                    sub.remark.clone()
                                };
                                if menu_item(ui, &tokens, &format!("Filter: {name}"), "").clicked() {
                                    app.v2n_group = Some(sub.id);
                                    ui.close();
                                }
                            }
                        }
                    },
                );

                ui.menu_button(
                    RichText::new("Routing & Proxy").font(theme::display(11.5)).color(tokens.text),
                    |ui| {
                        ui.set_min_width(240.0);
                        if menu_item(ui, &tokens, "Cycle System Proxy", "Ctrl+Shift+S").clicked() {
                            app.cycle_system_proxy();
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Toggle TUN Mode", "Ctrl+Shift+T").clicked() {
                            app.toggle_tun_mode();
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Cycle Routing Profile", "Ctrl+Shift+R").clicked() {
                            app.cycle_routing_profile();
                            ui.close();
                        }
                        ui.separator();
                        if menu_item(ui, &tokens, "Toggle Core Console", "Ctrl+L").clicked() {
                            app.v2n_logs_open = !app.v2n_logs_open;
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Settings", "Ctrl+,").clicked() {
                            app.v2n_settings_open = !app.v2n_settings_open;
                            ui.close();
                        }
                        if menu_item(ui, &tokens, "Switch to ZeroNet UI", "Ctrl+Shift+U").clicked() {
                            app.set_ui_style("zeronet");
                            ui.close();
                        }
                    },
                );

                ui.menu_button(
                    RichText::new("Help").font(theme::display(11.5)).color(tokens.text),
                    |ui| {
                        ui.set_min_width(210.0);
                        if menu_item(ui, &tokens, "Keyboard Shortcuts", "F1").clicked() {
                            app.v2n_shortcuts_open = true;
                            ui.close();
                        }
                    },
                );

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new("Enter: Connect · Ctrl+P: Ping · Ctrl+O: Real Delay · Ctrl+V: Paste · F1: All Hotkeys")
                            .font(theme::mono(9.5))
                            .color(alpha(tokens.muted, 0.78)),
                    );
                });
            });
        });
}

fn draw_inline_import(app: &mut App, ui: &mut egui::Ui) {
    let tokens = app.tokens;
    egui::Frame::new()
        .fill(tokens.surface)
        .stroke(Stroke::new(1.0, tokens.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("IMPORT LINKS / SUBSCRIPTION URL / XRAY JSON (Esc to close)")
                        .font(theme::label())
                        .color(tokens.muted),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if toolbar_btn(ui, &tokens, "Close", false).clicked() {
                        app.v2n_import_open = false;
                    }
                });
            });
            ui.add_space(6.0);
            ui.add(
                egui::TextEdit::multiline(&mut app.import_text)
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .hint_text("Paste vless://, vmess://, trojan://, ss://, https:// subscription URL, or Xray JSON…"),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        Button::new(RichText::new("Import").strong().font(theme::display(12.0)).color(tokens.on_accent))
                            .fill(tokens.accent)
                            .corner_radius(CornerRadius::same(8)),
                    )
                    .clicked()
                {
                    let text = std::mem::take(&mut app.import_text);
                    app.import_and_store(&text);
                }
                if toolbar_btn(ui, &tokens, "Paste & Import", false).clicked() {
                    app.paste_from_clipboard();
                }
            });
        });
}

fn draw_inline_edit(app: &mut App, ui: &mut egui::Ui) {
    let Some(edit_id) = app.v2n_edit_id else {
        return;
    };
    let tokens = app.tokens;
    let mut save = false;
    let mut cancel = false;
    egui::Frame::new()
        .fill(tokens.surface)
        .stroke(Stroke::new(1.0, alpha(tokens.accent, 0.55)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("EDIT SERVER REMARK (F2)").font(theme::label()).color(tokens.accent_bright));
                ui.add_space(8.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut app.v2n_edit_remark)
                        .desired_width(340.0)
                        .hint_text("Server remark…"),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    save = true;
                }
                if ui
                    .add(
                        Button::new(RichText::new("Save").strong().font(theme::display(11.5)).color(tokens.on_accent))
                            .fill(tokens.accent)
                            .corner_radius(CornerRadius::same(7)),
                    )
                    .clicked()
                {
                    save = true;
                }
                if toolbar_btn(ui, &tokens, "Cancel", false).clicked() {
                    cancel = true;
                }
            });
        });
    if save {
        let trimmed = app.v2n_edit_remark.trim().to_string();
        if !trimmed.is_empty() {
            if let Err(e) = app.db.rename_config(edit_id, &trimmed) {
                app.say(format!("Rename failed: {e}"), false);
            } else {
                app.reload_configs();
                app.say(format!("Renamed server to \"{trimmed}\"."), true);
            }
        }
        app.v2n_edit_id = None;
    } else if cancel {
        app.v2n_edit_id = None;
    }
}

fn draw_shortcuts_modal(app: &mut App, ctx: &egui::Context) {
    let tokens = app.tokens;
    let mut open = app.v2n_shortcuts_open;
    egui::Window::new("v2rayN Keyboard Shortcuts")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .fixed_size(Vec2::new(540.0, 440.0))
        .frame(
            egui::Frame::window(&ctx.global_style())
                .fill(tokens.surface)
                .stroke(Stroke::new(1.0, alpha(tokens.accent, 0.55)))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(16)),
        )
        .show(ctx, |ui| {
            ui.label(
                RichText::new("Every core v2rayN workflow works directly from the keyboard. Press Esc or F1 to close.")
                    .font(theme::display(11.5))
                    .color(tokens.muted),
            );
            ui.add_space(8.0);
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                let mut last_group = "";
                for (group, keys, desc) in SHORTCUTS {
                    if group != last_group {
                        if !last_group.is_empty() {
                            ui.add_space(8.0);
                        }
                        ui.label(RichText::new(group.to_ascii_uppercase()).font(theme::label()).color(tokens.accent_bright));
                        ui.add_space(4.0);
                        last_group = group;
                    }
                    ui.horizontal(|ui| {
                        egui::Frame::new()
                            .fill(tokens.surface_hi)
                            .stroke(Stroke::new(1.0, tokens.border))
                            .corner_radius(CornerRadius::same(5))
                            .inner_margin(Margin::symmetric(7, 2))
                            .show(ui, |ui| {
                                ui.set_min_width(134.0);
                                ui.label(RichText::new(keys).font(theme::mono(10.0)).color(tokens.text));
                            });
                        ui.add_space(8.0);
                        ui.label(RichText::new(desc).font(theme::display(11.5)).color(tokens.muted));
                    });
                    ui.add_space(2.0);
                }
            });
        });
    app.v2n_shortcuts_open = open;
}

fn draw_table_header(app: &mut App, ui: &mut egui::Ui, ctx: &egui::Context) {
    let tokens = app.tokens;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 28.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(7), tokens.surface_hi);
    let tc = TableCols::from_rect(rect);

    let cols = [
        (V2RayNCol::Active, "Act", tc.x_active - 4.0, 28.0, Align2::LEFT_CENTER, tc.x_active - 4.0),
        (V2RayNCol::Protocol, "Proto", tc.x_proto, 68.0, Align2::LEFT_CENTER, tc.x_proto),
        (V2RayNCol::Remarks, "Remarks", tc.x_remarks, (tc.x_addr - tc.x_remarks - 8.0).max(80.0), Align2::LEFT_CENTER, tc.x_remarks),
        (V2RayNCol::Address, "Address", tc.x_addr, (tc.x_port - tc.x_addr - 8.0).max(60.0), Align2::LEFT_CENTER, tc.x_addr),
        (V2RayNCol::Port, "Port", tc.x_port, 52.0, Align2::LEFT_CENTER, tc.x_port),
        (V2RayNCol::Security, "Sec/Net", tc.x_sec, (tc.signal_left - tc.x_sec - 8.0).max(64.0), Align2::LEFT_CENTER, tc.x_sec),
        (V2RayNCol::Delay, "Delay", tc.signal_left, tc.delay_right - tc.signal_left, Align2::RIGHT_CENTER, tc.delay_right),
    ];

    for (col, title, x, cw, align, text_x) in cols {
        let cell = Rect::from_min_size(Pos2::new(x, rect.top()), Vec2::new(cw.max(20.0), rect.height()));
        let hit = ui.interact(cell, ui.scope_id().with(("v2n_hdr", title)), Sense::click());
        if hit.hovered() {
            ctx.set_cursor_icon(CursorIcon::PointingHand);
        }
        let arrow = if app.v2n_sort_col == col {
            if app.v2n_sort_asc { " ▲" } else { " ▼" }
        } else {
            ""
        };
        ui.painter().text(
            Pos2::new(text_x, rect.center().y),
            align,
            format!("{title}{arrow}"),
            theme::label(),
            if app.v2n_sort_col == col { tokens.accent_bright } else { tokens.muted },
        );
        if hit.clicked() {
            if app.v2n_sort_col == col {
                app.v2n_sort_asc = !app.v2n_sort_asc;
            } else {
                app.v2n_sort_col = col;
                app.v2n_sort_asc = true;
            }
        }
    }
    ui.painter().text(
        Pos2::new(rect.right() - 10.0, rect.center().y),
        Align2::RIGHT_CENTER,
        "ACTIONS",
        theme::label(),
        alpha(tokens.muted, 0.72),
    );
}

fn menu_item(
    ui: &mut egui::Ui,
    tokens: &theme::Tokens,
    label: &str,
    shortcut: &str,
) -> egui::Response {
    let mut btn = Button::new(RichText::new(label).font(theme::display(11.5)).color(tokens.text))
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE);
    if !shortcut.is_empty() {
        btn = btn.shortcut_text(
            RichText::new(shortcut)
                .font(theme::mono(9.5))
                .color(tokens.muted),
        );
    }
    ui.add(btn)
}

fn group_tab_btn(
    ui: &mut egui::Ui,
    tokens: &theme::Tokens,
    text: &str,
    active: bool,
) -> egui::Response {
    ui.add(
        Button::new(
            RichText::new(text)
                .font(theme::display(11.0))
                .color(if active { tokens.on_accent } else { tokens.muted }),
        )
        .fill(if active { tokens.accent } else { tokens.surface })
        .stroke(Stroke::new(1.0, if active { tokens.accent } else { tokens.border }))
        .corner_radius(CornerRadius::same(6)),
    )
}

fn toolbar_btn(
    ui: &mut egui::Ui,
    tokens: &theme::Tokens,
    text: &str,
    active: bool,
) -> egui::Response {
    ui.add(
        Button::new(
            RichText::new(text)
                .font(theme::display(11.5))
                .color(if active { tokens.accent_bright } else { tokens.text }),
        )
        .fill(if active { alpha(tokens.accent, 0.16) } else { tokens.surface_hi })
        .stroke(Stroke::new(1.0, if active { alpha(tokens.accent, 0.55) } else { tokens.border }))
        .corner_radius(CornerRadius::same(7)),
    )
}

fn row_action_btn(ui: &mut egui::Ui, tokens: &theme::Tokens, text: &str, color: Color32) -> egui::Response {
    ui.add(
        Button::new(RichText::new(text).font(theme::mono(9.5)).color(color))
            .fill(alpha(tokens.surface_hi, 0.8))
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(5)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(
        id: i64,
        proto: &str,
        remark: &str,
        addr: &str,
        ping: Option<f64>,
        active: bool,
        sub: Option<i64>,
    ) -> ConfigRecord {
        ConfigRecord {
            id,
            remark: remark.into(),
            protocol: proto.into(),
            address: addr.into(),
            port: 443,
            raw_content: r#"{"streamSettings":{"network":"ws","security":"tls"}}"#.into(),
            is_active: active,
            subscription_id: sub,
            ping_ms: ping,
            last_used: None,
            origin: "user".into(),
            excluded: false,
        }
    }

    #[test]
    fn filters_and_sorts_v2rayn_rows_correctly() {
        let rows = vec![
            sample(1, "vless", "DE Edge", "de.example", Some(90.0), false, None),
            sample(2, "vmess", "NL WS", "nl.example", Some(240.0), true, Some(7)),
            sample(3, "trojan", "US Slow", "us.example", None, false, Some(7)),
        ];

        assert_eq!(filter_and_sort_records(&rows, V2RayNFilter::Vless, "", V2RayNCol::Delay, true).len(), 1);
        assert_eq!(filter_and_sort_records(&rows, V2RayNFilter::Working, "", V2RayNCol::Delay, true).len(), 2);

        let by_delay = filter_and_sort_records(&rows, V2RayNFilter::All, "", V2RayNCol::Delay, true);
        assert_eq!(by_delay.iter().map(|r| r.id).collect::<Vec<_>>(), vec![1, 2, 3]);

        let by_active = filter_and_sort_records(&rows, V2RayNFilter::All, "", V2RayNCol::Active, true);
        assert_eq!(by_active[0].id, 2);

        // Subscription/group filtering.
        let manual = filter_group_and_sort(&rows, Some(0), V2RayNFilter::All, "", V2RayNCol::Delay, true);
        assert_eq!(manual.iter().map(|r| r.id).collect::<Vec<_>>(), vec![1]);
        let sub7 = filter_group_and_sort(&rows, Some(7), V2RayNFilter::All, "", V2RayNCol::Delay, true);
        assert_eq!(sub7.iter().map(|r| r.id).collect::<Vec<_>>(), vec![2, 3]);
    }

    #[test]
    fn shortcuts_catalog_covers_core_v2rayn_keys() {
        let joined: String = SHORTCUTS.iter().map(|(_, k, _)| *k).collect::<Vec<_>>().join(" ");
        for key in ["Enter", "Ctrl+A", "Ctrl+V", "Ctrl+C", "Ctrl+D", "Ctrl+P", "Ctrl+O", "Ctrl+T", "Ctrl+E", "Ctrl+F", "F2", "F1", "Ctrl+Shift+S", "Ctrl+Shift+T", "Ctrl+Shift+U"] {
            assert!(joined.contains(key), "missing shortcut {key}");
        }
    }
}

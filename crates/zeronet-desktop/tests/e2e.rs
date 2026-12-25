//! End-to-end tests for ZeroNet Desktop (pure native Rust UI + live daemon +
//! SQLite persistence + protocol/proxy traffic + smart connect).

use std::time::Duration;

use eframe::egui;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeronet_desktop::app::{smart_pick_fastest, App, Launch, Tab};
use zeronet_desktop::globe::GlobeStyle;
use zeronet_tui::daemon::{ConnectionStatus, EngineOptions};
use zeronet_tui::db::Database;

fn test_ports(offset: u16) -> (u16, u16) {
    let slot = (std::process::id() % 500) as u16;
    let base = 22_000 + slot * 16 + offset;
    (base, base + 1)
}

fn freedom_json(tag: &str) -> String {
    serde_json::json!({
        "outbounds": [{
            "tag": tag,
            "protocol": "freedom"
        }]
    })
    .to_string()
}

fn raw_input_sized(w: f32, h: f32) -> egui::RawInput {
    egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(w, h))),
        ..Default::default()
    }
}

fn render_frame(ctx: &egui::Context, app: &mut App, w: f32, h: f32) -> usize {
    let mut out = ctx.run_ui(raw_input_sized(w, h), |ui| app.render_ui(ui, ctx));
    let shapes = out.shapes.len();
    out.textures_delta.clear();
    shapes
}

#[test]
fn e2e_daemon_proxy_connect_transfer_and_hotswap() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let db = Database::open_temporary("e2e-proxy-transfer").expect("temp db");
    let (socks_port, http_port) = test_ports(0);
    let mut settings = db.load_settings();
    settings.tun_enabled = false;
    settings.socks_port = socks_port;
    settings.http_port = http_port;
    db.save_settings(&settings).expect("save settings");

    let id1 = db
        .insert_config("Echo Primary", "freedom", "127.0.0.1", 0, &freedom_json("proxy"), None)
        .expect("insert 1");
    let id2 = db
        .insert_config("Echo Backup", "freedom", "127.0.0.1", 0, &freedom_json("proxy-2"), None)
        .expect("insert 2");
    db.set_active_config(id1).expect("set active");

    let mut app = App::new_headless(db.clone(), Launch::default());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    // Start a real loopback echo server to verify traffic passes end-to-end through SOCKS5.
    let echo_addr = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    });

    let opts = EngineOptions {
        socks_port,
        http_port,
        ..EngineOptions::default()
    };
    let daemon = app.daemon().clone();
    rt.block_on(daemon.connect(freedom_json("proxy"), "Echo Primary".into(), opts.clone()))
        .expect("connect");

    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    loop {
        app.poll_once();
        if app.stats().status == ConnectionStatus::Connected {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "daemon did not reach Connected in time: {:?}",
            app.stats().error_msg
        );
        std::thread::sleep(Duration::from_millis(40));
    }

    // Perform a real SOCKS5 connection and byte round-trip through the live local proxy.
    let echoed = rt.block_on(async {
        let mut s = TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .expect("connect socks5");
        // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).await.unwrap();
        assert_eq!(greet, [0x05, 0x00]);

        // CONNECT 127.0.0.1:<echo_addr.port()>
        let ip = match echo_addr.ip() {
            std::net::IpAddr::V4(v4) => v4.octets(),
            _ => unreachable!(),
        };
        let port_be = echo_addr.port().to_be_bytes();
        let req = [
            0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], port_be[0], port_be[1],
        ];
        s.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x00, "SOCKS5 CONNECT failed: {reply:?}");

        let payload = b"ZeroNet-E2E-Payload\n";
        s.write_all(payload).await.unwrap();
        let mut back = vec![0u8; payload.len()];
        s.read_exact(&mut back).await.unwrap();
        back
    });
    assert_eq!(echoed, b"ZeroNet-E2E-Payload\n");

    // Hot-swap to second node without dropping proxy capability.
    rt.block_on(daemon.switch_node(freedom_json("proxy-2"), "Echo Backup".into(), opts))
        .expect("switch_node");
    let _ = db.set_active_config(id2);

    std::thread::sleep(Duration::from_millis(200));
    app.poll_once();
    assert_eq!(app.stats().status, ConnectionStatus::Connected);

    app.shutdown_daemon();

    let still_accepting = rt.block_on(async {
        tokio::time::timeout(
            Duration::from_millis(250),
            TcpStream::connect(("127.0.0.1", socks_port)),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
    });
    assert!(!still_accepting, "SOCKS port should be closed after shutdown");
}

#[test]
fn e2e_smart_connect_races_and_picks_live_endpoint() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");

    let (dead_port1, dead_port2, live_port) = rt.block_on(async {
        let d1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p1 = d1.local_addr().unwrap().port();
        drop(d1);

        let d2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2 = d2.local_addr().unwrap().port();
        drop(d2);

        let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lp = live.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if live.accept().await.is_err() {
                    break;
                }
            }
        });
        (p1, p2, lp)
    });

    let db = Database::open_temporary("e2e-smart-connect").expect("temp db");
    db.insert_config("Dead-1", "vless", "127.0.0.1", dead_port1, "{}", None)
        .unwrap();
    let live_id = db
        .insert_config("DE-01 Live", "vless", "127.0.0.1", live_port, "{}", None)
        .unwrap();
    db.insert_config("Dead-2", "trojan", "127.0.0.1", dead_port2, "{}", None)
        .unwrap();

    let configs = db.get_configs().unwrap();
    let picked = rt.block_on(smart_pick_fastest(&configs, Duration::from_millis(800)));
    assert_eq!(picked, Some(live_id));
}

#[test]
fn e2e_dual_ui_styles_live_switch_and_persistence() {
    let db = Database::open_temporary("e2e-dual-ui").expect("temp db");
    let mut app = App::new_headless(
        db.clone(),
        Launch {
            seed_demo: true,
            ..Launch::default()
        },
    );

    let ctx = egui::Context::default();

    // 1. Render ZeroNet consumer UI across all tabs, globe styles, and themes.
    app.set_ui_style("zeronet");
    for (style, _) in GlobeStyle::ALL {
        app.set_globe_style(style.as_key());
        app.goto_tab(Tab::Home);
        assert!(render_frame(&ctx, &mut app, 1180.0, 760.0) > 0);
    }
    for tab in [Tab::Profiles, Tab::Activity, Tab::Settings] {
        app.goto_tab(tab);
        assert!(render_frame(&ctx, &mut app, 1180.0, 760.0) > 0);
    }
    app.apply_theme_key(&ctx, "paper");
    app.goto_tab(Tab::Home);
    assert!(render_frame(&ctx, &mut app, 960.0, 640.0) > 0);

    // 2. Switch live to v2rayN style and render server table, import, logs, and settings.
    app.set_ui_style("v2rayn");
    assert_eq!(db.load_settings().ui_style, "v2rayn");
    for _ in 0..3 {
        assert!(render_frame(&ctx, &mut app, 1180.0, 760.0) > 0);
    }

    // 3. Switch back live to ZeroNet + Ink globe and verify persistence.
    app.set_ui_style("zeronet");
    app.set_globe_style("ink");
    let reloaded = db.load_settings();
    assert_eq!(reloaded.ui_style, "zeronet");
    assert_eq!(reloaded.globe_style, "ink");
    assert_eq!(reloaded.theme, "paper");

    app.shutdown_daemon();
}

#[test]
fn e2e_import_pipeline_all_formats() {
    use base64::Engine as _;

    let db = Database::open_temporary("e2e-import-all").expect("temp db");
    let mut app = App::new_headless(db.clone(), Launch::default());

    let vless = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@de.example.com:443?security=tls&type=ws&path=%2Fws#DE-VLESS";
    let trojan = "trojan://secretpass@nl.example.com:443?security=tls&type=tcp#NL-Trojan";
    let ss_creds = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:secret");
    let ss = format!("ss://{ss_creds}@us.example.com:8388#US-SS");

    let vmess_obj = serde_json::json!({
        "v": "2",
        "ps": "FR-VMess",
        "add": "fr.example.com",
        "port": "443",
        "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "aid": "0",
        "net": "ws",
        "type": "none",
        "host": "fr.example.com",
        "path": "/vm",
        "tls": "tls"
    });
    let vmess = format!(
        "vmess://{}",
        base64::engine::general_purpose::STANDARD.encode(vmess_obj.to_string())
    );

    let sub_payload = base64::engine::general_purpose::STANDARD.encode(format!("{vless}\n{trojan}"));
    let combined = format!("{vless}\n{trojan}\n{ss}\n{vmess}\nnot-a-valid-link://bad");
    app.import_text(&combined);
    assert_eq!(db.get_configs().expect("configs").len(), 4);

    app.import_text(&sub_payload);
    let configs = db.get_configs().expect("configs");
    assert_eq!(configs.len(), 6, "expected 4 + 2 profiles with invalid link rejected, got {}", configs.len());
    let protocols: Vec<&str> = configs.iter().map(|c| c.protocol.as_str()).collect();
    assert!(protocols.contains(&"vless"));
    assert!(protocols.contains(&"trojan"));
    assert!(protocols.contains(&"shadowsocks"));
    assert!(protocols.contains(&"vmess"));

    app.shutdown_daemon();
}

fn press_key(
    ctx: &egui::Context,
    app: &mut App,
    key: egui::Key,
    modifiers: egui::Modifiers,
) {
    let mut input = raw_input_sized(1240.0, 780.0);
    input.events.push(egui::Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    });
    let mut out = ctx.run_ui(input, |ui| app.render_ui(ui, ctx));
    out.textures_delta.clear();
}

#[test]
fn e2e_v2rayn_full_hotkeys_and_batch_operations() {
    let db = Database::open_temporary("e2e-v2rayn-hotkeys").expect("temp db");
    let mut app = App::new_headless(
        db.clone(),
        Launch {
            seed_demo: true,
            ui_style: Some("v2rayn".into()),
            ..Launch::default()
        },
    );
    let ctx = egui::Context::default();
    let _ = render_frame(&ctx, &mut app, 1240.0, 780.0);
    assert_eq!(app.app_settings().ui_style, "v2rayn");
    assert_eq!(app.configs().len(), 5, "seed_demo should populate 5 profiles");

    let none = egui::Modifiers::NONE;
    let ctrl = egui::Modifiers::COMMAND;
    let ctrl_shift = egui::Modifiers {
        command: true,
        ctrl: true,
        shift: true,
        ..Default::default()
    };

    // Row navigation: Down moves selection from 1st to 2nd; Home/End jump to ends.
    let first_id = app.selected_id().expect("initial selection");
    press_key(&ctx, &mut app, egui::Key::ArrowDown, none);
    let second_id = app.selected_id().expect("moved down");
    assert_ne!(first_id, second_id, "ArrowDown must move to next visible row");

    press_key(&ctx, &mut app, egui::Key::End, none);
    let last_id = app.selected_id().expect("jumped end");
    assert_ne!(last_id, first_id);

    press_key(&ctx, &mut app, egui::Key::Home, none);
    assert_eq!(app.selected_id(), Some(first_id), "Home must return to first row");

    // Ctrl+A selects every visible server.
    press_key(&ctx, &mut app, egui::Key::A, ctrl);
    assert_eq!(app.v2n_selected_ids().len(), 5, "Ctrl+A must select all 5 rows");

    // Esc collapses multi-selection back to single focused row.
    press_key(&ctx, &mut app, egui::Key::Escape, none);
    assert_eq!(app.v2n_selected_ids().len(), 1);

    // Ctrl+D duplicates selected server in SQLite DB.
    press_key(&ctx, &mut app, egui::Key::D, ctrl);
    assert_eq!(db.get_configs().expect("configs").len(), 6, "Ctrl+D must duplicate selected server");

    // Delete removes the newly duplicated selected server cleanly.
    press_key(&ctx, &mut app, egui::Key::Delete, none);
    assert_eq!(db.get_configs().expect("configs").len(), 5, "Delete must remove selected server");

    // Ctrl+L toggles Console Logs; Ctrl+I toggles Import; F1 opens Shortcuts; Esc dismisses overlays.
    press_key(&ctx, &mut app, egui::Key::L, ctrl);
    assert!(app.v2n_panel_flags().0, "Ctrl+L must open live console logs");
    press_key(&ctx, &mut app, egui::Key::I, ctrl);
    assert!(app.v2n_panel_flags().1, "Ctrl+I must open inline import drawer");
    press_key(&ctx, &mut app, egui::Key::F1, none);
    assert!(app.v2n_panel_flags().3, "F1 must open keyboard shortcuts cheatsheet");
    press_key(&ctx, &mut app, egui::Key::Escape, none);
    assert!(!app.v2n_panel_flags().3, "Esc must dismiss shortcuts modal first");
    press_key(&ctx, &mut app, egui::Key::Escape, none);
    assert!(!app.v2n_panel_flags().1, "second Esc must close inline import drawer");

    // Ctrl+Shift+S cycles System Proxy (off -> manual -> pac -> off) and persists.
    let start_proxy = db.load_settings().system_proxy_mode;
    press_key(&ctx, &mut app, egui::Key::S, ctrl_shift);
    let next_proxy = db.load_settings().system_proxy_mode;
    assert_ne!(start_proxy, next_proxy, "Ctrl+Shift+S must cycle and persist system proxy");

    // Ctrl+Shift+T toggles TUN mode and persists.
    let start_tun = db.load_settings().tun_enabled;
    press_key(&ctx, &mut app, egui::Key::T, ctrl_shift);
    assert_eq!(
        db.load_settings().tun_enabled,
        !start_tun,
        "Ctrl+Shift+T must toggle and persist TUN mode"
    );

    // Ctrl+Shift+U switches live from v2rayN to ZeroNet and back.
    press_key(&ctx, &mut app, egui::Key::U, ctrl_shift);
    assert_eq!(app.app_settings().ui_style, "zeronet");
    press_key(&ctx, &mut app, egui::Key::U, ctrl_shift);
    assert_eq!(app.app_settings().ui_style, "v2rayn");

    app.shutdown_daemon();
}

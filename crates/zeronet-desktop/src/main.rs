//! ZeroNet Desktop — native graphical client built on the shared daemon,
//! database, and Zray core.

use eframe::egui;
use zeronet_desktop::app::{App, Launch, Tab};

fn parse_launch() -> Launch {
    let mut launch = Launch::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--seed-demo" => launch.seed_demo = true,
            "--connect" => launch.connect = true,
            "--screenshot" => {
                if let Some(path) = args.next() {
                    launch.screenshot = Some(path.into());
                }
            }
            "--settle" => {
                if let Some(ms) = args.next() {
                    launch.settle_ms = ms.parse().unwrap_or(launch.settle_ms);
                }
            }
            "--size" => {
                if let Some(size) = args.next() {
                    if let Some((w, h)) = size.split_once('x') {
                        if let (Ok(w), Ok(h)) = (w.parse(), h.parse()) {
                            launch.size = (w, h);
                        }
                    }
                }
            }
            "--tab" => {
                if let Some(tab) = args.next() {
                    launch.tab = match tab.to_ascii_lowercase().as_str() {
                        "engines" | "engine" => Tab::Engines,
                        "profiles" | "servers" => Tab::Profiles,
                        "activity" | "diagnostics" | "log" => Tab::Activity,
                        "settings" => Tab::Settings,
                        _ => Tab::Home,
                    };
                }
            }
            "--style" => {
                if let Some(style) = args.next() {
                    launch.ui_style = Some(style);
                }
            }
            "--globe" => {
                if let Some(globe) = args.next() {
                    launch.globe_style = Some(globe);
                }
            }
            "--help" | "-h" => {
                println!(
                    "ZeroNet Desktop\n\n\
                     USAGE: zeronet-desktop [OPTIONS]\n\n\
                     OPTIONS:\n\
                     \x20 --tab home|profiles|activity|settings   screen to open\n\
                     \x20 --style zeronet|v2rayn                  initial UI style\n\
                     \x20 --globe wireframe|ink|orb               initial globe style\n\
                     \x20 --size 1180x760                          window size (logical px)\n\
                     \x20 --seed-demo                              add sample profiles if the database is empty\n\
                     \x20 --connect                                connect as soon as the window opens\n\
                     \x20 --screenshot PATH                        write a PNG of the window, then exit\n\
                     \x20 --settle MS                              wait this long before the screenshot\n\
                     \nKeys: Space connect/disconnect · 1-4 screens · Ctrl+V import · Ctrl+Shift+U switch UI · Esc dismiss"
                );
                std::process::exit(0);
            }
            other => eprintln!("zeronet-desktop: ignoring unknown argument {other}"),
        }
    }
    launch
}

fn main() -> eframe::Result<()> {
    let launch = parse_launch();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([launch.size.0, launch.size.1])
            .with_min_inner_size([900.0, 620.0])
            .with_title("ZeroNet"),
        ..Default::default()
    };
    let startup = launch.clone();
    eframe::run_native(
        "ZeroNet",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, startup.clone())))),
    )
}

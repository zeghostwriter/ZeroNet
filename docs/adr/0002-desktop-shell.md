# 0002 — egui/eframe is the desktop shell

- Status: accepted for the window; tray and global shortcut not implemented
- Date: 2026-12-05

## Context

The window must draw a live globe, a traffic strip and instrument plates at a
smooth frame rate, on Linux, macOS and Windows, without shipping a browser. It
also has to be capturable by itself for the design docs.

## Decision

`eframe` 0.37 on `egui`, with `glow`, Wayland and X11 support, and the system
font stack. The window is a single binary that owns the engine (`ZeroNetDaemon`)
in-process; there is no Electron, no webview and no IPC hop.

A capture mode lives in the same binary: `--capture PATH` asks egui for a
screenshot of its own framebuffer and writes a PPM. It is a development aid, not
a user feature, and it refuses to write a frame whose logical size differs from
the requested `--size`.

## Consequences

- The desktop window is compiled but not packaged or launched by CI; only
  `cargo build -p zeronet-gui` is exercised there.
- There is **no tray icon and no global shortcut**. Both need new crates
  (`tray-icon`, `global-hotkey`) and, on Linux, `libappindicator`/GTK at build
  time. Neither is added, and no screen pretends they exist.
- A compositor may ignore the requested window size; this Wayland session pins
  it at 1280x800 logical. Captures therefore can only prove 1280x800 layouts
  here.

# 0001 — Rust workspace, one core crate per concern

- Status: accepted
- Date: 2026-12-05

## Context

The repository is 22 crates in one Cargo workspace: a Ratatui terminal app
(`zeronet-tui`), an egui desktop window (`zeronet-gui`), the engine
(`zero-runtime`), transport, security, DNS, TUN, discovery and configuration
crates. The engine is Tokio-based; the terminal app and the window are
synchronous UI loops that drive it from their own runtime.

## Decision

Keep one workspace in Rust, and put every user-facing promise in a small crate
that has no UI dependency. `zero-vpn` (new) holds the provider interface, the
kill-switch state machine, the firewall plans, split-tunnel rules, secure
storage, the PIN lock, launch-at-login and the leak model. Both shells depend on
it; neither shell may implement those rules itself.

The rule this buys: the terminal app and the desktop window cannot disagree about
what "connected" or "kill switch on" means, because there is one implementation
and it has tests.

## Consequences

- New behaviour that both shells need goes in `zero-vpn`, not in a screen.
- `zero-vpn` is deliberately synchronous: it is usable from a test, from a UI
  thread, and from a blocking worker. `probe` uses `std::net` for that reason.
- The workspace already carries uncommitted mid-refactor code in
  `zero-runtime`/`zero-config` that does not compile under the terminal app's
  dev-dependency feature set (`cargo test -p zeronet-tui --lib` fails on
  `PsiphonConfig`, `wg_stack::shared_owned`, `DirectPolicy::blocked_reply`).
  This is pre-existing, unrelated to the VPN work, and left untouched.

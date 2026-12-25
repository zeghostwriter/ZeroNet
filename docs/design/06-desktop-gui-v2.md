# The desktop window, rebuilt (`zeronet-desktop`)

`crates/zeronet-desktop` is a second graphical counterpart to
`zeronet-tui`, written from scratch. The first window (`zeronet-gui`, see
`05-desktop-window.md`) still builds and its tests pass; it is left
untouched because its uncommitted working-tree changes are someone's
in-progress work. This crate is the one to judge, and to replace the
first with once it earns it.

Both windows drive the same daemon, database, settings row and engine
options mapping as the terminal, so all three clients agree about what a
connection is doing.

## Why a rebuild

The first window's own notes list its limits, and they are product
limits, not taste:

- **No profile import.** The database was read but nothing could be
  added from the window; importing lived only in the terminal. For a
  first-run user double-clicking an app, that is a dead end.
- **Instrument first, consumer second.** The ledger/globe/calibration
  surfaces are honest and interesting, but the everyday job — paste a
  link, tap connect, see that it worked, switch server when it drops —
  was buried under five sections.
- A hand-rolled PNG/inflate decoder (~600 lines) to draw one icon.

## Direction

The reference points are the consumer VPNs (ProtonVPN, NordVPN,
Surfshark) and the phone app's orb — with this family's own rules kept:

- **One obvious action.** Home is a big power orb (the whole disc is the
  button), a plain-language status line, and one wide Connect/Disconnect
  pill. Proton's lesson: the first screen answers "am I protected?" in
  under a second; everything else is below or beside it.
- **Motion with a job.** The orb breathes, spins dashed rings while
  connecting, and pulses green rings with traffic-speed particles while
  connected. Page changes rise in, the sidebar pill slides, notices
  fade. Every animation freezes when *Animations* is off in Settings —
  state is always also carried by colour and words.
- **The family's palette, consumer layout.** Golden Dark (amber on
  charcoal slate, the mobile/TUI default) with all seven family themes
  selectable in Settings and shared through the one settings row — set
  a theme here, the terminal wears it too. Green is still reserved for
  measured facts: a live listener, a passing check. A saved switch
  never glows green.
- **Honest emptiness.** No samples yet: "samples appear while
  connected". No latency measured: "not measured", never 0 ms. The
  daemon's *Connected* means its local listener answered, so Home says
  exactly that and points at the exit-address check to verify the far
  end — a screenshot run against an unreachable TEST-NET server proved
  why the distinction matters.
- **Four sections, not five:** Home (orb + live traffic + session +
  quick-switch profiles), Profiles (search, import, endpoint test),
  Activity (local checks, exit address, event log), Settings.

## What works

- **Import, four ways:** paste share links / JSON / base64 subscriptions
  (validating each candidate with `validate_profile` before storing),
  the file-path box, `Ctrl+V` anywhere, or a subscription URL (fetched
  with the terminal's own small HTTP client, imported through the same
  pipeline). The pipeline lives in `import.rs` on the shared libraries
  (`zero-config`, `zero-discovery`, `zeronet-tui::json_import`) instead
  of being trapped in the terminal binary — which is why the first
  window could not reuse it.
- Connect/disconnect/switch through `ZeroNetDaemon`, hot-swapping with
  `switch_node` while live. Settings (ports, TUN, LAN, UDP, IPv6,
  sniffing, mux, fragmentation, allow-insecure, auto-connect,
  animations, theme) go to the shared database; switches and theme
  save immediately, ports on the Save button and apply next connect.
  LAN access generates and keeps its password like the terminal does.
- Endpoint (TCP) test across all profiles with colour-coded results
  stored back to the database — labelled TCP, never sold as
  through-tunnel delay.
- Exit-address check through the tunnel, local diagnostics checks with
  JSON bundle export, and a session event log.
- Window shutdown waits (bounded) for the daemon to release ports/TUN
  instead of walking away mid-teardown.
- Screenshot runs for design review:
  `cargo run -p zeronet-desktop -- --seed-demo --tab profiles --screenshot out.png`
  (`ZERONET_DATA_DIR` points it at a throwaway database).

## Bugs found while building this (and fixed here)

1. **Cards inside a horizontal row inherit sideways layout** — the first
   screenshot run drew the whole Home card on one line spilling off the
   window. Fixed by wrapping row-side cards in a top-down `vertical`.
2. **Event-log lines stretched the Activity card off-window.** Fixed
   with wrapping labels and trimmed lines.
3. **"Connected" overclaimed.** The daemon reports Connected once the
   local listener binds; against a dead upstream the first build still
   said "You're protected". Headline and sidebar now say what is true.
4. **Silent settings loss.** Switches mutated in-memory settings but
   only persisted via a Save button on another card; navigating away
   kept showing unsaved values. Switches now persist immediately, and
   an unparseable MTU is an error instead of a silent reset to 1500.
5. **Short windows could not scroll** Home/Activity. Both now sit in a
   page scroll area; verified at 900×620 logical.

## Limits, stated plainly

- TUN is claimed ready only when the process really is elevated
  (uid 0); there is no privileged-helper hand-off in this window yet,
  unlike the terminal's elevate path. Proxy mode is the honest default.
- Subscription fetches import as ordinary user profiles; there is no
  subscription record/replace-on-refresh bookkeeping in this window
  yet (the database APIs for it exist and are what the terminal uses).
- No QR import/scan, no config finder (feed discovery) screen, no
  WARP account button — the terminal keeps those jobs for now.
- Arabic-script profile names draw unshaped (no bidi shaper); the
  Profiles screen says so when such a name is present.
- Verified here: `cargo test` for this crate (14 tests),
  `cargo clippy` clean, and window screenshots at 1180×760 and
  900×620 (idle, connecting/connected-against-dead-upstream, all four
  screens). Not verified: a real through-tunnel exit check against a
  live server from this window, Windows/macOS behaviour, Wayland
  window-size requests (the compositor answers 1180×760 its own way,
  as `05-desktop-window.md` already notes for the first window).

## Files

| file | what |
|---|---|
| `src/main.rs` | entry point, CLI flags, screenshot mode |
| `src/app.rs` | state, daemon wiring, the four screens |
| `src/import.rs` | the import pipeline (links/JSON/subscription body) |
| `src/orb.rs` | the animated connect orb |
| `src/chart.rs` | live traffic sparkline |
| `src/theme.rs` | the seven family palettes as tokens |
| `src/format.rs` | pure formatting helpers (tested) |

Run it: `cargo run --release -p zeronet-desktop`

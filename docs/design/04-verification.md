# Verification

Every number here was produced by a command in this session. Nothing is
estimated.

## Tests

```
cargo test -p zeronet-tui
```

Baseline before the pass: **657 passed, 0 failed, 4 ignored.**
After the pass, first run: **721 passed, 0 failed, 4 ignored.**
Second run, immediately after: **721 passed, 0 failed, 4 ignored.**

New coverage: 58 unit tests across the state machine, traffic strip, evidence
ledger, redaction, diagnostics and palette, plus 6 render tests for the new
screens and 1 loopback-bind test. The four ignored tests are the existing live
network suite and the two screenshot writers; they are ignored on purpose.

The suites, all green:

| Suite | Passed |
|---|---:|
| lib (unit) | 560 |
| bin | 19 |
| connection flow | 6 |
| connect lifecycle | 6 |
| reality import | 6 |
| render | 110 |
| tui | 10 |
| TUN handover | 4 |

## Determinism

Two consecutive screenshot runs, each writing all 72 frames, were hashed:

```
sha256(sum of sha256 of every frame) = 22b69f1ff087d24a21dfcf89c80df540d44ceffd2770740f134b383495a5562a
```

Both runs produced the same digest and `diff -rq` reported no differences.
Frames carry no wall-clock time: ages are relative to an injected instant.

## Render budget

```
cargo test -p zeronet-tui --release --test render measure_draw_budget -- --ignored --nocapture
dashboard 160x44: 500 runs, 0.716 ms per draw
```

That is the renderer only, including building the frame string; it is an upper
bound on the paint cost, not a full input-to-photon measurement. The UI frame
loop draws on change, not on a fixed 60 Hz timer.

## Build

```
touch crates/zeronet-tui/src/main.rs && time cargo build -p zeronet-tui
Finished dev profile in 8.02 s
```

Baseline was 14.8 s on the same machine with a cold target for this crate. The
difference is mostly cache state, so it is reported as a measurement, not as an
improvement claim. No new dependencies were added.

## Accessibility

A terminal has no DOM, so axe, ARIA, `prefers-reduced-motion`,
`prefers-color-scheme` and 200% zoom do not exist here and were not run. What
the surface does provide, and what was checked by the render tests:

- No information is carried by colour alone. Every phase has a glyph, a word
  and a reason line; every ledger state has the words `measured`,
  `not checked`, `unavailable` or `failed`.
- Focus and selection use `▌` plus bold plus colour, so they survive a
  monochrome terminal and a colour-blind reader.
- Text contrast is at least 4.5:1 on the surface it is drawn on in all three
  shipped theme families used for the screenshots; the measured table is in
  `03-tokens.md`. Two colours failed before this pass and were corrected
  (Golden dark muted 4.17:1, Paper accent 4.05:1).
- High contrast is a separate palette (black, white, yellow, 11.3:1 for muted
  text), not a darker version of the normal one.
- Every action has a key, the command palette lists every action, and the
  palette's highlight stays inside its visible window. There are no
  keyboard traps: Esc closes dialogs and the palette; `Ctrl+Q` quits.
- Reduced motion is the existing `caps.animations` setting; when off, the
  state changes and the strip still draw.

## Loopback only

Default engine options, asserted by the new test
`daemon::tests::the_default_listeners_are_loopback_only`:

```
EngineOptions { socks_port: 10808, http_port: 10809, allow_lan: false, lan_credential: None }
listen_address() == "127.0.0.1"
```

The preset builder writes `listen: "127.0.0.1"`. The diagnostics port probe and
the listener probe both bind/connect `127.0.0.1` only. LAN sharing remains an
explicit opt-in that exists in the product before this pass; it is off by
default and nothing added here turns it on. A live engine was not started in
this session because no server profile was available, so there is no `ss`
output to show; the assertion is at the configuration boundary, which is where
the bind address is decided.

## Secrets

`git grep` for key-shaped strings over the changed source and docs found one
hit, a pre-existing unit-test fixture in `crates/zeronet-tui/src/servers.rs`
(`BEGIN OPENSSH PRIVATE KEY` followed by `abc`). It is a fake in a test, not a
credential. No new file contains a key, token, or real profile.

The redaction tests assert that a UUID, a password and a REALITY private key
never appear in JSON output, log lines, or an exported diagnostic bundle, and
that a malformed document is still redacted by the text fallback.

## What is not verified

- No live tunnel was established, so the `listening` and `carrying` phases were
  exercised by the state machine's tests and the probe, not by a real server.
- The exit check and the NTP skew check compile and run on demand but were not
  executed against the public endpoints in this session; running them would
  have left the no-network test guarantee.
- The screenshots are text frames from the real renderer. They are not pixel
  screenshots, because the app is a terminal application.

# Second pass: the desktop security surface (2026-12-05)

Everything below was measured in this session on this machine. Where a command
could not run, the text says so instead of reporting a number.

## `zero-vpn`

```
cargo test -p zero-vpn          → 78 passed, 0 failed
cargo test -p zero-vpn -- --ignored
                                → 3 passed (live probes, see below)
cargo clippy -p zero-vpn --all-targets --all-features -- -D warnings
                                → clean
cargo fmt -p zero-vpn -- --check → clean
```

The 78 tests cover: the provider contract exercised through `MockProvider`
(including a scripted handshake failure that must not read as connected), the
kill-switch state machine, the three firewall plans and the executor's refusal of
a plan that does not fail closed, split-tunnel normalisation and the empty-list
refusal, file-store permissions and path traversal, the three autostart files,
Argon2id PIN hashing, leak verdicts, and the SOCKS/HTTP probe bytes checked
against loopback fake proxies.

## Live probe evidence

`cargo test -p zero-vpn --lib -- --ignored --nocapture` dials the real endpoints.
The run printed:

```
direct: Ok("<the machine's public IPv4>")
tunneled: Err("the local proxy port 40245 is not answering: Connection refused")
DNS: not checked — no resolver was observed: the probes compare exit addresses, not resolvers
IPv6: pass — no IPv6 path exists from this machine: the direct connect failed
      (a direct connect to [2606:4700:4700::1111]:443 failed: Network is unreachable)
      and so did the tunnel (the local proxy port 1 is not answering: Connection refused)
Public IP: not checked — the probe through the tunnel did not answer: the local proxy port 1
      is not answering: Connection refused
```

The public address is evidence, not a fixture, and is redacted here because it
belongs to this machine. The important reading is what did *not* happen: no row
turned green from a probe that never answered.

## `zeronet-tui`

```
cargo test -p zeronet-tui --lib db → 19 passed, 0 failed
```

That run used a test binary Cargo had already built; it is real output, but the
target cannot be rebuilt in this working tree, and could not before this pass
either. `cargo test -p zeronet-tui --lib --no-run` fails inside `zero-runtime` on
`zero_config::PsiphonConfig`, `wg_stack::shared_owned` and
`DirectPolicy::blocked_reply`, against uncommitted mid-refactor sources dated
December 2. The failure is pre-existing and unrelated to the VPN work, and it is
exactly why the leak probes live in `zero-vpn` (which builds and tests) instead
of in the terminal crate: a probe with tests that cannot run proves nothing.

## `zeronet-gui`

```
cargo build -p zeronet-gui      → success, 10 warnings
cargo fmt -p zeronet-gui        → applied, then --check clean
```

The ten warnings are pre-existing: unused constants and helpers in `theme.rs`
and `widgets.rs`, an unused method in `globe.rs`, and two needless-borrow lints
(`globe.rs`, `screens.rs`). None comes from `security.rs` or the new leak panel.
`cargo clippy -p zeronet-gui --all-targets -- -D warnings` stops in
`zero-evasion` and `zero-config` on pre-existing lints in those crates, so it
never reaches the window's own code; that limitation is stated rather than
worked around.

## Captures

Fourteen frames, seven screens in both themes, each written by the window from
its own framebuffer. Every run printed the logical size it drew:

```
capture: drew 1280x800 logical at 1.75x for docs/design/screens/<name>.png
```

A capture whose drawn size differs from the requested `--size` is refused:

```
capture: asked for 1440x900 but drew 1280x800 logical; not writing …   (exit 3)
```

That refusal exposed a real problem in the previous set of screenshots: this
Wayland session pins the window at 1280x800 logical, so the files named
1440x900 and 1920x1200 were 1280x800 layouts scaled up. They were deleted, and
every file in `docs/design/screens/` is now the size in its name. Layouts wider
or narrower than 1280x800 remain unverified in this environment.

## What this pass did not verify

- No tunnel, handshake, firewall rule, TUN device or elevated helper ran: this
  machine has no `wg`, `nft` or `iptables`, no `CAP_NET_ADMIN`, and forbids
  network namespaces.
- Launch-at-login writes are unit-tested, not toggled in a running app.
- Split-tunnel rules are modelled and stored, not applied by the engine.
- The tray icon, global shortcut, OS keychain, WireGuard provider and the
  daemon-backed provider adapter do not exist.

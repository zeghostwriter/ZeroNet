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

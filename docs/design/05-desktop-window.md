# The desktop window

`crates/zeronet-gui` is the graphical counterpart to `zeronet-tui`. It shares the
daemon, the database, the state machine, the ledger and the traffic strip, so the
two windows cannot disagree about what a connection is doing.

This note records what the window is, why it looks the way it does, and what it
does not do yet.

## Direction

The window is a Material You surface: a warm gold-on-brown dark theme and a
cream-gold light one, both declared as tokens in `theme.rs` and nowhere else.
Cards are large rounded tonal surfaces, controls are pills and switches, and the
navigation is a sidebar with a pill indicator that slides between rows.

Two rules from the terminal carry over, because they are about honesty and not
about taste:

- **Gold is the accent, green is a measurement.** Gold marks anything you can
  act on. `ok` green is reserved for facts this session observed: the `Carrying`
  phase, a measured ledger row, a leak check that was actually run. A saved
  switch never glows green.
- **Every column is measured in pixels.** egui does not clip text, so the
  ledger's three columns and the card titles are trimmed to the width they
  actually have (`fit_text`), rather than by a guessed character count that let
  the claimed and measured columns overlap in an earlier build.

The globe is the control. It is the phone app's orthographic world
(`ZeroNet-Mobile`, `ui/home/Globe.kt`): Natural Earth coastlines, a 15° graticule,
a bezel of 72 ticks, and a route drawn between two declared places. Clicking it
binds or stops the listener; dragging turns it. Around it the stage draws the
accent ring with three travelling dots, so the card reads as live while a
session is up and as a quiet halo when it is not. Nothing on the globe is a
location lookup, and the caption under it says so permanently.

## What the globe draws

| element | meaning |
| --- | --- |
| dashed arc | the declared route, before the machine runs |
| slow tracer on the arc | the route is a path, not a drawn line |
| orbits and sparkles | the machine is arming, listening or carrying |
| solid arc with particles | traffic is flowing; particle speed follows the measured rate |
| broken, red arc | the machine failed |
| pulsing dot at the origin | the fixed assumed origin, 35.7N 51.4E |
| bezel sweep | the instrument is awake while nothing is running |

The origin is a public constant. The desktop app never reads a location from the
machine, and the destination is typed by the user as a two-letter code: the
servers are never geolocated.

## The palette

Two palettes, both golden. Gold is the accent and nothing else; the measured-fact
green is a separate role so a saved switch can never borrow it.

| role | dark | light |
|---|---|---|
| bg | `#120E07` | `#FFF6E5` |
| stage | `#1A140B` | `#FFFDF6` |
| surface | `#211A10` | `#FFFDF8` |
| surface_hi | `#2E2517` | `#F3E5C3` |
| border | `#4A3A1E` | `#D9C08A` |
| muted | `#B8A888` | `#6E5F3D` |
| text | `#FFF3D6` | `#211806` |
| accent | `#FFC84A` | `#8A6000` |
| ok | `#3ECF6E` | `#00803A` |
| warn | `#FF9E57` | `#B45000` |
| err | `#FF6B5E` | `#BE1E14` |
| info | `#FFC480` | `#A05C00` |

WCAG 2.1 ratios, computed with the relative-luminance formula rather than
eyeballed:

| pair | dark | light |
|---|---:|---:|
| text on bg | 17.45:1 | 16.33:1 |
| muted on surface | 7.37:1 | 6.13:1 |
| accent on surface | 11.16:1 | 5.50:1 |
| on_accent on accent | 10.84:1 | 5.28:1 |
| ok on surface | 8.49:1 | 4.98:1 |
| warn on surface | 8.43:1 | 5.05:1 |
| err on surface | 6.16:1 | 6.10:1 |
| info on surface | 11.03:1 | 5.13:1 |

The light `info` started at `#AC6600`, 4.44:1 on the light surface, which is
under the 4.5:1 body floor; it is `#A05C00` now. Everything else already cleared
the floor, so no other value moved to make a table look tidy.

## The mark

The brand icon is the real `packaging/icons/zeronet.png`, decoded at start-up,
with its near-black plate keyed to transparency so it sits on the brown surface
instead of in a black square. It is drawn at the head of the sidebar, on the
first-launch card and on the idle lock.

The fifth click on it opens the calibration card: a test card with a turning
wireframe globe, a colour reference strip, and real facts about the process —
version, arch, uptime, frames drawn, profiles stored, transitions recorded,
samples taken. It exists because an app that refuses to lie should be able to
show its own instruments. Click anywhere or press `Esc` to return. `--calibrate`
opens it in a capture run.

## The sidebar

Each section is an icon drawn from primitives in a rounded chip, its name, and
its number key. The selected row is a pill that slides between rows, tinted with
the accent. The card at the foot is the machine's live readout: the phase dot,
the listener address, whether the engine is idle, and the dark/light switch.
Nothing in the sidebar shows a number it did not observe, and the mark at its
head is the only thing on it that reacts to a click five times.

## The icon

The window carries the same icon as the rest of the app: `packaging/icons/zeronet.png`,
embedded at build time and handed to the window manager, so the title bar,
taskbar and alt-tab entry all show the ZeroNet mark instead of a generic frame.

The PNG is decoded in the binary itself (`decode_png` + `inflate` in
`main.rs`): a zlib stream, the five PNG row filters, and the supported colour
types. It is about 150 lines against a whole image crate, and a unit test pins
several decoded pixels so a broken decoder fails the build rather than quietly
drawing a garbled icon. There is one source image: the packaging icon.

## Keys

| key | action |
| --- | --- |
| `Space` | bind or stop the listener |
| `1`–`5` | switch section |
| `Esc` | close the calibration card, else dismiss the notice |

## First launch, the lock, and the security plate

Three surfaces exist for the person, not for the instrument:

- **First launch** (`security.rs`, `onboarding_card`). Two steps. The first
  states three facts the rest of the app keeps: nothing is sent until you
  connect, keys stay on this device, and carrying is measured rather than
  claimed — the window says `Carrying` only after the local listener accepted a
  connection and the engine counters moved, and it does not verify a handshake.
  The second offers "connect now" or "open the window", and records that it was
  shown in the shared database so the terminal app knows too.
- **The idle lock** (`lock_card`). Covers the whole window, including the profile
  name and the listener address, so a shoulder-surfer sees nothing. It says on
  its face that it is a screen lock and encrypts nothing on disk. The PIN is
  stored only as an Argon2id hash with a random salt (`zero-vpn/src/lock.rs`);
  an empty hash means the lock never engages, which is why the rows refuse to
  turn auto-lock on without a PIN.
- **The security rows** (Settings). Kill switch, split tunnelling, trusted
  networks, auto-connect, launch at login, auto-lock and the PIN, each with a
  Material switch and a line saying where it takes effect. Every switch is
  persisted in the same `settings` row the terminal app reads. The kill switch
  says it is *requested* here and applied by the engine, because this window
  installs no firewall rule; per-app routing says it is an engine feature this
  window does not apply; launch at login reads the login item from disk instead
  of echoing the saved preference.

Settings is a single scrolling page: an earlier two-column build put a plate
taller than the space above the footer, and the rows that fell past it were
simply invisible. That is the kind of quiet clipping this document exists to
catch.

## The leak test

Diagnostics carries the `Leak test` card, and it is the only thing on that page
that dials out. It asks `api.ipify.org` through the local proxy and directly,
then dials one IPv6 literal (`[2606:4700:4700::1111]:443`) both ways. The
verdicts are built by `zero_vpn::leak::evaluate`, whose `LeakCheck::pass`
constructor takes the evidence as an argument and rejects an empty one, so a
green row cannot exist without a measurement. Measured on this machine with no
tunnel running:

```
DNS: not checked — no resolver was observed: the probes compare exit addresses, not resolvers
IPv6: pass — no IPv6 path exists from this machine: the direct connect failed
      (Network is unreachable) and so did the tunnel (the local proxy port 1 is not answering)
Public IP: not checked — the probe through the tunnel did not answer: the local proxy port 1
      is not answering: Connection refused
```

The IPv6 row is a pass for a reason worth reading: with no IPv6 route at all,
nothing can leak over IPv6. The public-IP row stays unchecked because without a
tunnel there is nothing to compare the direct address against. DNS is not
measured at all, and the row says so instead of guessing.

## Capture path

The window can photograph itself, which is how `docs/design/screens/` was
produced: an occluded window still yields a true frame, and the run exits when
the frame is written.

```
cargo run -p zeronet-gui -- --capture out.ppm --size 1280x800 --theme dark \
    --tab dashboard --route DE --settle 1300
```

`--connect` binds the listener as the window opens, so the listening state can be
captured too. `--onboarding` and `--locked` draw those two cards in a capture
run, which otherwise skip them; `--calibrate` opens the test card. `--help`
lists the flags.

A capture is checked against the size it was asked for. This Wayland session
ignores both `with_inner_size` and `ViewportCommand::InnerSize` and pins the
window at 1280x800 logical (2240x1400 physical at 1.75x), so a run asking for
1440x900 now prints `asked for 1440x900 but drew 1280x800 logical; not writing`
and exits non-zero. The earlier 1440x900 and 1920x1200 files in this directory
were 1280x800 layouts scaled up, and their names were wrong: they were deleted
and every screenshot here is now the size it says. Wider and narrower layouts
are unverified in this environment.


## Limits, stated plainly

- The window has no profile import: the database is read, a profile can be set
  active, and secrets are masked with a three-second reveal. Importing lives in
  the terminal app.
- Arabic-script profile names are drawn unshaped: this build has no bidi shaper,
  and the profiles screen says so rather than pretending.
- The TUN path is not drawn by this window; the ledger says `proxy mode` and
  `unavailable` where the engine reports nothing.
- The window binds loopback only, has no telemetry, and writes nothing except a
  diagnostic bundle when the user asks for one.

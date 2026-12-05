# The desktop window

`crates/zeronet-gui` is the graphical counterpart to `zeronet-tui`. It shares the
daemon, the database, the state machine, the ledger and the traffic strip, so the
two windows cannot disagree about what a connection is doing.

This note records what the window is, why it looks the way it does, and what it
does not do yet.

## Direction

The window is an instrument, not a dashboard. Plates carry hairlines and corner
ticks; every number is monospaced, carries a unit, and sits next to the word for
what it is. There is one accent colour, and it means "the machine is asking for
your attention": amber at rest, green only when bytes actually move, red when
something failed.

The globe is the control. It is the phone app's orthographic world
(`ZeroNet-Mobile`, `ui/home/Globe.kt`): Natural Earth coastlines, a 15° graticule,
a bezel of 72 ticks, and a route drawn between two declared places. Clicking it
binds or stops the listener; dragging turns it. Nothing on it is a location
lookup, and the stage says so permanently.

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

## The wordmark

The fifth click on `ZERONET` opens the calibration card: a test card with a
turning wireframe globe, a colour reference strip, and real facts about the
process — version, arch, uptime, frames drawn, profiles stored, transitions
recorded, samples taken. It exists because an app that refuses to lie should be
able to show its own instruments. Click anywhere or press `Esc` to return.

## The rail

The left rail is navigation, not a numbered index: each section is an icon drawn
from primitives, its name, and a one-line note. The selection is a single pill
that glides between rows, and a dotted spine carries one slow dot from the
navigation down to the state card. The card at the foot is the machine's live
readout: the phase dot, the listener, a breathing waveform in the phase colour,
and the uptime. The waveform is a breath, not a rate; nothing in the rail shows
a number it did not observe.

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
| `Esc` | close the calibration card |

## Capture path

The window can photograph itself, which is how `docs/design/screens/` was
produced: an occluded window still yields a true frame, and the run exits when
the frame is written.

```
cargo run -p zeronet-gui -- --capture out.ppm --size 1440x900 --theme dark \
    --tab dashboard --route DE --settle 1300
```

`--connect` binds the listener as the window opens, so the listening state can be
captured too. `--help` lists the flags.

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

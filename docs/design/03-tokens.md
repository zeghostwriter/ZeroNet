# Tokens

Everything the interface draws comes from these values. Colours live in
`crates/zeronet-tui/src/theme.rs` because they are quantised per terminal;
spacing, motion, and number formatting live in
`crates/zeronet-tui/src/tokens.rs`. Components do not contain literals.

## Colour

Six surfaces, one accent in three weights, three state colours and one info
colour, per palette. The ladder is `bg → surface → surface_hi → border`, with
`muted` and `text` as the two text weights.

| Role | Golden dark | Paper | Contrast |
|---|---|---|---|
| bg | `#0D0F12` | `#F4F1EA` | `#000000` |
| surface | `#161920` | `#FCFAF6` | `#0A0A0A` |
| surface_hi | `#242934` | `#E6E1D6` | `#2C2C2C` |
| border | `#2D3442` | `#C8C1B4` | `#808080` |
| muted | `#78869E` | `#70685E` | `#BEBEBE` |
| text | `#E2E8F0` | `#201E1C` | `#FFFFFF` |
| accent | `#F59E0B` | `#A65A06` | `#FFD600` |
| ok | `#10B981` | `#037C50` | `#00E676` |
| warn | `#F97316` | `#AC4806` | `#FFA000` |
| err | `#EF4444` | `#C42828` | `#FF5252` |
| info | `#3898E9` | `#1C64B6` | `#40C4FF` |

Measured WCAG 2.1 contrast, computed with the relative-luminance formula, not
eyeballed:

| Pair | Golden dark | Paper | Contrast |
|---|---:|---:|---:|
| text on bg | 15.57:1 | 14.73:1 | 21.00:1 |
| muted on surface | 4.78:1 | 5.26:1 | 10.65:1 |
| accent on surface | 8.19:1 | 4.93:1 | 14.02:1 |
| ok on surface | 6.93:1 | 5.03:1 | 11.86:1 |
| warn on surface | 6.27:1 | 5.47:1 | 9.69:1 |
| err on surface | 4.67:1 | 5.47:1 | 6.20:1 |
| info on surface | 5.73:1 | 5.68:1 | 9.95:1 |

The muted, accent, ok and warn values in Golden dark and Paper were adjusted
during this pass: the old muted was 4.17:1 on surface and the old Paper accent
was 4.05:1 on bg, both below the 4.5:1 body-text floor. Structural borders are
not text and sit at 1.5:1 in the two normal themes; the high-contrast palette
puts them at 5.32:1.

## Type

A terminal has one family. The scale is role and weight, never a second font.

| Step | Use | Attributes |
|---|---|---|
| title | panel titles, the ledger headline | accent, bold, sentence case |
| body | rows, reasons, values | text, regular |
| meta | proves/limits lines, hints, timestamps | muted, regular |
| numeral | rates, byte counts, milliseconds | text or state colour, bold, fixed decimals |
| micro | key caps, axis labels, units | muted, bold, uppercase only for key caps |

## Spacing

`SPACE_ROW = 1`, `SPACE_PANEL_PAD = 1`, `SPACE_COLUMN_GAP = 1`,
`SIDEBAR_WIDTH = 26`. One cell is the unit; there is no fractional spacing in a
character grid.

## Radii, elevation, borders

Rounded corners (`BorderType::Rounded`) mark a panel a person can read as a
unit. Chips and pills use the same corner. There is no shadow: elevation is the
surface ladder and one border weight of one cell. Borders are `border`; a panel
with focus or a live state uses the accent. Selection is `▌` plus `accent_bright`
and bold, so it survives a monochrome terminal.

## Motion

| Token | Value | Use |
|---|---:|---|
| `MOTION_STATE` | 120 ms | a state chip settling |
| `MOTION_UI_MAX` | 240 ms | the ceiling for any response to input |
| `MOTION_AMBIENT` | 900 ms | globe drift, carrier pulse |
| `SECRET_REVEAL` | 3 s | how long a revealed secret stays readable |
| `TRAFFIC_SAMPLE` | 500 ms | the daemon's live sample cadence |

Three named easings in `tokens.rs`: `settle` (cubic-out, state changes),
`even` (linear, progress and draining), `drift` (sine-in, ambient only). Motion
never carries information: every phase has a glyph, a word and a reason before
it has an animation.

## Grid

Header 3 rows, body from row 3, footer 1 row. Sidebar 26 columns. Dashboard,
top to bottom: state bar 2, metrics 5, globe/connect hero (7 to 17), traffic
strip 4, node list the remainder. Minimum terminal 64 × 18; below that the app
says so instead of drawing fragments.

## Data typography

One formatter, `tokens::Metric`, and no exceptions:

- Bytes use binary units with a space and one decimal below 10 (`1.5 KiB/s`),
  none above (`10 KiB/s`), and always a unit, including `0 B/s`.
- Milliseconds use one decimal below 10 and none above (`4.2 ms`, `42 ms`).
- A value that was not measured prints as a word (`not checked`,
  `unavailable`), never as `0`, `—`, or `N/A`.
- Ages print as `just now`, `N s ago`, `N min ago`; the exact moment is kept in
  the ledger row's own timestamp.
- Columns are aligned with explicit widths (`{:<16}`), never tabs.

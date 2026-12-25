# Desktop security UX

The window's job is to be usable without ever implying a protection it has not
applied. This spec covers the four surfaces that carry security claims, the copy
rules they obey, and the manual matrix a person must run on a real machine.

## Invariants

1. **Green needs a measurement.** No element is drawn in the success colour
   because a preference is set. The leak rows use `LeakCheck::pass`, which takes
   its evidence as an argument; the kill switch says "requested"; the lock says
   it is a shoulder-surfing guard.
2. **A preference is not a state.** Settings writes what the user wants. The
   engine owns what is true. Where the two differ, the copy names the owner.
3. **Absence is stated.** A check that has not run reads `not checked` with the
   reason, never a dash and never a zero.
4. **Every protection names its owner.** This window stores requests and shows
   the engine's observed state; it does not pretend to install a firewall,
   create a TUN device, verify a remote handshake, or apply split tunnelling.

## Surfaces

### First launch

| element | content |
| --- | --- |
| step 1 | three facts: nothing is sent until you connect; keys stay on this device; carrying is measured after the local listener accepts a connection and engine counters move, not a handshake claim |
| step 2 | "connect now" or "open the window", with the profile name if one exists |
| persistence | `settings.onboarding_done` in the shared database |

The card cannot be dismissed by clicking outside it, because a person who clicks
past it has not read it. `--onboarding` includes it in a capture run.

### Idle lock

| element | content |
| --- | --- |
| trigger | `auto_lock_minutes` of no input, and only when a PIN hash exists |
| coverage | the whole window, including profile name and listener address |
| entry | masked field, `Enter` or "Unlock" |
| failure | "That PIN does not match." and the field clears |
| exit | "Quit" closes the window; there is no bypass |

The lock is not disk encryption and the card says so. It also cannot be turned
on without a PIN: auto-lock reads "off" until one is set, and setting one turns a
five-minute timer on.

### Security rows (Settings)

One scrolling page, Material switches on the right of each label. Order of
controls, and the sentence under each:

| control | values | what the copy says |
| --- | --- | --- |
| Kill switch (TUN mode) | switch | "Requested. The engine applies this when a TUN tunnel comes up; this window never applies it, and this build creates no TUN device." Off: traffic may leave without protection and nothing here blocks that |
| Split tunnelling | off / allow only / exclude | the mode is a rule set, and `SplitTunnel::normalized` rejects an empty list: the row shows the error and saves nothing |
| Trusted networks | one CIDR per line | stored in the shared database, and this window does not skip auto-connect on them |
| Auto-connect | switch | connects on start only when onboarding is done and a profile is stored; the trusted networks above are not consulted |
| Launch at login | switch | reads the login item from disk and says which of the two it found; on Windows it reports the command still to run |
| Auto-lock | off / 5 / 10 / 30 min | needs a PIN; the timer starts at the last input |
| PIN | new / confirm / set / remove | Argon2id hash, random salt, never the PIN itself |

At 800 logical pixels the page scrolls, with the bar always visible. Nothing is
drawn behind the window edge.

### Leak test (Diagnostics)

| row | measured by | a pass requires |
| --- | --- | --- |
| Public IP | `api.ipify.org:80` through the local proxy and directly | two different addresses, both shown |
| IPv6 | `[2606:4700:4700::1111]:443` through the proxy and directly | either confinement, or no IPv6 path at all, with the failing connect quoted |
| DNS | nothing | a resolver observation, which this build does not make |

The summary line reads `n of 3 measured` and the strict overall verdict; with
DNS unmeasured the overall can never be a pass, and the card says that rather
than averaging.

## Copy rules

- A number carries its unit and, where it matters, the method: "one request
  exited as …", "measured this session".
- A failure quotes the error string from the layer that failed, not a synonym.
- "Never" and "only" are used only where a test enforces them.
- No sentence promises a platform behaviour the code does not have. The tray,
  global shortcut, keychain, WireGuard tunnel and split-tunnel application are
  absent, and nothing on screen mentions them.

## Accessibility

- Data is monospaced and carries its unit; prose is proportional. The golden
  palette's contrast ratios are recorded in `docs/design/05-desktop-window.md`,
  not eyeballed.
- Colour is never the only signal: every status has a glyph (`✓`, `✕`, `·`) and a
  word.
- The lock is operable with `Tab`, `Enter` and `Space`.
- Motion can be reduced (Settings → Motion), which stops the ambient globe
  animation while keeping measurement-driven movement.
- The window has no sound and no flashing above 3 Hz.

## Manual matrix (what is and is not executable here)

The UI-only rows below can run in this tree. Tunnel, firewall, and provider rows
remain unverified because this build has no TUN device, daemon-backed provider,
remote handshake, or firewall adapter.

| # | action | current observable | limit |
| --- | --- | --- | --- |
| 1 | connect with a stored profile | `Listening` after the local listener accepts; `Carrying` only after engine counters move | no remote handshake is verified |
| 2 | run the leak test without a tunnel | IPv6 may pass when both paths fail; Public IP stays `not checked` without a tunneled answer | DNS has no resolver probe |
| 3 | toggle launch at login | the saved preference and platform login-item result are shown | live reboot verification is platform-dependent |
| 4 | set a PIN, wait for the lock, enter a wrong PIN | refusal, field clears, and the overlay stays open | it is a screen lock, not disk encryption |
| 5 | set split tunnelling or the kill switch | the request is stored and labelled as not applied by this window | the engine must apply it before protection exists |
| 6 | pull the network cable or kill the app in a real TUN session | unverified in this build | needs a real provider, TUN and firewall |

## Out of scope (and therefore not drawn)

Tray icon, global shortcut, OS keychain, WireGuard keys and handshakes, update
UI, network-change re-application by a supervisor, and any form of telemetry.

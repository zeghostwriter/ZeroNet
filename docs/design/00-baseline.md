# Baseline before the creative pass

Recorded at the start of the session, before any file in this change existed.

- **Repo:** `zeronet-tui`, the desktop app inside the `ZeroNet` Rust workspace (20 crates). It is a ratatui interface, 47 321 lines across 49 modules, not a web app: there is no browser, no DOM, and no ARIA.
- **Screens:** six tabs, Dashboard, Subscriptions, IP Scanner, My server, Activity, Settings. Navigation was icon + label, not numbered.
- **What the Dashboard showed:** four metric cards (rate, rate, total sent, total received), the connect orb with the Braille globe, a node table and a latency panel. No traffic history, no named connection phase, no reason for a failure beyond a toast.
- **Theme system:** seven palettes in `theme.rs` (amber dark, nightshade, arctic, sakura, paper, contrast, phosphor), truecolor quantised to 256 or 16 colours. No motion tokens, no spacing tokens, no data-formatting rule.
- **Honesty features already present:** the app refuses to print a latency it did not measure (`---`), labels unrun probes as stale, and the engine reports `tun_active` separately from `tun_enabled`. There was no screen that separated a profile's claims from observed facts.
- **Profiles:** SQLite records with raw JSON, parsed by `zero-config`. Secrets lived in plain `String` fields; nothing stopped a UUID or private key from reaching a log or an exported config.
- **Gaps measured, not guessed:** no state machine (the UI mapped five daemon statuses straight to an orb colour), no evidence ledger, no per-session self test, no command palette, no redaction layer, no secret reveal affordance, no diff between diagnostic runs.
- **Test baseline:** `cargo test -p zeronet-tui` → **657 passed, 0 failed, 4 ignored**. Suites: 502 lib, 19 bin, 104 render, 6 connect lifecycle, 6 connection flow, 6 reality import, 10 tui, 4 TUN handover, 4 ignored live-network tests.
- **Build baseline:** incremental `cargo build -p zeronet-tui` in **14.8 s**; toolchain stable 1.100.0.
- **Working tree at baseline:** 29 modified files from earlier work (TLS, DNS, routing, docs), 1 439 insertions and 227 deletions. They are unrelated to this pass and were left untouched and uncommitted.
- **Repo conventions:** commits are a lowercase prose subject, then the same note in English and Persian; author is `ZeGhostWriter <zeghostwriter@users.noreply.github.com>`. No `AGENTS.md`, `CLAUDE.md`, or `CONTRIBUTING.md` exists; the README and module doc comments are the guidance.
- **Bind policy:** defaults are `127.0.0.1:10808` (SOCKS) and `127.0.0.1:10809` (HTTP), `allow_lan = false`. An explicit LAN sharing option exists in the product; the default path and everything this pass adds stay loopback-only.
- **What was missing for a person deciding whether to trust a profile:** a place where the profile's claims sat beside a measurement with its timestamp, and a place where "not checked" was a first-class value rather than an empty cell.

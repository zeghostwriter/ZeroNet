# 0009 — Update checking exists in the terminal app only

- Status: partial
- Date: 2026-12-05

## Context

A network client that never updates ships known-broken transports. But an update
checker is also a phone-home, and this app's promise is that it does not call
home.

## Decision

The terminal app checks for updates as an explicit, user-initiated action
(`zeronet-tui/src/app_update.rs`). The desktop window does not check at all: it
has no update UI, no startup check and no background fetch.

An update must never be installed silently, and a downloaded binary must be
verified before it replaces a running one. The verification scheme is not chosen
or implemented.

## Consequences

- The desktop user learns about updates out of band. That is a real gap in the
  product, stated rather than hidden behind a green "up to date" badge.
- No signature verification exists, so no auto-update may be built on this yet.

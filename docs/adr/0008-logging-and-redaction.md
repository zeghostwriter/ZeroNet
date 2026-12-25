# 0008 — Nothing logs a secret, and the bundle is already redacted

- Status: accepted
- Date: 2026-12-05

## Context

A VPN client's diagnostics are the most likely place for a key or a password to
escape, because that is exactly the file users are asked to send.

## Decision

- `redact` helpers (existing in `zeronet-tui`) mask credentials in anything the
  UI displays or exports.
- `Diagnostics` in `zero-vpn` is a struct of already-safe fields: provider name,
  state label, two booleans, a server count and notes. It has no field that could
  hold a key, a password or a profile body.
- The window writes no log file. It has no telemetry, no analytics and no remote
  endpoint, and the Settings plate says so in one sentence.
- The leak probes dial named endpoints and keep only the address; they never send
  an identifier.

## Consequences

- Whoever adds a field to `Diagnostics` must keep it safe to paste in public; the
  type is the guard, not a review habit.
- There is no rotating file log, so a support case depends on the exported bundle
  and the user's own reproduction.

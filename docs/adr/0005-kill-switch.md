# 0005 — The kill switch fails closed

- Status: accepted in policy and rule plans; not applied by any shell
- Date: 2026-12-05

## Context

A kill switch that can be cleared while the tunnel is down is worse than none:
it turns "your traffic is blocked" into "your traffic is not blocked, silently".
Every desktop client that shipped one has had a bug where an error while
removing rules left the machine open.

## Decision

Two layers, both in `zero-vpn`:

1. `policy.rs` — a state machine with one invariant: the block is removed only
   by an explicit, successful clear, and a failed clear re-arms it. It refuses
   to disable while connected, refuses to restore a "tunnel only" state after a
   crash without a tunnel, and reapplies on daemon restart or network change.
2. `firewall.rs` — per-platform rule plans: nftables on Linux, `pf` on macOS,
   default-block policy plus narrow allow rules on Windows, each capturing the
   policy it replaces so it can be restored. The executor validates interface
   names and executable paths and **refuses to install a plan that does not
   fail closed**.

## Consequences

- The desktop window writes the *preference* and says so: "requested · applied
  by the engine when it brings up the tunnel, never by this window".
- Plans and the state machine have tests; installing rules needs root and a
  firewall binary, neither present here, so application is unverified.

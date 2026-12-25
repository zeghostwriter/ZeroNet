# 0003 — Engine in-process, privileges via a narrow TUN helper

- Status: accepted; no root service
- Date: 2026-12-05

## Context

The engine needs a TUN device in TUN mode, which needs `CAP_NET_ADMIN` or root,
and firewall rules for the kill switch, which need root too. Handing the whole
engine root would give a network parser root privileges.

## Decision

The engine runs as the user. The only privileged action is creating the TUN
device: on Linux and macOS a small helper receives a prepared file descriptor
over a Unix socket (`zero-tun`, existing code, four tests). The shells never
escalate themselves; `zeronet-tui/src/elevate.rs` is the existing path for
asking, and `zero-vpn`'s firewall executor takes a `CommandRunner` so a caller
can supply a privileged runner instead of spawning `nft`/`pfctl` directly.

Each engine instance gets its own Tokio runtime on its own thread, because
dropping only the outer future left accept loops bound with `SO_REUSEPORT`, and
"disconnect" then disconnected nothing. That is existing behaviour in
`zeronet-tui/src/daemon.rs` and is kept.

## Consequences

- No root daemon exists. Firewall application is a plan plus an executor that
  refuses to install a plan which does not fail closed; wiring it to a
  privileged helper is **not done**.
- Kill-switch rule plans are unit-tested; applying them is not verified on this
  machine (no root, no `nft`, no `pfctl`).

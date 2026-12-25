# 0010 — Tests state their limits

- Status: accepted
- Date: 2026-12-05

## Context

A test suite that passes while the feature cannot run is a machine for producing
false confidence. This repository has platform code that CI builds but never
runs, and network code that CI cannot exercise at all.

## Decision

Three tiers, named in the docs and in this session's report:

1. **Verified by execution.** `zero-vpn` (78 tests: provider contract through the
   mock, kill-switch policy, firewall plans, split rules, file store permissions,
   autostart files, Argon2id PIN, leak verdicts, SOCKS/HTTP probe bytes against
   loopback fakes), `zeronet-tui`'s database tests (19), a `zeronet-gui` build and
   fourteen captures that each prove their own size. Three `#[ignore]`d live
   tests dial `api.ipify.org` on purpose and are run with `--ignored`.
2. **Implemented, unverified here.** Firewall rule installation, launch-at-login
   toggling in a running app, split-tunnel application in the engine, the
   Windows/macOS branches of every plan.
3. **Blocked, not claimed.** A real tunnel, a real handshake, real firewall
   rules: this machine has no `wg`, no `CAP_NET_ADMIN`, no `nft` and forbids
   network namespaces.

## Consequences

- CI builds Windows and macOS but runs no tests there; the GUI is compiled, never
  packaged.
- A PR that adds platform code must say which tier it reached. "Tests pass" is not
  a tier.

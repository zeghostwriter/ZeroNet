# 0004 — WireGuard as the tunnel, behind the provider interface

- Status: proposed; not implemented
- Date: 2026-12-05

## Context

The product is described as a VPN. The engine that exists is a proxy engine
(Xray-style outbounds) that binds loopback SOCKS/HTTP ports. There is also an
in-repo WireGuard stack (`zero-protocol/src/wg_stack.rs`) used for WARP, not for
a user-selectable tunnel.

## Decision

`VpnProvider` (`zero-vpn/src/provider.rs`) is the seam: `connect`, `disconnect`,
`status`, `list_servers`, `health_check`, `apply_kill_switch`,
`clear_kill_switch`, `set_split_tunnel`, `export_diagnostics`. A WireGuard
provider would sit behind it, using the platform's implementation: kernel
WireGuard on Linux, WireGuardNT on Windows, `wireguard-go` where neither is
available.

`Connected` is returned only after a handshake the provider verified. A dropped
tunnel goes to `Failed`, never lingers at `Connected`.

## Consequences

- No WireGuard provider, no key generation, no peer configuration, no handshake
  verification exist. `MockProvider` is the only implementation, and it is
  test-only: it verifies a scripted handshake and is honest about being a mock.
- This environment has no `wg`, no `wg-quick`, no `CAP_NET_ADMIN` and forbids
  network namespaces, so a real tunnel could not have been tested here. None was
  claimed.

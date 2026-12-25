# 0006 — Split tunneling is a rule set, not a checkbox

- Status: accepted in the model; engine application not wired
- Date: 2026-12-05

## Context

"Exclude these apps" is a promise about other processes' sockets. In proxy mode
the engine can route by destination and process; in TUN mode the routing table
decides. A UI that shows a green switch without knowing which of those is in
force is lying.

## Decision

`split.rs` models three modes — off, allow, exclude — normalises and
de-duplicates the app list, caps it, and rejects an empty list in a split mode
(an empty allow-list would block everything; an empty exclude-list would mean
nothing). The rules are stored in the shared settings row so both shells read
the same list.

`set_split_tunnel` on `VpnProvider` is where an engine applies them. The engine
already has per-app routing; the adapter that feeds these rules into it is not
written.

## Consequences

- Settings exposes the list and says where it takes effect; nothing claims it is
  active.
- An empty list in `allow`/`exclude` mode is refused at the model, so the state
  cannot exist even from a hand-edited database.

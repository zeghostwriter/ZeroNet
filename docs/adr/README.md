# Decisions

One file per decision that shapes the product. Each states its status honestly:
`accepted` means the code exists and is tested to the tier named in
`0010-testing-and-what-ci-cannot-see.md`; `proposed` means the seam exists and
the implementation does not.

| # | decision | status |
| --- | --- | --- |
| 0001 | Rust workspace, one core crate per concern | accepted |
| 0002 | egui/eframe is the desktop shell | accepted (no tray, no global shortcut) |
| 0003 | Engine in-process, privileges via a narrow TUN helper | accepted (no root service) |
| 0004 | WireGuard as the tunnel, behind the provider interface | proposed, not implemented |
| 0005 | The kill switch fails closed | accepted in policy and plans, not applied |
| 0006 | Split tunneling is a rule set, not a checkbox | accepted in the model, not wired |
| 0007 | Secrets on disk: 0600 files and Argon2id | accepted (no OS keychain) |
| 0008 | Nothing logs a secret, and the bundle is already redacted | accepted |
| 0009 | Update checking exists in the terminal app only | partial |
| 0010 | Tests state their limits | accepted |

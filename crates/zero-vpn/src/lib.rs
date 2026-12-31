//! The VPN product core: one provider interface, one policy engine, and the
//! platform plans that carry them out.
//!
//! The desktop window, the terminal app and any future shell all speak to a
//! [`VpnProvider`]. They never build firewall rules or match split-tunnel
//! rules themselves, so the two windows cannot disagree about what "connected"
//! or "kill switch on" means.
//!
//! Two rules run through every module:
//!
//! * **Connected means a verified handshake, nothing less.** A provider moves
//!   to [`ConnectionState::Connected`] only after its own handshake check
//!   succeeds; a dropped tunnel goes to `Failed`, never stays `Connected`.
//! * **The kill switch fails closed.** Removing the block is a separate,
//!   explicit act; an error while removing leaves the block in place.

pub mod autostart;
pub mod engines;
pub mod error;
pub mod firewall;
pub mod leak;
pub mod lock;
pub mod mock;
pub mod policy;
pub mod probe;
pub mod provider;
pub mod server;
pub mod split;
pub mod store;

pub use error::{FailureKind, VpnError};
pub use firewall::{FirewallMode, FirewallPlan};
pub use mock::MockProvider;
pub use policy::{KillSwitch, KillSwitchEvent, KillSwitchState};
pub use probe::{observe, Timeouts};
pub use provider::{ConnectionState, Diagnostics, Handshake, Health, Status, VpnProvider};
pub use server::{Server, ServerCatalog, ServerId};
pub use split::{SplitMode, SplitTunnel};

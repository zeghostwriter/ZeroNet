//! The provider interface every shell speaks to.
//!
//! A shell (the desktop window, the terminal app, a test) calls these methods
//! and draws the answer. It never starts an engine, writes a firewall rule or
//! decides that a tunnel is up; those are the provider's job, and the
//! interface below is the whole of what it may ask for.
//!
//! The one invariant a provider must keep: [`ConnectionState::Connected`] is
//! returned only after a handshake was verified. If the tunnel drops, the
//! state becomes `Failed` (or `Disconnected` after a clean stop) and never
//! lingers at `Connected`.

use serde::{Deserialize, Serialize};

use crate::error::{FailureKind, VpnError};
use crate::firewall::FirewallPlan;
use crate::server::{Server, ServerId};
use crate::split::SplitTunnel;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    Disconnected,
    Connecting { server: ServerId },
    Connected { server: ServerId },
    Disconnecting,
    Failed { kind: FailureKind, reason: String },
}

impl ConnectionState {
    pub fn label(&self) -> &'static str {
        match self {
            ConnectionState::Disconnected => "disconnected",
            ConnectionState::Connecting { .. } => "connecting",
            ConnectionState::Connected { .. } => "connected",
            ConnectionState::Disconnecting => "disconnecting",
            ConnectionState::Failed { .. } => "failed",
        }
    }

    /// Whether the interface may draw this as a live tunnel.
    pub fn is_connected(&self) -> bool {
        matches!(self, ConnectionState::Connected { .. })
    }

    pub fn server(&self) -> Option<&ServerId> {
        match self {
            ConnectionState::Connecting { server } | ConnectionState::Connected { server } => {
                Some(server)
            }
            _ => None,
        }
    }
}

/// Evidence of one handshake: when it was checked and the round trip it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handshake {
    /// Unix milliseconds of the check.
    pub checked_at_ms: u64,
    pub round_trip_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    /// True only when the provider itself verified a handshake.
    pub handshake_verified: bool,
    pub handshake: Option<Handshake>,
    /// The provider's own words for anything wrong. Empty when healthy.
    pub detail: String,
}

impl Health {
    pub fn unverified(detail: impl Into<String>) -> Self {
        Self {
            handshake_verified: false,
            handshake: None,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: ConnectionState,
    pub kill_switch: bool,
    pub split_tunnel: bool,
    pub health: Health,
}

impl Status {
    pub fn disconnected() -> Self {
        Self {
            state: ConnectionState::Disconnected,
            kill_switch: false,
            split_tunnel: false,
            health: Health::unverified("nothing is connected"),
        }
    }
}

/// A redacted bundle for the Diagnostics screen. It is text a user may copy,
/// so every field here is already safe to show: no keys, passwords or ids.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostics {
    pub provider: String,
    pub state: String,
    pub kill_switch: bool,
    pub split_tunnel: bool,
    pub servers: usize,
    pub notes: Vec<String>,
}

/// The whole surface a shell may use.
///
/// Implementations are synchronous on purpose: a shell calls them from its
/// own thread, and an async engine is bridged inside the provider. That keeps
/// the interface usable from a test with no runtime, and from any UI toolkit.
pub trait VpnProvider: Send + Sync {
    /// Start a connection. Returns once the engine is asked to start; the
    /// handshake is reported by [`VpnProvider::health_check`] and reflected in
    /// [`VpnProvider::status`].
    fn connect(&mut self, server: &ServerId) -> Result<(), VpnError>;
    fn disconnect(&mut self) -> Result<(), VpnError>;
    fn status(&self) -> Status;
    fn list_servers(&self) -> Result<Vec<Server>, VpnError>;
    /// Verify the tunnel now. This is the only call that may promote the
    /// state to `Connected`.
    fn health_check(&mut self) -> Result<Health, VpnError>;
    fn apply_kill_switch(&mut self, plan: &FirewallPlan) -> Result<(), VpnError>;
    fn clear_kill_switch(&mut self) -> Result<(), VpnError>;
    fn set_split_tunnel(&mut self, rules: &SplitTunnel) -> Result<(), VpnError>;
    fn export_diagnostics(&self) -> Result<Diagnostics, VpnError>;
}

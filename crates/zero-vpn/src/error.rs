//! One error type for the product core.
//!
//! Every failure carries a kind so the interface can name the next action
//! instead of showing a sentence with no verb in it.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// The server or its configuration could not be read.
    Config,
    /// The daemon or engine refused to start.
    Engine,
    /// The tunnel came up but no handshake completed.
    Handshake,
    /// A privilege (root, admin, a firewall) is missing.
    Privilege,
    /// Something did not answer within its budget.
    Timeout,
    /// A firewall or route command failed.
    Policy,
    /// Secure storage could not be used.
    Storage,
    /// Anything the caller could not classify.
    Other,
}

impl FailureKind {
    /// The next action, phrased as a verb.
    pub fn fix_hint(self) -> &'static str {
        match self {
            FailureKind::Config => "Pick another server, or fix the profile it names.",
            FailureKind::Engine => "Open Diagnostics for the engine's last lines, then retry.",
            FailureKind::Handshake => "Try another server; this one did not answer the handshake.",
            FailureKind::Privilege => "Grant the ZeroNet helper its permission, then retry.",
            FailureKind::Timeout => "Retry, or pick a server with a lower latency.",
            FailureKind::Policy => "Turn the kill switch off only after disconnecting; a blocked rule was left in place.",
            FailureKind::Storage => "Check that your login keychain or home directory is writable.",
            FailureKind::Other => "Open Diagnostics to see which check failed.",
        }
    }
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum VpnError {
    #[error("no such server: {0}")]
    UnknownServer(String),
    #[error("not connected")]
    NotConnected,
    #[error("a connection is already in progress")]
    Busy,
    #[error("the handshake was not verified")]
    Handshake,
    #[error("kill switch is active; disconnect before turning it off")]
    KillSwitchBusy,
    #[error("firewall command failed: {0}")]
    Policy(String),
    #[error("secure storage failed: {0}")]
    Storage(String),
    #[error("the platform does not support {0} yet")]
    Unsupported(&'static str),
    #[error("{kind:?}: {reason}")]
    Failed { kind: FailureKind, reason: String },
}

impl VpnError {
    pub fn kind(&self) -> FailureKind {
        match self {
            VpnError::Policy(_) => FailureKind::Policy,
            VpnError::Storage(_) => FailureKind::Storage,
            VpnError::Handshake => FailureKind::Handshake,
            VpnError::KillSwitchBusy | VpnError::Unsupported(_) => FailureKind::Privilege,
            VpnError::Busy => FailureKind::Engine,
            VpnError::UnknownServer(_) | VpnError::NotConnected => FailureKind::Config,
            VpnError::Failed { kind, .. } => *kind,
        }
    }
}

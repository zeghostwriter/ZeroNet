//! A provider for tests and CI: real state transitions, no sockets.
//!
//! It keeps the same rules as a real provider: a connection is promoted to
//! `Connected` only by a successful [`MockProvider::health_check`], a dropped
//! tunnel becomes `Failed`, and the kill switch is never cleared by a drop.
//! Failures can be scripted so error-recovery flows are exercised without a
//! network.

use crate::error::{FailureKind, VpnError};
use crate::firewall::FirewallPlan;
use crate::provider::{ConnectionState, Diagnostics, Handshake, Health, Status, VpnProvider};
use crate::server::{Server, ServerId};
use crate::split::SplitTunnel;

#[derive(Debug)]
pub struct MockProvider {
    servers: Vec<Server>,
    state: ConnectionState,
    health: Health,
    kill_switch: bool,
    split: SplitTunnel,
    scripted: Option<FailureKind>,
    handshakes: u32,
    tunnel_alive: bool,
}

impl MockProvider {
    pub fn new(servers: Vec<Server>) -> Self {
        Self {
            servers,
            state: ConnectionState::Disconnected,
            health: Health::unverified("nothing is connected"),
            kill_switch: false,
            split: SplitTunnel::default(),
            scripted: None,
            handshakes: 0,
            tunnel_alive: false,
        }
    }

    /// Make the next handshake fail with `kind`.
    pub fn script_failure(&mut self, kind: FailureKind) {
        self.scripted = Some(kind);
    }

    /// Simulate the tunnel dying underneath the app (network drop, server
    /// restart). The kill switch, if armed, stays armed.
    pub fn drop_tunnel(&mut self) {
        if matches!(
            self.state,
            ConnectionState::Connected { .. } | ConnectionState::Connecting { .. }
        ) {
            self.tunnel_alive = false;
            self.health = Health::unverified("the tunnel dropped");
            self.state = ConnectionState::Failed {
                kind: FailureKind::Handshake,
                reason: "the tunnel dropped before the next check".into(),
            };
        }
    }

    pub fn handshakes(&self) -> u32 {
        self.handshakes
    }

    pub fn split(&self) -> &SplitTunnel {
        &self.split
    }
}

impl VpnProvider for MockProvider {
    fn connect(&mut self, server: &ServerId) -> Result<(), VpnError> {
        if !self.servers.iter().any(|s| &s.id == server) {
            return Err(VpnError::UnknownServer(server.0.clone()));
        }
        if matches!(
            self.state,
            ConnectionState::Connecting { .. }
                | ConnectionState::Connected { .. }
                | ConnectionState::Disconnecting
        ) {
            return Err(VpnError::Busy);
        }
        self.tunnel_alive = true;
        self.health = Health::unverified("waiting for the handshake");
        self.state = ConnectionState::Connecting {
            server: server.clone(),
        };
        Ok(())
    }

    fn disconnect(&mut self) -> Result<(), VpnError> {
        if self.state == ConnectionState::Disconnected {
            return Err(VpnError::NotConnected);
        }
        self.state = ConnectionState::Disconnecting;
        self.tunnel_alive = false;
        self.health = Health::unverified("disconnected");
        self.state = ConnectionState::Disconnected;
        Ok(())
    }

    fn status(&self) -> Status {
        Status {
            state: self.state.clone(),
            kill_switch: self.kill_switch,
            split_tunnel: !self.split.is_off(),
            health: self.health.clone(),
        }
    }

    fn list_servers(&self) -> Result<Vec<Server>, VpnError> {
        Ok(self.servers.clone())
    }

    fn health_check(&mut self) -> Result<Health, VpnError> {
        let server = match self.state.clone() {
            ConnectionState::Connecting { server } | ConnectionState::Connected { server } => {
                server
            }
            _ => return Ok(Health::unverified("nothing is connected")),
        };
        if !self.tunnel_alive {
            self.health = Health::unverified("the tunnel is down");
            return Ok(self.health.clone());
        }
        if let Some(kind) = self.scripted.take() {
            self.health = Health::unverified(format!("scripted failure: {kind:?}"));
            self.state = ConnectionState::Failed {
                kind,
                reason: format!("scripted failure: {kind:?}"),
            };
            return Ok(self.health.clone());
        }
        self.handshakes += 1;
        let handshake = Handshake {
            checked_at_ms: 0,
            round_trip_ms: 20,
        };
        self.health = Health {
            handshake_verified: true,
            handshake: Some(handshake),
            detail: String::new(),
        };
        self.state = ConnectionState::Connected { server };
        Ok(self.health.clone())
    }

    fn apply_kill_switch(&mut self, plan: &FirewallPlan) -> Result<(), VpnError> {
        if !plan.fails_closed() {
            return Err(VpnError::Policy("the plan does not fail closed".into()));
        }
        self.kill_switch = true;
        Ok(())
    }

    fn clear_kill_switch(&mut self) -> Result<(), VpnError> {
        if matches!(self.state, ConnectionState::Connected { .. }) {
            return Err(VpnError::KillSwitchBusy);
        }
        self.kill_switch = false;
        Ok(())
    }

    fn set_split_tunnel(&mut self, rules: &SplitTunnel) -> Result<(), VpnError> {
        self.split = rules.normalized()?;
        Ok(())
    }

    fn export_diagnostics(&self) -> Result<Diagnostics, VpnError> {
        Ok(Diagnostics {
            provider: "mock".into(),
            state: self.state.label().into(),
            kill_switch: self.kill_switch,
            split_tunnel: !self.split.is_off(),
            servers: self.servers.len(),
            notes: vec![
                format!("handshakes verified this session: {}", self.handshakes),
                "no keys, addresses or configuration are included".into(),
            ],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{FirewallContext, FirewallMode, Platform};
    use crate::split::SplitMode;

    fn provider() -> MockProvider {
        MockProvider::new(vec![Server {
            id: ServerId("nl-1".into()),
            name: "Amsterdam".into(),
            country_code: "NL".into(),
            country: "Netherlands".into(),
            city: "Amsterdam".into(),
            protocol: "vless".into(),
            load: 10,
            latency_ms: Some(42),
        }])
    }

    fn plan() -> FirewallPlan {
        FirewallPlan::build(
            Platform::Linux,
            FirewallMode::Block,
            &FirewallContext::new("zeronet0", "203.0.113.5:51820".parse().unwrap()),
        )
        .unwrap()
    }

    #[test]
    fn connecting_is_not_connected_until_the_handshake_is_verified() {
        let mut provider = provider();
        provider.connect(&ServerId("nl-1".into())).unwrap();
        assert!(
            !provider.status().state.is_connected(),
            "connecting is not connected"
        );
        let health = provider.health_check().unwrap();
        assert!(health.handshake_verified);
        assert!(provider.status().state.is_connected());
    }

    #[test]
    fn a_scripted_handshake_failure_never_promotes_the_state() {
        let mut provider = provider();
        provider.script_failure(FailureKind::Timeout);
        provider.connect(&ServerId("nl-1".into())).unwrap();
        let health = provider.health_check().unwrap();
        assert!(!health.handshake_verified);
        assert!(!provider.status().state.is_connected());
        assert!(matches!(
            provider.status().state,
            ConnectionState::Failed { .. }
        ));
    }

    #[test]
    fn a_tunnel_drop_keeps_the_kill_switch_armed() {
        let mut provider = provider();
        provider.apply_kill_switch(&plan()).unwrap();
        provider.connect(&ServerId("nl-1".into())).unwrap();
        provider.health_check().unwrap();
        provider.drop_tunnel();
        let status = provider.status();
        assert!(!status.state.is_connected());
        assert!(status.kill_switch, "a drop must not open the network");
        assert!(!status.health.handshake_verified);
    }

    #[test]
    fn a_plan_that_does_not_fail_closed_is_refused() {
        let mut provider = provider();
        let mut bad = plan();
        bad.platform = Platform::Other;
        assert!(provider.apply_kill_switch(&bad).is_err());
        assert!(!provider.status().kill_switch);
    }

    #[test]
    fn clearing_while_connected_is_refused() {
        let mut provider = provider();
        provider.apply_kill_switch(&plan()).unwrap();
        provider.connect(&ServerId("nl-1".into())).unwrap();
        provider.health_check().unwrap();
        assert_eq!(provider.clear_kill_switch(), Err(VpnError::KillSwitchBusy));
        provider.disconnect().unwrap();
        provider.clear_kill_switch().unwrap();
        assert!(!provider.status().kill_switch);
    }

    #[test]
    fn split_tunnel_is_validated_and_reversible() {
        let mut provider = provider();
        provider
            .set_split_tunnel(&SplitTunnel::new(SplitMode::Deny, ["steam"]))
            .unwrap();
        assert!(provider.status().split_tunnel);
        assert!(provider
            .set_split_tunnel(&SplitTunnel::new(SplitMode::Allow, [""]))
            .is_err());
        provider.set_split_tunnel(&SplitTunnel::default()).unwrap();
        assert!(!provider.status().split_tunnel);
    }

    #[test]
    fn reconnecting_is_busy_and_unknown_servers_are_named() {
        let mut provider = provider();
        provider.connect(&ServerId("nl-1".into())).unwrap();
        assert_eq!(
            provider.connect(&ServerId("nl-1".into())),
            Err(VpnError::Busy)
        );
        provider.disconnect().unwrap();
        assert!(matches!(
            provider.connect(&ServerId("xx".into())),
            Err(VpnError::UnknownServer(_))
        ));
    }

    #[test]
    fn diagnostics_carry_no_secret_fields() {
        let provider = provider();
        let diag = provider.export_diagnostics().unwrap();
        assert_eq!(diag.provider, "mock");
        assert_eq!(diag.servers, 1);
        let text = format!("{diag:?}").to_lowercase();
        for banned in ["password", "private", "uuid", "token", "key="] {
            assert!(!text.contains(banned), "diagnostics mention {banned}");
        }
    }
}

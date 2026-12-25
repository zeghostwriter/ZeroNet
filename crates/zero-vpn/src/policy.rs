//! The kill switch as a state machine, separate from the commands that carry
//! it out.
//!
//! The machine decides *which* rule set should be in force; [`crate::firewall`]
//! builds it and a privileged executor applies it. That split is what makes
//! the dangerous cases testable without a firewall: a tunnel drop, a crash, a
//! daemon restart, a network change.
//!
//! The invariant: while the user wants the kill switch on, the state is never
//! `Disabled`. A failed attempt to clear the rules is reported, and the caller
//! must put the block back ([`KillSwitch::rearm_after_failed_clear`]); the
//! machine never assumes the firewall listened.

use serde::{Deserialize, Serialize};

use crate::error::VpnError;
use crate::firewall::FirewallMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchState {
    #[default]
    Disabled,
    /// Rules in force, only loopback / endpoint / LAN allowed.
    Blocking,
    /// Rules in force, the tunnel is also allowed.
    TunnelOnly,
}

impl KillSwitchState {
    pub fn label(self) -> &'static str {
        match self {
            KillSwitchState::Disabled => "off",
            KillSwitchState::Blocking => "blocking",
            KillSwitchState::TunnelOnly => "tunnel only",
        }
    }

    pub fn mode(self) -> Option<FirewallMode> {
        match self {
            KillSwitchState::Disabled => None,
            KillSwitchState::Blocking => Some(FirewallMode::Block),
            KillSwitchState::TunnelOnly => Some(FirewallMode::TunnelOnly),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillSwitchEvent {
    /// The user turned it on.
    Enable,
    /// The user turned it off. Refused while the tunnel is up.
    Disable,
    /// The tunnel is verified up.
    TunnelUp,
    /// The tunnel dropped, stopped, or failed.
    TunnelDown,
    /// A fresh process read its persisted state, or the setting.
    Recover {
        persisted: KillSwitchState,
        desired: bool,
    },
    /// The firewall was reloaded or the network changed: put the rules back.
    Reapply,
}

/// What the executor must do after a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillSwitchAction {
    None,
    /// Build and install the plan for this mode.
    Apply(FirewallMode),
    /// Remove the rules. Only ever returned when the tunnel is down.
    Clear,
}

#[derive(Debug, Clone)]
pub struct KillSwitch {
    state: KillSwitchState,
    desired: bool,
    tunnel_up: bool,
}

impl Default for KillSwitch {
    fn default() -> Self {
        Self {
            state: KillSwitchState::Disabled,
            desired: false,
            tunnel_up: false,
        }
    }
}

impl KillSwitch {
    pub fn new(desired: bool) -> Self {
        Self {
            state: KillSwitchState::Disabled,
            desired,
            tunnel_up: false,
        }
    }

    pub fn state(&self) -> KillSwitchState {
        self.state
    }

    pub fn desired(&self) -> bool {
        self.desired
    }

    pub fn tunnel_up(&self) -> bool {
        self.tunnel_up
    }

    /// True whenever the user wants protection: the state must never be
    /// `Disabled` in that case.
    pub fn fails_closed(&self) -> bool {
        !self.desired || self.state != KillSwitchState::Disabled
    }

    pub fn transition(&mut self, event: KillSwitchEvent) -> Result<KillSwitchAction, VpnError> {
        match event {
            KillSwitchEvent::Enable => {
                self.desired = true;
                let mode = if self.tunnel_up {
                    FirewallMode::TunnelOnly
                } else {
                    FirewallMode::Block
                };
                let target = if self.tunnel_up {
                    KillSwitchState::TunnelOnly
                } else {
                    KillSwitchState::Blocking
                };
                if self.state == target {
                    Ok(KillSwitchAction::None)
                } else {
                    self.state = target;
                    Ok(KillSwitchAction::Apply(mode))
                }
            }
            KillSwitchEvent::Disable => {
                if self.tunnel_up {
                    return Err(VpnError::KillSwitchBusy);
                }
                self.desired = false;
                if self.state == KillSwitchState::Disabled {
                    Ok(KillSwitchAction::None)
                } else {
                    // The state stays until the executor confirms the clear.
                    Ok(KillSwitchAction::Clear)
                }
            }
            KillSwitchEvent::TunnelUp => {
                self.tunnel_up = true;
                if self.desired && self.state != KillSwitchState::TunnelOnly {
                    self.state = KillSwitchState::TunnelOnly;
                    Ok(KillSwitchAction::Apply(FirewallMode::TunnelOnly))
                } else {
                    Ok(KillSwitchAction::None)
                }
            }
            KillSwitchEvent::TunnelDown => {
                let was = self.tunnel_up;
                self.tunnel_up = false;
                if self.desired && (was || self.state == KillSwitchState::TunnelOnly) {
                    self.state = KillSwitchState::Blocking;
                    Ok(KillSwitchAction::Apply(FirewallMode::Block))
                } else {
                    Ok(KillSwitchAction::None)
                }
            }
            KillSwitchEvent::Recover { persisted, desired } => {
                self.desired = desired;
                self.tunnel_up = false;
                if desired || persisted != KillSwitchState::Disabled {
                    // Never trust a persisted "tunnel only": after a crash
                    // there is no tunnel, so the block goes first.
                    self.state = KillSwitchState::Blocking;
                    Ok(KillSwitchAction::Apply(FirewallMode::Block))
                } else {
                    self.state = KillSwitchState::Disabled;
                    Ok(KillSwitchAction::None)
                }
            }
            KillSwitchEvent::Reapply => match self.state.mode() {
                Some(mode) => Ok(KillSwitchAction::Apply(mode)),
                None => Ok(KillSwitchAction::None),
            },
        }
    }

    /// Call after [`KillSwitchAction::Clear`] failed: the rules may still be up,
    /// so the machine goes back to blocking and asks for the block again.
    pub fn rearm_after_failed_clear(&mut self) -> KillSwitchAction {
        self.desired = true;
        self.state = KillSwitchState::Blocking;
        KillSwitchAction::Apply(FirewallMode::Block)
    }

    /// Call after [`KillSwitchAction::Clear`] succeeded.
    pub fn cleared(&mut self) {
        self.state = KillSwitchState::Disabled;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armed() -> KillSwitch {
        let mut ks = KillSwitch::new(false);
        assert_eq!(
            ks.transition(KillSwitchEvent::Enable).unwrap(),
            KillSwitchAction::Apply(FirewallMode::Block)
        );
        ks
    }

    #[test]
    fn enabling_blocks_before_any_tunnel_exists() {
        let ks = armed();
        assert_eq!(ks.state(), KillSwitchState::Blocking);
        assert!(ks.fails_closed());
    }

    #[test]
    fn a_tunnel_drop_goes_back_to_blocking() {
        let mut ks = armed();
        assert_eq!(
            ks.transition(KillSwitchEvent::TunnelUp).unwrap(),
            KillSwitchAction::Apply(FirewallMode::TunnelOnly)
        );
        assert_eq!(
            ks.transition(KillSwitchEvent::TunnelDown).unwrap(),
            KillSwitchAction::Apply(FirewallMode::Block)
        );
        assert_eq!(
            ks.state(),
            KillSwitchState::Blocking,
            "a drop never disables the switch"
        );
        assert!(ks.fails_closed());
    }

    #[test]
    fn disabling_while_connected_is_refused() {
        let mut ks = armed();
        ks.transition(KillSwitchEvent::TunnelUp).unwrap();
        assert_eq!(
            ks.transition(KillSwitchEvent::Disable),
            Err(VpnError::KillSwitchBusy)
        );
        assert_eq!(ks.state(), KillSwitchState::TunnelOnly);
    }

    #[test]
    fn disabling_when_down_clears_only_after_confirmation() {
        let mut ks = armed();
        assert_eq!(
            ks.transition(KillSwitchEvent::Disable).unwrap(),
            KillSwitchAction::Clear
        );
        assert_eq!(
            ks.state(),
            KillSwitchState::Blocking,
            "state waits for the executor"
        );
        ks.cleared();
        assert_eq!(ks.state(), KillSwitchState::Disabled);
    }

    #[test]
    fn a_failed_clear_rearms_the_block() {
        let mut ks = armed();
        ks.transition(KillSwitchEvent::Disable).unwrap();
        // The executor could not remove the rules.
        assert_eq!(
            ks.rearm_after_failed_clear(),
            KillSwitchAction::Apply(FirewallMode::Block)
        );
        assert_eq!(ks.state(), KillSwitchState::Blocking);
        assert!(ks.fails_closed());
    }

    #[test]
    fn crash_recovery_never_restores_tunnel_only_without_a_tunnel() {
        let mut ks = KillSwitch::default();
        let action = ks
            .transition(KillSwitchEvent::Recover {
                persisted: KillSwitchState::TunnelOnly,
                desired: true,
            })
            .unwrap();
        assert_eq!(action, KillSwitchAction::Apply(FirewallMode::Block));
        assert_eq!(ks.state(), KillSwitchState::Blocking);
    }

    #[test]
    fn recovery_with_nothing_persisted_and_no_setting_stays_off() {
        let mut ks = KillSwitch::default();
        let action = ks
            .transition(KillSwitchEvent::Recover {
                persisted: KillSwitchState::Disabled,
                desired: false,
            })
            .unwrap();
        assert_eq!(action, KillSwitchAction::None);
        assert_eq!(ks.state(), KillSwitchState::Disabled);
    }

    #[test]
    fn a_daemon_restart_or_network_change_reapplies_the_current_mode() {
        let mut ks = armed();
        ks.transition(KillSwitchEvent::TunnelUp).unwrap();
        assert_eq!(
            ks.transition(KillSwitchEvent::Reapply).unwrap(),
            KillSwitchAction::Apply(FirewallMode::TunnelOnly)
        );
        ks.transition(KillSwitchEvent::TunnelDown).unwrap();
        assert_eq!(
            ks.transition(KillSwitchEvent::Reapply).unwrap(),
            KillSwitchAction::Apply(FirewallMode::Block)
        );
    }

    #[test]
    fn state_is_never_disabled_while_desired() {
        let mut ks = armed();
        for event in [
            KillSwitchEvent::TunnelUp,
            KillSwitchEvent::TunnelDown,
            KillSwitchEvent::Reapply,
            KillSwitchEvent::Enable,
        ] {
            ks.transition(event).unwrap();
            assert!(ks.fails_closed(), "after {event:?}");
        }
    }
}

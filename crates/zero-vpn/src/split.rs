//! Split tunneling, as a rule set both the engine and the platform plans read.
//!
//! Two modes, one list:
//!
//! * [`SplitMode::Off`] every application goes through the tunnel.
//! * [`SplitMode::Allow`] only the listed applications go through it.
//! * [`SplitMode::Deny`] every application goes through it except the listed.
//!
//! An application is named by something the platform can match: an absolute
//! executable path on Linux and macOS, an executable name or path on Windows.
//! The rules are explicit and reversible: [`SplitTunnel::normalized`] returns
//! the canonical form, and turning the mode to `Off` is always a full revert.

use serde::{Deserialize, Serialize};

use crate::error::VpnError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitMode {
    #[default]
    Off,
    Allow,
    Deny,
}

impl SplitMode {
    pub fn label(self) -> &'static str {
        match self {
            SplitMode::Off => "off",
            SplitMode::Allow => "allow only",
            SplitMode::Deny => "exclude",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            SplitMode::Off => "off",
            SplitMode::Allow => "allow",
            SplitMode::Deny => "deny",
        }
    }

    pub fn parse(text: &str) -> Self {
        match text.trim().to_ascii_lowercase().as_str() {
            "allow" => SplitMode::Allow,
            "deny" | "exclude" => SplitMode::Deny,
            _ => SplitMode::Off,
        }
    }
}

/// A list of application matchers plus the mode that reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitTunnel {
    pub mode: SplitMode,
    pub apps: Vec<String>,
}

impl SplitTunnel {
    pub const MAX_APPS: usize = 64;

    pub fn new(mode: SplitMode, apps: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            mode,
            apps: apps.into_iter().map(Into::into).collect(),
        }
    }

    /// Validate and canonicalize: trim, drop empties, de-duplicate
    /// case-sensitively on paths and case-insensitively on Windows-style bare
    /// names, and cap the list.
    ///
    /// Fails closed on nonsense: a mode that is not `Off` with an empty list
    /// would mean "send everything" (Allow) or "send everything" (Deny), which
    /// is a silent no-op the user did not ask for, so it is rejected.
    pub fn normalized(&self) -> Result<Self, VpnError> {
        let mut apps: Vec<String> = Vec::new();
        for app in &self.apps {
            let app = app.trim();
            if app.is_empty() {
                continue;
            }
            if app.len() > 1024 || app.contains('\u{0}') {
                return Err(VpnError::Failed {
                    kind: crate::error::FailureKind::Config,
                    reason: format!("not an application name: {app:?}"),
                });
            }
            if !apps.iter().any(|kept| kept.eq_ignore_ascii_case(app)) {
                apps.push(app.to_string());
            }
        }
        apps.truncate(Self::MAX_APPS);
        if self.mode != SplitMode::Off && apps.is_empty() {
            return Err(VpnError::Failed {
                kind: crate::error::FailureKind::Config,
                reason: "split tunneling needs at least one application".into(),
            });
        }
        Ok(Self {
            mode: self.mode,
            apps,
        })
    }

    /// Should `app` use the tunnel, given the mode and list?
    pub fn tunnels(&self, app: &str) -> bool {
        let listed = self.apps.iter().any(|kept| kept.eq_ignore_ascii_case(app));
        match self.mode {
            SplitMode::Off => true,
            SplitMode::Allow => listed,
            SplitMode::Deny => !listed,
        }
    }

    pub fn is_off(&self) -> bool {
        self.mode == SplitMode::Off
    }

    /// A one-line summary for a status plate.
    pub fn summary(&self) -> String {
        match self.mode {
            SplitMode::Off => "off · every app uses the tunnel".into(),
            SplitMode::Allow => format!("allow only · {} apps", self.apps.len()),
            SplitMode::Deny => format!("exclude · {} apps", self.apps.len()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_decide_who_tunnels() {
        let off = SplitTunnel::new(SplitMode::Off, ["firefox"]);
        assert!(off.tunnels("firefox") && off.tunnels("steam"));

        let allow = SplitTunnel::new(SplitMode::Allow, ["firefox"]);
        assert!(allow.tunnels("Firefox") && !allow.tunnels("steam"));

        let deny = SplitTunnel::new(SplitMode::Deny, ["steam"]);
        assert!(!deny.tunnels("steam") && deny.tunnels("firefox"));
    }

    #[test]
    fn normalization_trims_dedupes_and_caps() {
        let raw = SplitTunnel::new(SplitMode::Deny, ["  firefox ", "FIREFOX", "", "steam"]);
        let clean = raw.normalized().unwrap();
        assert_eq!(clean.apps, ["firefox", "steam"]);

        let many: Vec<String> = (0..100).map(|n| format!("app-{n}")).collect();
        let capped = SplitTunnel::new(SplitMode::Allow, many)
            .normalized()
            .unwrap();
        assert_eq!(capped.apps.len(), SplitTunnel::MAX_APPS);
    }

    #[test]
    fn an_empty_list_in_a_split_mode_is_rejected() {
        for mode in [SplitMode::Allow, SplitMode::Deny] {
            let empty = SplitTunnel::new(mode, Vec::<String>::new());
            assert!(
                empty.normalized().is_err(),
                "{mode:?} with no apps must not pass"
            );
        }
        assert!(SplitTunnel::new(SplitMode::Off, Vec::<String>::new())
            .normalized()
            .is_ok());
    }

    #[test]
    fn a_nul_byte_or_absurd_length_is_rejected() {
        let nul = SplitTunnel::new(SplitMode::Deny, ["fire\u{0}fox"]);
        assert!(nul.normalized().is_err());
        let long = SplitTunnel::new(SplitMode::Deny, ["x".repeat(2000)]);
        assert!(long.normalized().is_err());
    }

    #[test]
    fn keys_round_trip() {
        for mode in [SplitMode::Off, SplitMode::Allow, SplitMode::Deny] {
            assert_eq!(SplitMode::parse(mode.key()), mode);
        }
        assert_eq!(SplitMode::parse("exclude"), SplitMode::Deny);
        assert_eq!(SplitMode::parse("nonsense"), SplitMode::Off);
    }
}

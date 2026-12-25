//! Diagnostics and repair.
//!
//! Five checks that a person can act on, each with a fix hint, plus a diff
//! against the previous run and a redacted bundle to hand to someone else.
//!
//! The checks are deliberately split between what this process can measure by
//! itself (ports, MTU, profile parse) and what needs the network (DNS, clock
//! reference). The second kind starts as `not checked` and runs only when the
//! user asks, because a diagnostics screen that silently dials out is the
//! thing this app exists not to be.
//!
//! Probes are injected. The port probe is real in production and a port-0
//! listener in tests; the DNS and clock probes are functions so no test ever
//! needs a packet.

use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::time::Instant;

use serde::Serialize;

use crate::redact;

/// One check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckId {
    SocksPort,
    HttpPort,
    Profile,
    Dns,
    Mtu,
    Clock,
}

impl CheckId {
    pub const ALL: [CheckId; 6] = [
        CheckId::SocksPort,
        CheckId::HttpPort,
        CheckId::Profile,
        CheckId::Dns,
        CheckId::Mtu,
        CheckId::Clock,
    ];

    pub fn title(self) -> &'static str {
        match self {
            CheckId::SocksPort => "SOCKS port",
            CheckId::HttpPort => "HTTP port",
            CheckId::Profile => "Profile parse",
            CheckId::Dns => "DNS lookup",
            CheckId::Mtu => "MTU",
            CheckId::Clock => "Clock skew",
        }
    }
}

/// The outcome of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Warn,
    Fail,
    /// Nothing has run. Distinct from every other value on purpose.
    Unrun,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Warn => "warn",
            Status::Fail => "fail",
            Status::Unrun => "not checked",
        }
    }

    pub fn glyph(self) -> char {
        match self {
            Status::Pass => '✓',
            Status::Warn => '!',
            Status::Fail => '✕',
            Status::Unrun => '·',
        }
    }
}

/// One row of the report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Check {
    #[serde(skip)]
    pub id: CheckId,
    pub status: Status,
    /// What was measured, in one sentence with units.
    pub detail: String,
    /// The next action when the status is not a pass.
    pub fix: String,
    #[serde(skip)]
    pub ran_at: Option<Instant>,
}

/// A resolver callable: one name in, the resolver that answered (or an error) out.
pub type DnsResolver<'a> = &'a dyn Fn(&str) -> Result<String, String>;

/// Inputs the report is built from.
#[derive(Clone)]
pub struct Inputs<'a> {
    pub socks_port: u16,
    pub http_port: u16,
    pub mtu: u16,
    pub profile: Option<&'a str>,
    /// Parses a profile and returns the protocol, or a field-specific error.
    pub parse: &'a dyn Fn(&str) -> Result<String, String>,
    /// Resolves one name and returns the resolver that answered, or an error.
    /// `None` leaves the check unrun.
    pub dns: Option<DnsResolver<'a>>,
    pub dns_name: &'a str,
    /// Difference between this machine's clock and a reference, if one was
    /// fetched by an explicit action.
    pub clock_skew_ms: Option<f64>,
    /// Why the reference could not be reached, when it could not. This is not
    /// a clock failure: it is an unrun check with a reason.
    pub clock_error: Option<String>,
}

/// What a port currently looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    Free,
    InUse,
    Denied,
}

/// Bind a loopback port to see whether anything else holds it.
///
/// Only ever `127.0.0.1`: the diagnostic must not open a public listener, and
/// binding `0.0.0.0` here would be exactly the mistake the product forbids.
pub fn port_state(port: u16) -> PortState {
    match TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)) {
        Ok(listener) => {
            drop(listener);
            PortState::Free
        }
        Err(error) => {
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                PortState::Denied
            } else {
                PortState::InUse
            }
        }
    }
}

/// A full run.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub checks: Vec<Check>,
    pub ran_at: Option<Instant>,
}

impl Report {
    /// Run everything that can run without the network. DNS and clock stay
    /// `not checked` unless their inputs are present.
    pub fn run(inputs: &Inputs<'_>, now: Instant) -> Self {
        let mut checks = Vec::with_capacity(CheckId::ALL.len());

        for (id, port) in [
            (CheckId::SocksPort, inputs.socks_port),
            (CheckId::HttpPort, inputs.http_port),
        ] {
            let (status, detail, fix) = match port_state(port) {
                PortState::Free => (
                    Status::Pass,
                    format!("127.0.0.1:{port} can be bound"),
                    "Nothing to do.".to_string(),
                ),
                PortState::InUse => (
                    Status::Warn,
                    format!("127.0.0.1:{port} is in use"),
                    format!(
                        "If ZeroNet is connected this is its own listener. Otherwise free port {port}."
                    ),
                ),
                PortState::Denied => (
                    Status::Fail,
                    format!("binding 127.0.0.1:{port} was refused"),
"Choose a port above 1023 in Settings, or grant the privilege.".to_string(),
                ),
            };
            checks.push(Check {
                id,
                status,
                detail,
                fix,
                ran_at: Some(now),
            });
        }

        checks.push(match inputs.profile {
            None => Check {
                id: CheckId::Profile,
                status: Status::Unrun,
                detail: "no profile selected".into(),
                fix: "Import or select a profile, then run diagnostics again.".into(),
                ran_at: None,
            },
            Some(raw) => match (inputs.parse)(raw) {
                Ok(protocol) => Check {
                    id: CheckId::Profile,
                    status: Status::Pass,
                    detail: format!("parsed as {protocol}"),
                    fix: "Nothing to do.".into(),
                    ran_at: Some(now),
                },
                Err(reason) => Check {
                    id: CheckId::Profile,
                    status: Status::Fail,
                    detail: redact::redact_text(&reason),
                    fix: "Edit the field named above, then run diagnostics again.".into(),
                    ran_at: Some(now),
                },
            },
        });

        checks.push(match inputs.dns {
            None => Check {
                id: CheckId::Dns,
                status: Status::Unrun,
                detail: "not run; a lookup leaves this machine".into(),
                fix: format!("Run the lookup for {}.", inputs.dns_name),
                ran_at: None,
            },
            Some(resolve) => match resolve(inputs.dns_name) {
                Ok(resolver) => Check {
                    id: CheckId::Dns,
                    status: Status::Pass,
                    detail: format!("{} answered for {}", resolver, inputs.dns_name),
                    fix: "Nothing to do.".into(),
                    ran_at: Some(now),
                },
                Err(reason) => Check {
                    id: CheckId::Dns,
                    status: Status::Fail,
                    detail: redact::redact_text(&reason),
                    fix: "Set a resolver in Settings, or check this network's DNS.".into(),
                    ran_at: Some(now),
                },
            },
        });

        checks.push(mtu_check(inputs.mtu, now));

        checks.push(match inputs.clock_skew_ms {
            None if inputs.clock_error.is_some() => Check {
                id: CheckId::Clock,
                status: Status::Unrun,
                detail: format!(
                    "reference unreachable: {}",
                    inputs.clock_error.as_deref().unwrap_or("no reason given")
                ),
                fix: "Try the reference check again, or set the clock by hand.".into(),
                ran_at: None,
            },
            None => Check {
                id: CheckId::Clock,
                status: Status::Unrun,
                detail: "not run; needs a reference time".into(),
                fix: "Run the reference check to compare this clock.".into(),
                ran_at: None,
            },
            Some(skew) => {
                let abs = skew.abs();
                let (status, fix) = if abs <= 1_000.0 {
                    (Status::Pass, "Nothing to do.")
                } else if abs <= 5_000.0 {
                    (
                        Status::Warn,
                        "Enable automatic time sync; TLS may reject valid certificates.",
                    )
                } else {
                    (
                        Status::Fail,
                        "Sync the clock before connecting; TLS will fail until it is close.",
                    )
                };
                Check {
                    id: CheckId::Clock,
                    status,
                    detail: format!("{} from the reference", crate::tokens::Metric::millis(abs)),
                    fix: fix.to_string(),
                    ran_at: Some(now),
                }
            }
        });

        Self {
            checks,
            ran_at: Some(now),
        }
    }

    pub fn get(&self, id: CheckId) -> Option<&Check> {
        self.checks.iter().find(|check| check.id == id)
    }

    pub fn count(&self, status: Status) -> usize {
        self.checks.iter().filter(|c| c.status == status).count()
    }

    pub fn headline(&self) -> String {
        format!(
            "{} pass, {} warn, {} fail, {} not checked",
            self.count(Status::Pass),
            self.count(Status::Warn),
            self.count(Status::Fail),
            self.count(Status::Unrun)
        )
    }

    /// What changed since a previous run, in check order. A check that was not
    /// in the previous run is not a change; it is new.
    pub fn diff(&self, previous: &Report) -> Vec<Change> {
        let mut changes = Vec::new();
        for check in &self.checks {
            if let Some(before) = previous.get(check.id) {
                if before.status != check.status {
                    changes.push(Change {
                        id: check.id,
                        from: before.status,
                        to: check.status,
                    });
                }
            }
        }
        changes
    }
}

/// One status change between runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub id: CheckId,
    pub from: Status,
    pub to: Status,
}

impl Change {
    pub fn sentence(&self) -> String {
        format!(
            "{}: {} to {}",
            self.id.title(),
            self.from.label(),
            self.to.label()
        )
    }
}

fn mtu_check(mtu: u16, now: Instant) -> Check {
    let (status, detail, fix) = match mtu {
        0..=575 => (
            Status::Fail,
            format!("{mtu} is below the IPv4 minimum of 576"),
            "Raise MTU to 1280 or 1500 in Settings.".to_string(),
        ),
        576..=1279 => (
            Status::Warn,
            format!("{mtu} is below the IPv6 minimum of 1280"),
            "Use 1280 if this network carries IPv6.".to_string(),
        ),
        1280..=1500 => (
            Status::Pass,
            format!("{mtu} is within the standard range"),
            "Nothing to do.".to_string(),
        ),
        1501..=9000 => (
            Status::Warn,
            format!("{mtu} is above Ethernet's 1500"),
            "Keep 1500 unless every link on the path carries jumbo frames.".to_string(),
        ),
        _ => (
            Status::Fail,
            format!("{mtu} is above the 9000 jumbo limit"),
            "Lower MTU to 1500 in Settings.".to_string(),
        ),
    };
    Check {
        id: CheckId::Mtu,
        status,
        detail,
        fix,
        ran_at: Some(now),
    }
}

/// Settings included in a bundle. Deliberately small: a bundle is for
/// diagnosis, not a backup, so it carries no profile content beyond what the
/// redacted preview already shows.
#[derive(Debug, Clone, Serialize)]
pub struct BundleSettings {
    pub socks_port: u16,
    pub http_port: u16,
    pub tun_enabled: bool,
    pub mtu: u16,
    pub app_version: String,
    pub platform: String,
}

/// A diagnostic bundle, local file only. No upload path exists.
#[derive(Debug, Clone, Serialize)]
pub struct Bundle {
    pub generated_at: String,
    pub summary: String,
    pub settings: BundleSettings,
    pub checks: Vec<BundleCheck>,
    /// The profile with every secret value masked.
    pub profile_redacted: String,
    pub changes_since_last_run: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleCheck {
    pub id: String,
    pub status: Status,
    pub detail: String,
    pub fix: String,
}

impl Bundle {
    pub fn build(
        report: &Report,
        settings: BundleSettings,
        profile: Option<&str>,
        changes: &[Change],
        generated_at: impl Into<String>,
    ) -> Self {
        Self {
            generated_at: generated_at.into(),
            summary: report.headline(),
            settings,
            checks: report
                .checks
                .iter()
                .map(|check| BundleCheck {
                    id: format!("{:?}", check.id).to_ascii_lowercase(),
                    status: check.status,
                    detail: check.detail.clone(),
                    fix: check.fix.clone(),
                })
                .collect(),
            profile_redacted: profile
                .map(redact::redact_json_pretty)
                .unwrap_or_else(|| "no profile selected".into()),
            changes_since_last_run: changes.iter().map(Change::sentence).collect(),
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn parse_ok(_: &str) -> Result<String, String> {
        Ok("vless".into())
    }

    fn inputs<'a>(
        parse: &'a dyn Fn(&str) -> Result<String, String>,
        dns: Option<DnsResolver<'a>>,
    ) -> Inputs<'a> {
        Inputs {
            socks_port: 0,
            http_port: 0,
            mtu: 1500,
            profile: Some("{}"),
            parse,
            dns,
            dns_name: "cloudflare.com",
            clock_skew_ms: None,
            clock_error: None,
        }
    }

    #[test]
    fn a_free_loopback_port_passes() {
        assert_eq!(port_state(0), PortState::Free);
    }

    #[test]
    fn a_held_port_is_reported_as_in_use_not_as_a_free_one() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(port_state(port), PortState::InUse);
    }

    #[test]
    fn unrun_checks_are_not_failures() {
        let parse = parse_ok;
        let report = Report::run(&inputs(&parse, None), Instant::now());
        assert_eq!(report.get(CheckId::Dns).unwrap().status, Status::Unrun);
        assert_eq!(report.get(CheckId::Clock).unwrap().status, Status::Unrun);
        assert_eq!(report.count(Status::Fail), 0);
        assert!(report.headline().contains("2 not checked"));
    }

    #[test]
    fn a_profile_error_names_the_field_and_is_redacted() {
        fn parse(raw: &str) -> Result<String, String> {
            Err(format!("field \"id\": {raw} is not valid"))
        }
        let mut input = inputs(&parse, None);
        input.profile = Some("SECRETVALUE");
        let report = Report::run(&input, Instant::now());
        let check = report.get(CheckId::Profile).unwrap();
        assert_eq!(check.status, Status::Fail);
        assert!(check.detail.contains("field \"id\""));
        assert!(!check.detail.contains("SECRETVALUE"));
    }

    #[test]
    fn dns_runs_only_with_an_injected_resolver() {
        fn dns(_: &str) -> Result<String, String> {
            Ok("127.0.0.53".into())
        }
        let parse = parse_ok;
        let report = Report::run(&inputs(&parse, Some(&dns)), Instant::now());
        let check = report.get(CheckId::Dns).unwrap();
        assert_eq!(check.status, Status::Pass);
        assert!(check.detail.contains("127.0.0.53"));
    }

    #[test]
    fn mtu_boundaries_are_exact() {
        let now = Instant::now();
        assert_eq!(mtu_check(575, now).status, Status::Fail);
        assert_eq!(mtu_check(576, now).status, Status::Warn);
        assert_eq!(mtu_check(1279, now).status, Status::Warn);
        assert_eq!(mtu_check(1280, now).status, Status::Pass);
        assert_eq!(mtu_check(1500, now).status, Status::Pass);
        assert_eq!(mtu_check(1501, now).status, Status::Warn);
        assert_eq!(mtu_check(9000, now).status, Status::Warn);
        assert_eq!(mtu_check(9001, now).status, Status::Fail);
        for mtu in [575u16, 576, 1280, 1500, 9001] {
            assert!(!mtu_check(mtu, now).fix.is_empty());
        }
    }

    #[test]
    fn clock_thresholds_are_stated_with_units() {
        let now = Instant::now();
        for (skew, expected) in [
            (0.0, Status::Pass),
            (999.0, Status::Pass),
            (1_001.0, Status::Warn),
            (-5_000.0, Status::Warn),
            (5_001.0, Status::Fail),
        ] {
            let mut input = inputs(&parse_ok, None);
            input.clock_skew_ms = Some(skew);
            let report = Report::run(&input, now);
            assert_eq!(
                report.get(CheckId::Clock).unwrap().status,
                expected,
                "skew {skew}"
            );
            assert!(report.get(CheckId::Clock).unwrap().detail.contains("ms"));
        }
    }

    #[test]
    fn the_diff_names_only_real_changes() {
        let now = Instant::now();
        let before = Report::run(&inputs(&parse_ok, None), now);
        let mut input = inputs(&parse_ok, None);
        input.mtu = 9001;
        let after = Report::run(&input, now + Duration::from_secs(1));
        let changes = after.diff(&before);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].id, CheckId::Mtu);
        assert_eq!(changes[0].from, Status::Pass);
        assert_eq!(changes[0].to, Status::Fail);
        assert!(changes[0].sentence().starts_with("MTU:"));
    }

    #[test]
    fn a_bundle_is_valid_json_and_contains_no_secret() {
        const SENTINEL: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
        let now = Instant::now();
        let report = Report::run(&inputs(&parse_ok, None), now);
        let profile = format!(r#"{{"id":"{SENTINEL}","address":"ams.example"}}"#);
        let bundle = Bundle::build(
            &report,
            BundleSettings {
                socks_port: 10808,
                http_port: 10809,
                tun_enabled: false,
                mtu: 1500,
                app_version: "0.1.0".into(),
                platform: "linux".into(),
            },
            Some(&profile),
            &[],
            "2026-01-01T00:00:00Z",
        );
        let json = bundle.to_json();
        assert!(serde_json::from_str::<serde_json::Value>(&json).is_ok());
        assert!(!json.contains(SENTINEL), "bundle leaked a secret");
        assert!(json.contains("ams.example"));
        assert!(json.contains("generated_at"));
    }
}

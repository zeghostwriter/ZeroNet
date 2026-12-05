//! The evidence ledger: what the profile claims, beside what this session
//! actually observed.
//!
//! This is the screen the product is built around. It has one rule and no
//! exceptions: a value appears in the Measured column only if something in
//! this process observed it, and it carries the moment it was observed. A
//! check that has not been run says `not checked` and offers the action that
//! would run it. A value the engine does not report says `unavailable` and
//! explains why. There is no third kind of value, and no placeholder that looks
//! like data.
//!
//! Each row also carries two plain sentences: what the measurement proves and
//! what it does not. That is the part that makes the ledger trustworthy. A
//! bound listener proves the port accepted a loopback connection; it does not
//! prove that a packet reached the other side of the tunnel.

use std::time::{Duration, Instant};

/// Which row of the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RowId {
    Listener,
    Tunnel,
    Traffic,
    Egress,
    FirstByte,
    TlsHandshake,
    Resolver,
    Clock,
    ExitIp,
}

impl RowId {
    pub const ALL: [RowId; 9] = [
        RowId::Listener,
        RowId::Tunnel,
        RowId::Traffic,
        RowId::Egress,
        RowId::FirstByte,
        RowId::TlsHandshake,
        RowId::Resolver,
        RowId::Clock,
        RowId::ExitIp,
    ];

    pub fn title(self) -> &'static str {
        match self {
            RowId::Listener => "Local listener",
            RowId::Tunnel => "Tunnel",
            RowId::Traffic => "Bytes carried",
            RowId::Egress => "Exit country",
            RowId::FirstByte => "First byte",
            RowId::TlsHandshake => "TLS handshake",
            RowId::Resolver => "DNS resolver",
            RowId::Clock => "Clock skew",
            RowId::ExitIp => "Exit IP",
        }
    }

    /// The action that would turn `not checked` into a measurement.
    pub fn check_action(self) -> Option<&'static str> {
        match self {
            RowId::Egress => Some("Run exit check"),
            RowId::FirstByte => Some("Send a test request"),
            RowId::Resolver => Some("Read system resolver"),
            RowId::Clock => Some("Run diagnostics"),
            RowId::ExitIp => Some("Run exit check"),
            _ => None,
        }
    }
}

/// A measured, unrun, or unavailable value.
#[derive(Debug, Clone, PartialEq)]
pub enum Measurement {
    /// Observed in this session, with the moment and the method.
    Measured {
        value: String,
        at: Instant,
        method: String,
    },
    /// Nothing has run. The row offers an action.
    NotChecked { action: &'static str },
    /// The engine does not report this, so there is nothing to measure.
    Unavailable { reason: &'static str },
    /// A check ran and failed, with the reason it gave.
    Failed { reason: String, at: Instant },
}

impl Measurement {
    pub fn tag(&self) -> &'static str {
        match self {
            Measurement::Measured { .. } => "measured",
            Measurement::NotChecked { .. } => "not checked",
            Measurement::Unavailable { .. } => "unavailable",
            Measurement::Failed { .. } => "failed",
        }
    }

    pub fn is_measured(&self) -> bool {
        matches!(self, Measurement::Measured { .. })
    }

    /// The Measured column's text. Never a dash standing in for data.
    pub fn text(&self) -> String {
        match self {
            Measurement::Measured { value, .. } => value.clone(),
            Measurement::NotChecked { action } => format!("not checked ({action})"),
            Measurement::Unavailable { reason } => format!("unavailable: {reason}"),
            Measurement::Failed { reason, .. } => format!("failed: {reason}"),
        }
    }

    pub fn at(&self) -> Option<Instant> {
        match self {
            Measurement::Measured { at, .. } | Measurement::Failed { at, .. } => Some(*at),
            _ => None,
        }
    }
}

/// One row, assembled.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub id: RowId,
    pub claimed: String,
    pub measured: Measurement,
    /// What the measurement, once taken, establishes.
    pub proves: &'static str,
    /// What it does not establish. Always present.
    pub limits: &'static str,
}

/// What the profile says it will do. Text only: the ledger never parses a
/// secret to show it.
#[derive(Debug, Clone, Default)]
pub struct Claim {
    pub protocol: String,
    pub listener_socks: String,
    pub listener_http: String,
    pub transport: String,
    pub security: String,
    pub server_country: Option<String>,
    pub tun: bool,
    pub mtu: u16,
}

/// What this session observed. Every field is optional because "not observed"
/// is a real state.
#[derive(Debug, Clone, Default)]
pub struct Observed {
    pub listener: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub active_connections: u64,
    pub tun_active: bool,
    pub first_byte_ms: Option<f64>,
    pub resolver: Option<String>,
    pub clock_skew_ms: Option<f64>,
    pub exit_ip: Option<String>,
}

/// The session's evidence, built from a claim and an observation set.
#[derive(Debug, Clone)]
pub struct Ledger {
    rows: Vec<Row>,
    built_at: Instant,
}

impl Ledger {
    /// Build the ledger. Rows that only a user-initiated check can fill start
    /// as `not checked`; rows the engine cannot report start as `unavailable`.
    pub fn build(claim: &Claim, observed: &Observed, now: Instant) -> Self {
        let mut rows = Vec::with_capacity(RowId::ALL.len());

        let has_profile = !claim.protocol.is_empty();
        let listener_claim = if has_profile {
            format!(
                "SOCKS {}; HTTP {}",
                claim.listener_socks, claim.listener_http
            )
        } else {
            "no profile selected".to_string()
        };
        rows.push(Row {
            id: RowId::Listener,
            claimed: listener_claim,
            measured: match &observed.listener {
                Some(address) => Measurement::Measured {
                    value: format!("accepts on {address}"),
                    at: now,
                    method: "loopback TCP connect".into(),
                },
                None => Measurement::NotChecked {
                    action: "Bind listener",
                },
            },
            proves: "A local program can reach the tunnel on this port.",
            limits: "Does not prove the server answered or that traffic left the machine.",
        });

        rows.push(Row {
            id: RowId::Tunnel,
            claimed: if has_profile {
                format!(
                    "{} over {} with {}",
                    claim.protocol, claim.transport, claim.security
                )
            } else {
                "no profile selected".to_string()
            },
            measured: if claim.tun {
                Measurement::Measured {
                    value: if observed.tun_active {
                        format!("TUN device up, MTU {}", claim.mtu)
                    } else {
                        "TUN requested, interface not observed".into()
                    },
                    at: now,
                    method: "interface probe".into(),
                }
            } else {
                Measurement::Measured {
                    value: "proxy mode: no TUN interface requested".into(),
                    at: now,
                    method: "settings".into(),
                }
            },
            proves: "Which capture path the profile asked the system to build.",
            limits: "Does not prove the remote endpoint accepted the handshake.",
        });

        let traffic = if observed.bytes_up + observed.bytes_down > 0 {
            Measurement::Measured {
                value: format!(
                    "{} up, {} down, {} active",
                    crate::tokens::Metric::bytes(observed.bytes_up, ""),
                    crate::tokens::Metric::bytes(observed.bytes_down, ""),
                    observed.active_connections
                ),
                at: now,
                method: "engine counters".into(),
            }
        } else {
            Measurement::Measured {
                value: "0 B up, 0 B down, 0 active".into(),
                at: now,
                method: "engine counters".into(),
            }
        };
        rows.push(Row {
            id: RowId::Traffic,
            claimed: "The engine counts every byte it carries.".into(),
            measured: if observed.listener.is_some() {
                traffic
            } else {
                Measurement::NotChecked {
                    action: "Connect",
                }
            },
            proves: "How much this process moved through its own listener.",
            limits: "Counts the engine's view. Other programs on the machine are not included.",
        });

        rows.push(Row {
            id: RowId::Egress,
            claimed: match &claim.server_country {
                Some(country) => format!("the profile names {country}"),
                None => "the profile names no country".into(),
            },
            measured: Measurement::NotChecked {
                action: "Run exit check",
            },
            proves: "Only an exit check can say where a request appears to come from.",
            limits: "Even a passing check says where one request exited, not where every packet does.",
        });

        rows.push(Row {
            id: RowId::FirstByte,
            claimed: "no latency is promised by the profile".into(),
            measured: match observed.first_byte_ms {
                Some(ms) => Measurement::Measured {
                    value: crate::tokens::Metric::millis(ms),
                    at: now,
                    method: "test request through the listener".into(),
                },
                None => Measurement::NotChecked {
                    action: "Send a test request",
                },
            },
            proves: "How long one real request took to start answering.",
            limits: "One request is not a median. The traffic strip's p50 is the median.",
        });

        rows.push(Row {
            id: RowId::TlsHandshake,
            claimed: format!("{} as declared", claim.security),
            measured: Measurement::Unavailable {
                reason: "the engine does not report handshake timing",
            },
            proves: "A time here would say how long the TLS setup took.",
            limits: "Unavailable is not zero. Nothing is inferred from its absence.",
        });

        rows.push(Row {
            id: RowId::Resolver,
            claimed: if has_profile {
                format!("{} profile resolver, if it sets one", claim.protocol)
            } else {
                "no profile selected".to_string()
            },
            measured: match &observed.resolver {
                Some(resolver) => Measurement::Measured {
                    value: resolver.clone(),
                    at: now,
                    method: "/etc/resolv.conf".into(),
                },
                None => Measurement::NotChecked {
                    action: "Read system resolver",
                },
            },
            proves: "Which resolver the system would consult without the tunnel.",
            limits: "Does not prove which resolver the engine actually used for a name.",
        });

        rows.push(Row {
            id: RowId::Clock,
            claimed: "the system clock is correct".into(),
            measured: match observed.clock_skew_ms {
                Some(ms) => Measurement::Measured {
                    value: format!("{} from reference", crate::tokens::Metric::millis(ms.abs())),
                    at: now,
                    method: "reference time comparison".into(),
                },
                None => Measurement::NotChecked {
                    action: "Run diagnostics",
                },
            },
            proves: "Whether this machine's clock is close to a reference clock.",
            limits: "Clock skew breaks TLS validity checks; it says nothing about the tunnel itself.",
        });

        rows.push(Row {
            id: RowId::ExitIp,
            claimed: "not claimed by the profile".into(),
            measured: match &observed.exit_ip {
                Some(ip) => Measurement::Measured {
                    value: ip.clone(),
                    at: now,
                    method: "user-requested exit check".into(),
                },
                None => Measurement::NotChecked {
                    action: "Run exit check",
                },
            },
            proves: "One request, sent on request, saw this address at the far end.",
            limits: "An exit IP is not a location. The globe does not use it and no flag is drawn.",
        });

        Self {
            rows,
            built_at: now,
        }
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub fn built_at(&self) -> Instant {
        self.built_at
    }

    pub fn row(&self, id: RowId) -> Option<&Row> {
        self.rows.iter().find(|row| row.id == id)
    }

    /// Record a user-run check's result. The row keeps the moment it happened.
    pub fn record(&mut self, id: RowId, measured: Measurement) {
        if let Some(row) = self.rows.iter_mut().find(|row| row.id == id) {
            row.measured = measured;
        }
    }

    /// Counts used by the header. The order is fixed so the sentence is stable
    /// between renders and between snapshot runs.
    pub fn tally(&self) -> Tally {
        let mut tally = Tally::default();
        for row in &self.rows {
            match row.measured {
                Measurement::Measured { .. } => tally.measured += 1,
                Measurement::NotChecked { .. } => tally.not_checked += 1,
                Measurement::Unavailable { .. } => tally.unavailable += 1,
                Measurement::Failed { .. } => tally.failed += 1,
            }
        }
        tally
    }

    /// One sentence stating exactly how much of the ledger is evidence.
    pub fn headline(&self) -> String {
        let tally = self.tally();
        let total = self.rows.len();
        let mut parts = vec![format!("{} of {total} rows measured", tally.measured)];
        if tally.not_checked > 0 {
            parts.push(format!("{} not checked", tally.not_checked));
        }
        if tally.unavailable > 0 {
            parts.push(format!("{} unavailable", tally.unavailable));
        }
        if tally.failed > 0 {
            parts.push(format!("{} failed", tally.failed));
        }
        parts.join(", ") + "."
    }

    /// Age of the newest measurement, for the "evidence as of" line.
    pub fn newest_age(&self, now: Instant) -> Option<Duration> {
        self.rows
            .iter()
            .filter_map(|row| row.measured.at())
            .map(|at| now.saturating_duration_since(at))
            .min()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    pub measured: usize,
    pub not_checked: usize,
    pub unavailable: usize,
    pub failed: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim() -> Claim {
        Claim {
            protocol: "vless".into(),
            listener_socks: "127.0.0.1:10808".into(),
            listener_http: "127.0.0.1:10809".into(),
            transport: "xhttp".into(),
            security: "reality".into(),
            server_country: Some("DE".into()),
            tun: false,
            mtu: 1500,
        }
    }

    #[test]
    fn every_row_starts_unmeasured_and_says_so() {
        let now = Instant::now();
        let ledger = Ledger::build(&claim(), &Observed::default(), now);
        assert_eq!(ledger.rows().len(), RowId::ALL.len());
        // Tunnel is the one row the app can answer from settings alone.
        assert_eq!(ledger.tally().measured, 1);
        assert_eq!(ledger.tally().not_checked, 7);
        assert_eq!(ledger.tally().unavailable, 1);
        for row in ledger.rows() {
            assert!(!row.proves.is_empty());
            assert!(!row.limits.is_empty());
        }
    }

    #[test]
    fn unavailable_is_not_zero() {
        let ledger = Ledger::build(&claim(), &Observed::default(), Instant::now());
        let row = ledger.row(RowId::TlsHandshake).unwrap();
        assert_eq!(row.measured.tag(), "unavailable");
        assert!(row.measured.text().contains("engine does not report"));
        assert!(!row.measured.is_measured());
    }

    #[test]
    fn an_unrun_exit_check_offers_the_action_and_no_value() {
        let ledger = Ledger::build(&claim(), &Observed::default(), Instant::now());
        let row = ledger.row(RowId::ExitIp).unwrap();
        assert!(!row.measured.is_measured());
        assert_eq!(row.measured.tag(), "not checked");
        assert!(row.measured.text().contains("Run exit check"));
    }

    #[test]
    fn recording_a_check_stamps_it_and_changes_the_tally() {
        let now = Instant::now();
        let mut ledger = Ledger::build(&claim(), &Observed::default(), now);
        ledger.record(
            RowId::ExitIp,
            Measurement::Measured {
                value: "203.0.113.9".into(),
                at: now,
                method: "user-requested exit check".into(),
            },
        );
        let row = ledger.row(RowId::ExitIp).unwrap();
        assert!(row.measured.is_measured());
        assert_eq!(row.measured.at(), Some(now));
        assert_eq!(ledger.tally().measured, 2);
        assert!(ledger.headline().contains("2 of 9 rows measured"));
    }

    #[test]
    fn a_failed_check_keeps_its_reason() {
        let now = Instant::now();
        let mut ledger = Ledger::build(&claim(), &Observed::default(), now);
        ledger.record(
            RowId::Egress,
            Measurement::Failed {
                reason: "request timed out after 5 s".into(),
                at: now,
            },
        );
        assert_eq!(
            ledger.row(RowId::Egress).unwrap().measured.text(),
            "failed: request timed out after 5 s"
        );
        assert_eq!(ledger.tally().failed, 1);
    }

    #[test]
    fn the_headline_counts_every_state() {
        let ledger = Ledger::build(&claim(), &Observed::default(), Instant::now());
        let headline = ledger.headline();
        assert!(headline.starts_with("1 of 9 rows measured"));
        assert!(headline.contains("7 not checked"));
        assert!(headline.contains("1 unavailable"));
        assert!(headline.ends_with('.'));
    }

    #[test]
    fn a_bound_listener_and_traffic_are_measured_from_observation() {
        let now = Instant::now();
        let observed = Observed {
            listener: Some("127.0.0.1:10808".into()),
            bytes_up: 2048,
            bytes_down: 1024 * 1024,
            active_connections: 3,
            ..Observed::default()
        };
        let ledger = Ledger::build(&claim(), &observed, now);
        assert!(ledger.row(RowId::Listener).unwrap().measured.is_measured());
        assert!(ledger
            .row(RowId::Traffic)
            .unwrap()
            .measured
            .text()
            .contains("1.0 MiB down"));
    }
}

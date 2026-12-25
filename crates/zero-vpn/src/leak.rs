//! Leak-test results that cannot claim a pass without evidence.
//!
//! A leak test has three questions: does DNS resolve through the tunnel, does
//! IPv6 escape it, and which public address does the world see. Each answer is
//! [`Verdict::Unchecked`] until something measured it, and [`Verdict::Pass`]
//! can only be built together with the evidence string that justifies it. The
//! type makes "green because we did not look" impossible to express.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Nothing measured this. Draw it grey, with the reason.
    Unchecked,
    Pass,
    Fail,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Unchecked => "not checked",
            Verdict::Pass => "pass",
            Verdict::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakCheck {
    pub name: String,
    pub verdict: Verdict,
    /// What was observed. Required for a pass or a fail, never shown as a score.
    pub detail: String,
}

impl LeakCheck {
    pub fn unchecked(name: impl Into<String>, why: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            verdict: Verdict::Unchecked,
            detail: why.into(),
        }
    }

    /// A pass needs evidence. An empty evidence string is refused.
    pub fn pass(
        name: impl Into<String>,
        evidence: impl Into<String>,
    ) -> Result<Self, &'static str> {
        let evidence = evidence.into();
        if evidence.trim().is_empty() {
            return Err("a pass needs evidence");
        }
        Ok(Self {
            name: name.into(),
            verdict: Verdict::Pass,
            detail: evidence,
        })
    }

    pub fn fail(name: impl Into<String>, evidence: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            verdict: Verdict::Fail,
            detail: evidence.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakReport {
    pub dns: LeakCheck,
    pub ipv6: LeakCheck,
    pub public_ip: LeakCheck,
}

impl LeakReport {
    /// The honest starting point: nothing has been measured.
    pub fn not_connected() -> Self {
        Self {
            dns: LeakCheck::unchecked("DNS", "connect first; no query was sent"),
            ipv6: LeakCheck::unchecked("IPv6", "connect first; no packet was sent"),
            public_ip: LeakCheck::unchecked("Public IP", "connect first; no request was made"),
        }
    }

    /// The overall verdict: a fail if any check failed, otherwise a pass only
    /// if every check passed, otherwise unchecked.
    pub fn overall(&self) -> Verdict {
        let checks = [&self.dns, &self.ipv6, &self.public_ip];
        if checks.iter().any(|c| c.verdict == Verdict::Fail) {
            Verdict::Fail
        } else if checks.iter().all(|c| c.verdict == Verdict::Pass) {
            Verdict::Pass
        } else {
            Verdict::Unchecked
        }
    }

    pub fn checks(&self) -> [&LeakCheck; 3] {
        [&self.dns, &self.ipv6, &self.public_ip]
    }

    /// How many of the three checks something actually measured.
    pub fn measured(&self) -> usize {
        self.checks()
            .iter()
            .filter(|check| check.verdict != Verdict::Unchecked)
            .count()
    }
}

/// What one probe answered, in the words the report will show. `Ok` carries
/// the observation (an address, a reply code, a sentence with its units);
/// `Err` carries why nothing was observed.
pub type Observation = Result<String, String>;

/// Everything the leak report is built from. Each field is `None` when no
/// probe ran, which is not the same as a probe that ran and failed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitObservation {
    /// The address a probe saw when its traffic went through the tunnel.
    pub tunneled: Option<Observation>,
    /// The same probe's answer with no tunnel in the way: the baseline that
    /// makes the tunneled answer mean something.
    pub direct: Option<Observation>,
    /// IPv6 reachability through the tunnel, and directly.
    pub ipv6_tunneled: Option<Observation>,
    pub ipv6_direct: Option<Observation>,
}

/// Build the report from what the probes observed.
///
/// The DNS row stays unchecked on purpose: this type has no resolver probe to
/// fill it with, and a verdict invented from nothing is exactly what the rest
/// of this module exists to prevent. A caller that grows a resolver probe can
/// fill the row itself with [`LeakCheck::pass`] or [`LeakCheck::fail`].
pub fn evaluate(observation: &ExitObservation) -> LeakReport {
    LeakReport {
        public_ip: public_ip_check(observation),
        ipv6: ipv6_check(observation),
        dns: LeakCheck::unchecked(
            "DNS",
            "no resolver was observed: the probes compare exit addresses, not resolvers",
        ),
    }
}

/// A pass whose evidence is built here, so it is never empty. The fallback
/// keeps the type's invariant even if that ever changed.
fn evidence_pass(name: &str, evidence: String) -> LeakCheck {
    match LeakCheck::pass(name, evidence.clone()) {
        Ok(check) => check,
        Err(why) => LeakCheck::unchecked(name, format!("{why}: {evidence}")),
    }
}

fn public_ip_check(observation: &ExitObservation) -> LeakCheck {
    match (&observation.tunneled, &observation.direct) {
        (Some(Ok(tunneled)), Some(Ok(direct))) => {
            if tunneled == direct {
                LeakCheck::fail(
                    "Public IP",
                    format!(
                        "the probe saw {tunneled} through the tunnel and {direct} without it: \
                         the exit address is unchanged, so nothing is being tunnelled"
                    ),
                )
            } else {
                evidence_pass(
                    "Public IP",
                    format!("the probe saw {tunneled} through the tunnel and {direct} without it"),
                )
            }
        }
        (Some(Ok(tunneled)), Some(Err(error))) => LeakCheck::unchecked(
            "Public IP",
            format!(
                "the probe saw {tunneled} through the tunnel, but the direct baseline answered \
                 nothing ({error}), so the two cannot be compared"
            ),
        ),
        (Some(Ok(tunneled)), None) => LeakCheck::unchecked(
            "Public IP",
            format!("the probe saw {tunneled} through the tunnel; no direct baseline ran"),
        ),
        (Some(Err(error)), _) => LeakCheck::unchecked(
            "Public IP",
            format!("the probe through the tunnel did not answer: {error}"),
        ),
        (None, Some(Ok(direct))) => LeakCheck::unchecked(
            "Public IP",
            format!("only the direct baseline ran and saw {direct}; nothing went through a tunnel"),
        ),
        (None, Some(Err(error))) => LeakCheck::unchecked(
            "Public IP",
            format!("only the direct baseline ran and it did not answer: {error}"),
        ),
        (None, None) => LeakCheck::unchecked("Public IP", "no probe ran"),
    }
}

fn ipv6_check(observation: &ExitObservation) -> LeakCheck {
    match (&observation.ipv6_tunneled, &observation.ipv6_direct) {
        (Some(Ok(tunneled)), Some(Err(direct))) => evidence_pass(
            "IPv6",
            format!(
                "IPv6 went through the tunnel ({tunneled}); a direct IPv6 connect failed ({direct})"
            ),
        ),
        (Some(Err(tunneled)), Some(Err(direct))) => evidence_pass(
            "IPv6",
            format!(
                "no IPv6 path exists from this machine: the direct connect failed ({direct}) and \
                 so did the tunnel ({tunneled})"
            ),
        ),
        (Some(_), Some(Ok(direct))) => LeakCheck::fail(
            "IPv6",
            format!("IPv6 reaches the network without the tunnel ({direct}); nothing blocks it"),
        ),
        (Some(Ok(tunneled)), None) => LeakCheck::unchecked(
            "IPv6",
            format!(
                "IPv6 worked through the tunnel ({tunneled}); no direct baseline ran, so \
                     confinement is unproven"
            ),
        ),
        (Some(Err(tunneled)), None) => LeakCheck::unchecked(
            "IPv6",
            format!("the tunnel could not carry IPv6 ({tunneled}); no direct baseline ran"),
        ),
        (None, Some(Ok(direct))) => LeakCheck::fail(
            "IPv6",
            format!("IPv6 reaches the network without the tunnel ({direct}); no tunnel probe ran"),
        ),
        (None, Some(Err(_))) => LeakCheck::unchecked(
            "IPv6",
            "a direct IPv6 connect failed, but nothing measured the tunnel side",
        ),
        (None, None) => LeakCheck::unchecked("IPv6", "no probe ran"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pass_cannot_exist_without_evidence() {
        assert!(LeakCheck::pass("DNS", "").is_err());
        assert!(LeakCheck::pass("DNS", "   ").is_err());
        let ok = LeakCheck::pass("DNS", "resolved via 10.8.0.1 in 3 ms").unwrap();
        assert_eq!(ok.verdict, Verdict::Pass);
    }

    #[test]
    fn not_connected_is_unchecked_not_green() {
        let report = LeakReport::not_connected();
        assert_eq!(report.overall(), Verdict::Unchecked);
        for check in report.checks() {
            assert_eq!(check.verdict, Verdict::Unchecked);
            assert!(!check.detail.is_empty());
        }
    }

    #[test]
    fn a_fail_outranks_a_pass() {
        let mut report = LeakReport::not_connected();
        report.dns = LeakCheck::pass("DNS", "through the tunnel").unwrap();
        report.ipv6 = LeakCheck::pass("IPv6", "no v6 route outside").unwrap();
        report.public_ip = LeakCheck::fail("Public IP", "an address outside the tunnel answered");
        assert_eq!(report.overall(), Verdict::Fail);
    }

    fn observation(tunneled: Option<Observation>, direct: Option<Observation>) -> ExitObservation {
        ExitObservation {
            tunneled,
            direct,
            ipv6_tunneled: None,
            ipv6_direct: None,
        }
    }

    #[test]
    fn two_different_addresses_are_a_pass_with_both_of_them_shown() {
        let report = evaluate(&observation(
            Some(Ok("203.0.113.9".into())),
            Some(Ok("198.51.100.4".into())),
        ));
        assert_eq!(report.public_ip.verdict, Verdict::Pass);
        assert!(report.public_ip.detail.contains("203.0.113.9"));
        assert!(report.public_ip.detail.contains("198.51.100.4"));
    }

    #[test]
    fn the_same_address_inside_and_outside_is_a_fail_not_a_pass() {
        let report = evaluate(&observation(
            Some(Ok("198.51.100.4".into())),
            Some(Ok("198.51.100.4".into())),
        ));
        assert_eq!(report.public_ip.verdict, Verdict::Fail);
        assert!(report.public_ip.detail.contains("unchanged"));
    }

    #[test]
    fn a_tunneled_answer_without_a_baseline_is_not_checked() {
        let report = evaluate(&observation(Some(Ok("203.0.113.9".into())), None));
        assert_eq!(report.public_ip.verdict, Verdict::Unchecked);
        assert!(report.public_ip.detail.contains("no direct baseline"));
    }

    #[test]
    fn a_failed_baseline_is_not_a_pass() {
        let report = evaluate(&observation(
            Some(Ok("203.0.113.9".into())),
            Some(Err("connection refused".into())),
        ));
        assert_eq!(report.public_ip.verdict, Verdict::Unchecked);
        assert!(report.public_ip.detail.contains("connection refused"));
    }

    #[test]
    fn a_failed_tunnel_probe_is_not_checked_whatever_the_baseline_says() {
        let report = evaluate(&observation(
            Some(Err("the local proxy port 1080 is not answering".into())),
            Some(Ok("198.51.100.4".into())),
        ));
        assert_eq!(report.public_ip.verdict, Verdict::Unchecked);
        assert!(report.public_ip.detail.contains("1080"));
    }

    #[test]
    fn nothing_measured_leaves_every_row_unchecked_and_says_why() {
        let report = evaluate(&ExitObservation::default());
        for check in report.checks() {
            assert_eq!(check.verdict, Verdict::Unchecked);
            assert!(!check.detail.is_empty(), "{} has no reason", check.name);
        }
        assert_eq!(report.measured(), 0);
        assert_eq!(report.overall(), Verdict::Unchecked);
    }

    #[test]
    fn dns_stays_unchecked_because_no_resolver_was_observed() {
        let report = evaluate(&observation(
            Some(Ok("203.0.113.9".into())),
            Some(Ok("198.51.100.4".into())),
        ));
        assert_eq!(report.dns.verdict, Verdict::Unchecked);
        assert!(report.dns.detail.contains("no resolver"));
        // Only the exit-address row had a probe, so only it counts as measured.
        assert_eq!(report.measured(), 1);
        assert_eq!(report.overall(), Verdict::Unchecked);
    }

    #[test]
    fn ipv6_confined_to_the_tunnel_passes_and_a_direct_path_fails() {
        let mut confined = observation(
            Some(Ok("203.0.113.9".into())),
            Some(Ok("198.51.100.4".into())),
        );
        confined.ipv6_tunneled = Some(Ok("the proxy connected to [2606:4700::1111]:443".into()));
        confined.ipv6_direct = Some(Err("no route to host".into()));
        assert_eq!(evaluate(&confined).ipv6.verdict, Verdict::Pass);

        let mut leaking = confined.clone();
        leaking.ipv6_direct = Some(Ok("connected to [2606:4700::1111]:443".into()));
        assert_eq!(evaluate(&leaking).ipv6.verdict, Verdict::Fail);
    }

    #[test]
    fn no_ipv6_path_at_all_counts_as_confined_with_the_evidence_of_it() {
        let mut observation = observation(None, None);
        observation.ipv6_tunneled = Some(Err("the proxy answered host unreachable".into()));
        observation.ipv6_direct = Some(Err("no route to host".into()));
        let report = evaluate(&observation);
        assert_eq!(report.ipv6.verdict, Verdict::Pass);
        assert!(report.ipv6.detail.contains("no route to host"));
    }

    #[test]
    fn a_direct_ipv6_path_alone_is_a_fail() {
        let mut observation = observation(None, None);
        observation.ipv6_direct = Some(Ok("connected to [2606:4700::1111]:443".into()));
        assert_eq!(evaluate(&observation).ipv6.verdict, Verdict::Fail);
    }

    #[test]
    fn ipv6_through_the_tunnel_with_no_baseline_is_unproven() {
        let mut observation = observation(None, None);
        observation.ipv6_tunneled = Some(Ok("the proxy connected over IPv6".into()));
        assert_eq!(evaluate(&observation).ipv6.verdict, Verdict::Unchecked);
    }

    #[test]
    fn the_overall_pass_needs_all_three() {
        let mut report = LeakReport::not_connected();
        report.dns = LeakCheck::pass("DNS", "through the tunnel").unwrap();
        report.ipv6 = LeakCheck::pass("IPv6", "no v6 route outside").unwrap();
        assert_eq!(report.overall(), Verdict::Unchecked);
        report.public_ip =
            LeakCheck::pass("Public IP", "203.0.113.9 as seen by the probe").unwrap();
        assert_eq!(report.overall(), Verdict::Pass);
    }
}

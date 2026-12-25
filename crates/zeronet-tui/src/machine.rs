//! The connection state machine, as a value.
//!
//! The engine reports five coarse states over a watch channel. Those five are
//! not enough to tell a person what is happening: `Connected` covers both "the
//! listener is bound and idle" and "bytes are moving", and `Connecting` covers
//! "reading the profile", "starting the process" and "waiting for the port to
//! accept". This machine exists so the interface can say which of those it is
//! in, why it moved, and what it is waiting for.
//!
//! It is driven by explicit [`Event`]s, not inferred from the coarse status.
//! The caller emits `ListenerBound` only after a real loopback connection
//! succeeds, and `TrafficObserved` only with counters read from the daemon.
//! That keeps the rule the rest of this app follows: a phase is on screen
//! because something was observed, never because a timer suggested it.
//!
//! The machine holds no sockets and no clock. Every entry point takes `now`,
//! so a test can drive a whole connection in microseconds and a snapshot can
//! pin the exact log.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// How many transitions the log keeps. Enough to explain a failed attempt,
/// small enough that a long session cannot grow without bound.
pub const MAX_LOG: usize = 48;

/// Consecutive zero-traffic samples before a carrying tunnel is called idle
/// again. The daemon samples at 500 ms while traffic is recent, so this is
/// roughly two seconds of real silence, not a single quiet tick.
pub const IDLE_TICKS: u32 = 4;

/// Where the connection is, in the terms a person needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Nothing is running and nothing was asked for.
    Idle,
    /// Reading and validating the profile's fields.
    Parsing,
    /// The profile is valid; the engine is starting and the listener is not
    /// accepting yet.
    Arming,
    /// The local listener accepts connections on loopback. No bytes have moved
    /// through it since it came up.
    Listening,
    /// Bytes are moving through the listener right now.
    Carrying,
    /// The user asked to stop; the engine is winding down.
    Draining,
    /// The engine stopped cleanly. The last shape of the tunnel is still on
    /// screen as a frozen frame.
    Stopped,
    /// Something went wrong. The reason is carried, not guessed.
    Failed,
}

impl Phase {
    pub const ALL: [Phase; 8] = [
        Phase::Idle,
        Phase::Parsing,
        Phase::Arming,
        Phase::Listening,
        Phase::Carrying,
        Phase::Draining,
        Phase::Stopped,
        Phase::Failed,
    ];

    /// The word shown in the status chip.
    pub fn label(self) -> &'static str {
        match self {
            Phase::Idle => "idle",
            Phase::Parsing => "parsing",
            Phase::Arming => "arming",
            Phase::Listening => "listening",
            Phase::Carrying => "carrying traffic",
            Phase::Draining => "draining",
            Phase::Stopped => "stopped",
            Phase::Failed => "failed",
        }
    }

    /// Stable key for snapshots and settings. Never change once released.
    pub fn key(self) -> &'static str {
        match self {
            Phase::Idle => "idle",
            Phase::Parsing => "parsing",
            Phase::Arming => "arming",
            Phase::Listening => "listening",
            Phase::Carrying => "carrying",
            Phase::Draining => "draining",
            Phase::Stopped => "stopped",
            Phase::Failed => "failed",
        }
    }

    /// A single cell that reads at a glance and still differs without colour.
    pub fn glyph(self) -> char {
        match self {
            Phase::Idle => '○',
            Phase::Parsing => '◌',
            Phase::Arming => '◔',
            Phase::Listening => '◑',
            Phase::Carrying => '●',
            Phase::Draining => '◕',
            Phase::Stopped => '○',
            Phase::Failed => '✕',
        }
    }

    /// Whether the engine is supposed to be running.
    pub fn is_live(self) -> bool {
        matches!(
            self,
            Phase::Parsing | Phase::Arming | Phase::Listening | Phase::Carrying | Phase::Draining
        )
    }

    /// Whether the machine is waiting on something outside itself. The UI uses
    /// this to show an indeterminate bar and to keep polling faster.
    pub fn is_waiting(self) -> bool {
        matches!(self, Phase::Parsing | Phase::Arming | Phase::Draining)
    }
}

/// Why a connection failed, in the terms the fix needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// The profile could not be read as its declared protocol.
    Profile,
    /// The profile is valid but the engine refused to start it.
    Engine,
    /// The engine started, but the loopback port never accepted.
    Listener,
    /// The port needs a privilege the process does not hold.
    Privilege,
    /// The engine or the listener did not answer within its budget.
    Timeout,
    /// A failure the caller could not classify. Shown as given.
    Other,
}

impl FailureKind {
    pub fn label(self) -> &'static str {
        match self {
            FailureKind::Profile => "profile",
            FailureKind::Engine => "engine",
            FailureKind::Listener => "listener",
            FailureKind::Privilege => "privilege",
            FailureKind::Timeout => "timeout",
            FailureKind::Other => "other",
        }
    }

    /// The next action, phrased as a verb. One line, no apology.
    pub fn fix_hint(self) -> &'static str {
        match self {
            FailureKind::Profile => {
                "Edit the profile field named in the reason, then connect again."
            }
            FailureKind::Engine => "Open Activity for the engine's last lines, then retry.",
            FailureKind::Listener => "Check the port in Settings, free it, then connect again.",
            FailureKind::Privilege => "Restart with the privilege helper, or connect without TUN.",
            FailureKind::Timeout => "Raise the timeout in Settings, or try another profile.",
            FailureKind::Other => "Open Diagnostics to see which check failed.",
        }
    }
}

/// A failure with the sentence that explains it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub kind: FailureKind,
    pub reason: String,
}

/// Something the caller observed, or something the user did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The user pressed connect.
    ConnectRequested,
    /// Profile parsing finished and named the protocol it found.
    ParseSucceeded { protocol: String },
    /// Profile parsing failed, with the field and the problem.
    ParseFailed { reason: String },
    /// The daemon accepted the connect and is starting the engine.
    EngineStarting,
    /// A loopback connection to the listener succeeded.
    ListenerBound { address: String },
    /// One daemon sample. Rates are bytes per second, not totals.
    TrafficObserved { up_bps: u64, down_bps: u64 },
    /// A previously bound listener stopped accepting.
    ListenerLost { address: String },
    /// The arming budget expired before the listener ever accepted.
    ListenerTimeout { address: String, waited: Duration },
    /// The user pressed disconnect.
    DisconnectRequested,
    /// The daemon reported the engine stopped.
    EngineStopped,
    /// The daemon reported a failure, verbatim.
    EngineFailed { reason: String },
    /// Clear a failed state without connecting.
    Reset,
}

/// One line in the log. A note leaves the phase unchanged and explains a step
/// inside it, such as the engine process starting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub at: Instant,
    pub from: Phase,
    pub to: Phase,
    pub reason: String,
    pub note: bool,
}

/// What became of an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The machine moved (or noted a step inside the phase).
    Applied(Transition),
    /// The event does not apply in this phase. Nothing changed.
    Ignored,
}

/// A whole-second duration with its unit, for a failure sentence.
fn metric_seconds(d: Duration) -> String {
    let secs = d.as_secs();
    if secs == 1 {
        "1 second".to_string()
    } else {
        format!("{secs} seconds")
    }
}

#[derive(Debug, Clone)]
pub struct Machine {
    phase: Phase,
    reason: String,
    since: Instant,
    failure: Option<Failure>,
    quiet_ticks: u32,
    listener: Option<String>,
    log: VecDeque<Transition>,
}

impl Machine {
    pub fn new(now: Instant) -> Self {
        Self {
            phase: Phase::Idle,
            reason: "Nothing is running. No listener is bound.".into(),
            since: now,
            failure: None,
            quiet_ticks: 0,
            listener: None,
            log: VecDeque::with_capacity(MAX_LOG),
        }
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The one line that says what the machine is doing or waiting for.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn since(&self) -> Instant {
        self.since
    }

    pub fn elapsed(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.since)
    }

    pub fn failure(&self) -> Option<&Failure> {
        self.failure.as_ref()
    }

    /// The listener address last observed bound, if any.
    pub fn listener(&self) -> Option<&str> {
        self.listener.as_deref()
    }

    /// Transitions, newest last.
    pub fn log(&self) -> impl Iterator<Item = &Transition> {
        self.log.iter()
    }

    pub fn last_transition(&self) -> Option<&Transition> {
        self.log.back()
    }

    /// What the UI should offer as the primary action in this phase.
    pub fn primary_action(&self) -> &'static str {
        match self.phase {
            Phase::Idle | Phase::Stopped => "Connect",
            Phase::Parsing | Phase::Arming => "Cancel",
            Phase::Listening | Phase::Carrying => "Disconnect",
            Phase::Draining => "Waiting for engine",
            Phase::Failed => "Retry",
        }
    }

    /// Whether the caller should be probing the listener port right now.
    ///
    /// Only while arming, listening or carrying. Probing during drain would
    /// race the shutdown and report a failure that is the point of draining.
    pub fn should_probe_listener(&self) -> bool {
        matches!(
            self.phase,
            Phase::Arming | Phase::Listening | Phase::Carrying
        )
    }

    /// Apply one event. Returns what changed, or `Ignored` when the event has
    /// no meaning in the current phase. Never panics and never invents a phase.
    pub fn apply(&mut self, event: Event, now: Instant) -> Outcome {
        match event {
            Event::ConnectRequested => match self.phase {
                Phase::Idle | Phase::Stopped | Phase::Failed => {
                    self.failure = None;
                    self.listener = None;
                    self.quiet_ticks = 0;
                    self.moved(
                        Phase::Parsing,
                        "Reading the profile's fields.".to_string(),
                        now,
                        false,
                    )
                }
                Phase::Parsing | Phase::Arming | Phase::Listening | Phase::Carrying => {
                    // Already on the way up. A second press is not an error,
                    // but it must not restart the sequence and lose the log.
                    Outcome::Ignored
                }
                Phase::Draining => Outcome::Ignored,
            },

            Event::ParseSucceeded { protocol } => {
                if self.phase != Phase::Parsing {
                    return Outcome::Ignored;
                }
                self.moved(
                    Phase::Arming,
                    format!("Profile parsed as {protocol}. Starting the engine."),
                    now,
                    false,
                )
            }

            Event::ParseFailed { reason } => {
                if self.phase != Phase::Parsing {
                    return Outcome::Ignored;
                }
                let failure = Failure {
                    kind: FailureKind::Profile,
                    reason: reason.clone(),
                };
                self.failure = Some(failure);
                self.moved(Phase::Failed, reason, now, false)
            }

            Event::EngineStarting => {
                if self.phase != Phase::Arming {
                    return Outcome::Ignored;
                }
                self.moved(
                    Phase::Arming,
                    "Engine process started. Waiting for the listener to accept.".into(),
                    now,
                    true,
                )
            }

            Event::ListenerBound { address } => {
                if !matches!(
                    self.phase,
                    Phase::Arming | Phase::Listening | Phase::Carrying
                ) {
                    return Outcome::Ignored;
                }
                self.listener = Some(address.clone());
                self.quiet_ticks = 0;
                if self.phase == Phase::Listening {
                    return self.moved(
                        Phase::Listening,
                        format!("Listener still bound on {address}."),
                        now,
                        true,
                    );
                }
                self.moved(
                    Phase::Listening,
                    format!("Listener bound on {address}. Waiting for traffic."),
                    now,
                    false,
                )
            }

            Event::TrafficObserved { up_bps, down_bps } => match self.phase {
                Phase::Listening | Phase::Carrying => {
                    let moving = up_bps > 0 || down_bps > 0;
                    if moving {
                        self.quiet_ticks = 0;
                        if self.phase == Phase::Carrying {
                            return Outcome::Ignored;
                        }
                        return self.moved(
                            Phase::Carrying,
                            "Bytes are moving through the listener.".into(),
                            now,
                            false,
                        );
                    }
                    self.quiet_ticks = self.quiet_ticks.saturating_add(1);
                    if self.phase == Phase::Carrying && self.quiet_ticks >= IDLE_TICKS {
                        self.quiet_ticks = 0;
                        return self.moved(
                            Phase::Listening,
                            "No bytes for four samples. Listener still bound.".into(),
                            now,
                            false,
                        );
                    }
                    Outcome::Ignored
                }
                _ => Outcome::Ignored,
            },

            Event::ListenerLost { address } => {
                if !matches!(self.phase, Phase::Listening | Phase::Carrying) {
                    return Outcome::Ignored;
                }
                let reason = format!(
                    "The engine reported a live connection, but {address} stopped accepting."
                );
                self.failure = Some(Failure {
                    kind: FailureKind::Listener,
                    reason: reason.clone(),
                });
                self.listener = None;
                self.moved(Phase::Failed, reason, now, false)
            }

            Event::ListenerTimeout { address, waited } => {
                if self.phase != Phase::Arming {
                    return Outcome::Ignored;
                }
                let reason = format!(
                    "The engine started, but {address} did not accept within {}.",
                    metric_seconds(waited)
                );
                self.failure = Some(Failure {
                    kind: FailureKind::Timeout,
                    reason: reason.clone(),
                });
                self.listener = None;
                self.moved(Phase::Failed, reason, now, false)
            }

            Event::DisconnectRequested => match self.phase {
                Phase::Parsing | Phase::Arming | Phase::Listening | Phase::Carrying => {
                    self.quiet_ticks = 0;
                    self.moved(
                        Phase::Draining,
                        "Stopping the engine. The frozen traffic frame stays on screen.".into(),
                        now,
                        false,
                    )
                }
                Phase::Draining | Phase::Idle | Phase::Stopped | Phase::Failed => Outcome::Ignored,
            },

            Event::EngineStopped => match self.phase {
                Phase::Draining => {
                    self.listener = None;
                    self.moved(
                        Phase::Stopped,
                        "Engine stopped. No listener is bound.".into(),
                        now,
                        false,
                    )
                }
                // A stop the user did not ask for is still a stop, and the
                // honest state is the one with nothing bound.
                Phase::Listening | Phase::Carrying | Phase::Arming | Phase::Parsing => {
                    self.failure = None;
                    self.listener = None;
                    self.moved(
                        Phase::Stopped,
                        "Engine stopped on its own. No listener is bound.".into(),
                        now,
                        false,
                    )
                }
                _ => Outcome::Ignored,
            },

            Event::EngineFailed { reason } => {
                if matches!(self.phase, Phase::Idle | Phase::Stopped) {
                    return Outcome::Ignored;
                }
                let kind = if reason.to_ascii_lowercase().contains("permission")
                    || reason.to_ascii_lowercase().contains("privilege")
                {
                    FailureKind::Privilege
                } else {
                    FailureKind::Engine
                };
                self.failure = Some(Failure {
                    kind,
                    reason: reason.clone(),
                });
                self.listener = None;
                self.moved(Phase::Failed, reason, now, false)
            }

            Event::Reset => {
                self.failure = None;
                self.listener = None;
                self.quiet_ticks = 0;
                self.moved(
                    Phase::Idle,
                    "Cleared. Nothing is running.".into(),
                    now,
                    false,
                )
            }
        }
    }

    fn moved(&mut self, to: Phase, reason: String, now: Instant, note: bool) -> Outcome {
        let from = self.phase;
        self.phase = to;
        self.since = now;
        self.reason = reason.clone();
        let transition = Transition {
            at: now,
            from,
            to,
            reason,
            note,
        };
        if self.log.len() == MAX_LOG {
            self.log.pop_front();
        }
        self.log.push_back(transition.clone());
        Outcome::Applied(transition)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(base: Instant, ms: u64) -> Instant {
        base + Duration::from_millis(ms)
    }

    fn applied(outcome: Outcome) -> Transition {
        match outcome {
            Outcome::Applied(t) => t,
            Outcome::Ignored => panic!("expected the event to apply"),
        }
    }

    #[test]
    fn the_happy_path_names_every_step() {
        let base = Instant::now();
        let mut m = Machine::new(base);
        assert_eq!(m.phase(), Phase::Idle);

        let t = applied(m.apply(Event::ConnectRequested, at(base, 10)));
        assert_eq!((t.from, t.to), (Phase::Idle, Phase::Parsing));

        let t = applied(m.apply(
            Event::ParseSucceeded {
                protocol: "vless".into(),
            },
            at(base, 12),
        ));
        assert_eq!((t.from, t.to), (Phase::Parsing, Phase::Arming));
        assert!(t.reason.contains("vless"));

        let note = applied(m.apply(Event::EngineStarting, at(base, 20)));
        assert!(note.note);
        assert_eq!(note.from, Phase::Arming);
        assert_eq!(note.to, Phase::Arming);

        let t = applied(m.apply(
            Event::ListenerBound {
                address: "127.0.0.1:10808".into(),
            },
            at(base, 40),
        ));
        assert_eq!((t.from, t.to), (Phase::Arming, Phase::Listening));
        assert!(t.reason.contains("127.0.0.1:10808"));

        let t = applied(m.apply(
            Event::TrafficObserved {
                up_bps: 12,
                down_bps: 4096,
            },
            at(base, 500),
        ));
        assert_eq!((t.from, t.to), (Phase::Listening, Phase::Carrying));

        let t = applied(m.apply(Event::DisconnectRequested, at(base, 900)));
        assert_eq!((t.from, t.to), (Phase::Carrying, Phase::Draining));

        let t = applied(m.apply(Event::EngineStopped, at(base, 950)));
        assert_eq!((t.from, t.to), (Phase::Draining, Phase::Stopped));
        assert_eq!(m.listener(), None);
    }

    #[test]
    fn a_bad_profile_fails_before_the_engine_starts() {
        let base = Instant::now();
        let mut m = Machine::new(base);
        m.apply(Event::ConnectRequested, base);
        let t = applied(m.apply(
            Event::ParseFailed {
                reason: "field \"id\": uuid is not valid base64".into(),
            },
            at(base, 5),
        ));
        assert_eq!(t.to, Phase::Failed);
        let failure = m.failure().expect("a failure is carried");
        assert_eq!(failure.kind, FailureKind::Profile);
        assert!(failure.reason.contains("field \"id\""));
        assert_eq!(m.primary_action(), "Retry");
    }

    #[test]
    fn a_connected_engine_without_a_listener_is_a_failure_not_a_green_light() {
        let base = Instant::now();
        let mut m = Machine::new(base);
        m.apply(Event::ConnectRequested, base);
        m.apply(
            Event::ParseSucceeded {
                protocol: "vmess".into(),
            },
            at(base, 1),
        );
        m.apply(Event::EngineStarting, at(base, 2));
        // The daemon says connected, but the port never accepts.
        let t = applied(m.apply(
            Event::ListenerTimeout {
                address: "127.0.0.1:10808".into(),
                waited: Duration::from_secs(10),
            },
            at(base, 10_000),
        ));
        assert_eq!(t.to, Phase::Failed);
        assert_eq!(m.failure().unwrap().kind, FailureKind::Timeout);
        assert!(t.reason.contains("did not accept"));
    }

    #[test]
    fn traffic_going_quiet_returns_to_listening_only_after_four_samples() {
        let base = Instant::now();
        let mut m = Machine::new(base);
        m.apply(Event::ConnectRequested, base);
        m.apply(
            Event::ParseSucceeded {
                protocol: "trojan".into(),
            },
            at(base, 1),
        );
        m.apply(
            Event::ListenerBound {
                address: "127.0.0.1:10808".into(),
            },
            at(base, 2),
        );
        m.apply(
            Event::TrafficObserved {
                up_bps: 1,
                down_bps: 1,
            },
            at(base, 3),
        );
        assert_eq!(m.phase(), Phase::Carrying);

        for i in 0..IDLE_TICKS - 1 {
            assert_eq!(
                m.apply(
                    Event::TrafficObserved {
                        up_bps: 0,
                        down_bps: 0
                    },
                    at(base, 10 + i as u64)
                ),
                Outcome::Ignored
            );
            assert_eq!(m.phase(), Phase::Carrying);
        }
        let t = applied(m.apply(
            Event::TrafficObserved {
                up_bps: 0,
                down_bps: 0,
            },
            at(base, 20),
        ));
        assert_eq!(t.to, Phase::Listening);
    }

    #[test]
    fn ignoring_an_event_changes_nothing() {
        let base = Instant::now();
        let mut m = Machine::new(base);
        let before = m.phase();
        assert_eq!(m.apply(Event::EngineStopped, base), Outcome::Ignored);
        assert_eq!(m.phase(), before);
        assert_eq!(m.log().count(), 0);
    }

    #[test]
    fn a_second_connect_press_does_not_restart_the_sequence() {
        let base = Instant::now();
        let mut m = Machine::new(base);
        m.apply(Event::ConnectRequested, base);
        m.apply(
            Event::ParseSucceeded {
                protocol: "vless".into(),
            },
            at(base, 1),
        );
        let count = m.log().count();
        assert_eq!(
            m.apply(Event::ConnectRequested, at(base, 2)),
            Outcome::Ignored
        );
        assert_eq!(m.log().count(), count);
    }

    #[test]
    fn the_log_is_bounded_and_ordered() {
        let base = Instant::now();
        let mut m = Machine::new(base);
        for i in 0..MAX_LOG as u64 * 2 {
            m.apply(Event::Reset, at(base, i));
        }
        assert_eq!(m.log().count(), MAX_LOG);
        let times: Vec<Instant> = m.log().map(|t| t.at).collect();
        assert!(times.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn primary_actions_match_the_phase() {
        let base = Instant::now();
        let mut m = Machine::new(base);
        assert_eq!(m.primary_action(), "Connect");
        m.apply(Event::ConnectRequested, base);
        assert_eq!(m.primary_action(), "Cancel");
        assert!(!m.should_probe_listener());
        m.apply(
            Event::ParseSucceeded {
                protocol: "ss".into(),
            },
            at(base, 1),
        );
        assert!(m.should_probe_listener());
        assert_eq!(m.primary_action(), "Cancel");
    }

    #[test]
    fn failure_kinds_always_offer_a_next_step() {
        for kind in [
            FailureKind::Profile,
            FailureKind::Engine,
            FailureKind::Listener,
            FailureKind::Privilege,
            FailureKind::Timeout,
            FailureKind::Other,
        ] {
            assert!(!kind.fix_hint().is_empty());
            assert!(kind.fix_hint().ends_with('.'));
        }
    }
}

//! MASQUE anti-filter edge planner and adaptive selector.
//!
//! Tracks per-edge outcomes (`TlsOk`, `TlsReset`, `Timeout`, `Refused`),
//! latency EWMA, exponential cooldowns, and automatic ClientHello anti-filter
//! mode escalation (`Plain` -> `Fragment` -> `RecordFragment` -> `CleanIp`)
//! when active DPI resets TLS connections.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Anti-filtering strategy used when connecting to a MASQUE edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AntiFilterMode {
    /// Adapt per edge based on observed outcomes and TLS resets.
    Auto,
    /// Standard unmodified TLS/QUIC handshake.
    Plain,
    /// TCP-level ClientHello fragmentation.
    Fragment,
    /// TLS record-layer fragmentation.
    RecordFragment,
    /// Route through a clean/unthrottled edge IP.
    CleanIp,
}

impl AntiFilterMode {
    /// Return the next escalation step after repeated TLS resets.
    pub fn escalate(self, has_clean_ip: bool) -> Self {
        match self {
            Self::Auto => Self::Plain,
            Self::Plain => Self::Fragment,
            Self::Fragment => Self::RecordFragment,
            Self::RecordFragment => {
                if has_clean_ip {
                    Self::CleanIp
                } else {
                    Self::RecordFragment
                }
            }
            Self::CleanIp => Self::CleanIp,
        }
    }
}

/// Outcome recorded after attempting a handshake against a MASQUE edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdgeOutcome {
    /// TLS handshake succeeded.
    TlsOk,
    /// Peer or middlebox reset the connection during TLS handshake.
    TlsReset,
    /// Connection or TLS handshake timed out.
    Timeout,
    /// TCP/UDP connection was actively refused.
    Refused,
}

/// Candidate MASQUE edge endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeEndpoint {
    pub id: String,
    pub addr: SocketAddr,
    pub sni: String,
    pub is_clean_ip: bool,
}

impl EdgeEndpoint {
    pub fn new(
        id: impl Into<String>,
        addr: SocketAddr,
        sni: impl Into<String>,
        is_clean_ip: bool,
    ) -> Self {
        Self {
            id: id.into(),
            addr,
            sni: sni.into(),
            is_clean_ip,
        }
    }
}

/// A planned attempt against one edge in ranked order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgePlan {
    pub edge: EdgeEndpoint,
    pub mode: AntiFilterMode,
    pub score: i64,
    pub in_cooldown: bool,
    pub attempt_order: Vec<AntiFilterMode>,
}

/// Scoring and cooldown parameters for [`EdgePool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgePoolConfig {
    pub base_cooldown: Duration,
    pub max_cooldown: Duration,
    /// Number of consecutive `TlsReset` outcomes before escalating mode in `Auto`.
    pub reset_threshold: u32,
    pub ok_bonus: i64,
    pub reset_penalty: i64,
    pub timeout_penalty: i64,
    pub refused_penalty: i64,
    pub clean_ip_bonus: i64,
}

impl Default for EdgePoolConfig {
    fn default() -> Self {
        Self {
            base_cooldown: Duration::from_secs(15),
            max_cooldown: Duration::from_secs(300),
            reset_threshold: 2,
            ok_bonus: 25,
            reset_penalty: 80,
            timeout_penalty: 50,
            refused_penalty: 60,
            clean_ip_bonus: 40,
        }
    }
}

/// Snapshot of one edge's adaptive state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeStats {
    pub id: String,
    pub ok_count: u64,
    pub reset_count: u64,
    pub timeout_count: u64,
    pub refused_count: u64,
    pub consecutive_failures: u32,
    pub consecutive_resets: u32,
    pub ewma_latency_ms: Option<u64>,
    pub preferred_mode: AntiFilterMode,
    pub last_outcome: Option<EdgeOutcome>,
    pub in_cooldown: bool,
}

#[derive(Debug, Clone)]
struct EdgeEntry {
    endpoint: EdgeEndpoint,
    index: usize,
    ok_count: u64,
    reset_count: u64,
    timeout_count: u64,
    refused_count: u64,
    consecutive_failures: u32,
    consecutive_resets: u32,
    ewma_latency_ms: Option<u64>,
    cooldown_until: Option<Instant>,
    preferred_mode: AntiFilterMode,
    last_outcome: Option<EdgeOutcome>,
}

impl EdgeEntry {
    fn new(endpoint: EdgeEndpoint, index: usize) -> Self {
        let initial_mode = if endpoint.is_clean_ip {
            AntiFilterMode::CleanIp
        } else {
            AntiFilterMode::Plain
        };
        Self {
            endpoint,
            index,
            ok_count: 0,
            reset_count: 0,
            timeout_count: 0,
            refused_count: 0,
            consecutive_failures: 0,
            consecutive_resets: 0,
            ewma_latency_ms: None,
            cooldown_until: None,
            preferred_mode: initial_mode,
            last_outcome: None,
        }
    }

    fn in_cooldown(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|until| until > now)
    }

    fn score(&self, config: &EdgePoolConfig, requested: AntiFilterMode) -> i64 {
        let mut score: i64 = 1_000;
        score += (self.ok_count as i64).saturating_mul(config.ok_bonus);
        score -= (self.reset_count as i64).saturating_mul(config.reset_penalty / 4);
        score -= (self.timeout_count as i64).saturating_mul(config.timeout_penalty / 4);
        score -= (self.refused_count as i64).saturating_mul(config.refused_penalty / 4);
        score -= (self.consecutive_failures as i64).saturating_mul(config.reset_penalty);
        if let Some(lat) = self.ewma_latency_ms {
            score -= (lat.min(2_000) as i64) / 4;
        }
        if requested == AntiFilterMode::CleanIp && self.endpoint.is_clean_ip {
            score += config.clean_ip_bonus * 4;
        } else if requested == AntiFilterMode::Auto && self.endpoint.is_clean_ip {
            score += config.clean_ip_bonus;
        }
        score
    }
}

/// Concurrent-friendly adaptive pool of MASQUE edge candidates.
#[derive(Debug, Clone)]
pub struct EdgePool {
    config: EdgePoolConfig,
    state: Arc<Mutex<HashMap<String, EdgeEntry>>>,
}

impl EdgePool {
    pub fn new(edges: Vec<EdgeEndpoint>, config: EdgePoolConfig) -> Self {
        let mut map = HashMap::with_capacity(edges.len());
        for (idx, edge) in edges.into_iter().enumerate() {
            map.insert(edge.id.clone(), EdgeEntry::new(edge, idx));
        }
        Self {
            config,
            state: Arc::new(Mutex::new(map)),
        }
    }

    pub fn default_pool(edges: Vec<EdgeEndpoint>) -> Self {
        Self::new(edges, EdgePoolConfig::default())
    }

    /// Compute the fallback mode sequence starting from `start`.
    pub fn fallback_order(start: AntiFilterMode, has_clean_ip: bool) -> Vec<AntiFilterMode> {
        let mut order = match start {
            AntiFilterMode::Auto | AntiFilterMode::Plain => vec![
                AntiFilterMode::Plain,
                AntiFilterMode::Fragment,
                AntiFilterMode::RecordFragment,
                AntiFilterMode::CleanIp,
            ],
            AntiFilterMode::Fragment => vec![
                AntiFilterMode::Fragment,
                AntiFilterMode::RecordFragment,
                AntiFilterMode::CleanIp,
                AntiFilterMode::Plain,
            ],
            AntiFilterMode::RecordFragment => vec![
                AntiFilterMode::RecordFragment,
                AntiFilterMode::CleanIp,
                AntiFilterMode::Fragment,
                AntiFilterMode::Plain,
            ],
            AntiFilterMode::CleanIp => vec![
                AntiFilterMode::CleanIp,
                AntiFilterMode::Fragment,
                AntiFilterMode::RecordFragment,
                AntiFilterMode::Plain,
            ],
        };
        if !has_clean_ip {
            order.retain(|m| *m != AntiFilterMode::CleanIp);
        }
        order
    }

    /// Plan edge order and anti-filter mode using the current monotonic clock.
    pub fn plan(&self, requested: AntiFilterMode) -> Vec<EdgePlan> {
        self.plan_at(requested, Instant::now())
    }

    /// Deterministic version of [`Self::plan`] taking an explicit timestamp.
    pub fn plan_at(&self, requested: AntiFilterMode, now: Instant) -> Vec<EdgePlan> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let has_clean_ip = guard.values().any(|e| e.endpoint.is_clean_ip);

        let mut ready = Vec::new();
        let mut cooling = Vec::new();

        for entry in guard.values() {
            let mode = match requested {
                AntiFilterMode::Auto => entry.preferred_mode,
                explicit => explicit,
            };
            let in_cooldown = entry.in_cooldown(now);
            let plan = EdgePlan {
                edge: entry.endpoint.clone(),
                mode,
                score: entry.score(&self.config, requested),
                in_cooldown,
                attempt_order: Self::fallback_order(mode, has_clean_ip),
            };
            if in_cooldown {
                cooling.push((entry.cooldown_until, entry.index, plan));
            } else {
                ready.push((entry.index, plan));
            }
        }

        if !ready.is_empty() {
            ready.sort_by(|(ia, a), (ib, b)| b.score.cmp(&a.score).then_with(|| ia.cmp(ib)));
            return ready.into_iter().map(|(_, p)| p).collect();
        }

        // All edges are cooling down: return them ordered by earliest expiry
        // (then highest score) so the caller still has deterministic fallbacks.
        cooling.sort_by(|(ea, ia, a), (eb, ib, b)| {
            ea.cmp(eb)
                .then_with(|| b.score.cmp(&a.score))
                .then_with(|| ia.cmp(ib))
        });
        cooling.into_iter().map(|(_, _, p)| p).collect()
    }

    /// Record an edge outcome using the current monotonic clock.
    pub fn record(
        &self,
        edge_id: &str,
        mode: AntiFilterMode,
        outcome: EdgeOutcome,
        latency: Option<Duration>,
    ) {
        self.record_at(edge_id, mode, outcome, latency, Instant::now());
    }

    /// Deterministic version of [`Self::record`] taking an explicit timestamp.
    pub fn record_at(
        &self,
        edge_id: &str,
        mode: AntiFilterMode,
        outcome: EdgeOutcome,
        latency: Option<Duration>,
        now: Instant,
    ) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let has_clean_ip = guard.values().any(|e| e.endpoint.is_clean_ip);
        let Some(entry) = guard.get_mut(edge_id) else {
            return;
        };
        entry.last_outcome = Some(outcome);

        match outcome {
            EdgeOutcome::TlsOk => {
                entry.ok_count += 1;
                entry.consecutive_failures = 0;
                entry.consecutive_resets = 0;
                entry.cooldown_until = None;
                if mode != AntiFilterMode::Auto {
                    entry.preferred_mode = mode;
                }
                if let Some(lat) = latency {
                    let ms = lat.as_millis() as u64;
                    entry.ewma_latency_ms = Some(match entry.ewma_latency_ms {
                        Some(prev) => (prev * 3 + ms) / 4,
                        None => ms,
                    });
                }
            }
            EdgeOutcome::TlsReset => {
                entry.reset_count += 1;
                entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                entry.consecutive_resets = entry.consecutive_resets.saturating_add(1);
                entry.cooldown_until = Some(now + self.cooldown_for(entry.consecutive_failures));
                let threshold = self.config.reset_threshold.max(1);
                if entry.consecutive_resets >= threshold {
                    let current = if mode == AntiFilterMode::Auto {
                        entry.preferred_mode
                    } else {
                        mode
                    };
                    entry.preferred_mode = current.escalate(has_clean_ip);
                    entry.consecutive_resets = 0;
                }
            }
            EdgeOutcome::Timeout => {
                entry.timeout_count += 1;
                entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                entry.cooldown_until = Some(now + self.cooldown_for(entry.consecutive_failures));
            }
            EdgeOutcome::Refused => {
                entry.refused_count += 1;
                entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                entry.cooldown_until = Some(now + self.cooldown_for(entry.consecutive_failures));
            }
        }
    }

    /// Clear cooldowns across all edges while keeping learned mode/latency stats.
    pub fn clear_cooldowns(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for entry in guard.values_mut() {
            entry.cooldown_until = None;
        }
    }

    /// Snapshot current edge metrics for diagnostics or UI display.
    pub fn snapshot(&self) -> Vec<EdgeStats> {
        let now = Instant::now();
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut entries: Vec<_> = guard.values().collect();
        entries.sort_by_key(|e| e.index);
        entries
            .into_iter()
            .map(|e| EdgeStats {
                id: e.endpoint.id.clone(),
                ok_count: e.ok_count,
                reset_count: e.reset_count,
                timeout_count: e.timeout_count,
                refused_count: e.refused_count,
                consecutive_failures: e.consecutive_failures,
                consecutive_resets: e.consecutive_resets,
                ewma_latency_ms: e.ewma_latency_ms,
                preferred_mode: e.preferred_mode,
                last_outcome: e.last_outcome,
                in_cooldown: e.in_cooldown(now),
            })
            .collect()
    }

    fn cooldown_for(&self, consecutive_failures: u32) -> Duration {
        let shift = consecutive_failures.saturating_sub(1).min(8);
        let mult = 1u32 << shift;
        self.config
            .base_cooldown
            .saturating_mul(mult)
            .min(self.config.max_cooldown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edges() -> Vec<EdgeEndpoint> {
        vec![
            EdgeEndpoint::new("edge-a", "198.51.100.1:443".parse().unwrap(), "a.example", false),
            EdgeEndpoint::new("edge-b", "198.51.100.2:443".parse().unwrap(), "b.example", false),
            EdgeEndpoint::new("clean-c", "203.0.113.10:443".parse().unwrap(), "c.example", true),
        ]
    }

    #[test]
    fn tls_resets_escalate_auto_mode_and_apply_exponential_cooldown() {
        let pool = EdgePool::new(
            edges(),
            EdgePoolConfig {
                base_cooldown: Duration::from_secs(10),
                max_cooldown: Duration::from_secs(60),
                reset_threshold: 2,
                ..EdgePoolConfig::default()
            },
        );
        let t0 = Instant::now();

        let initial = pool.plan_at(AntiFilterMode::Auto, t0);
        assert_eq!(initial[0].edge.id, "clean-c");
        assert_eq!(
            initial
                .iter()
                .find(|p| p.edge.id == "edge-a")
                .unwrap()
                .mode,
            AntiFilterMode::Plain
        );

        // Two TLS resets on edge-a escalate Plain -> Fragment and cool it down.
        pool.record_at("edge-a", AntiFilterMode::Auto, EdgeOutcome::TlsReset, None, t0);
        pool.record_at("edge-a", AntiFilterMode::Auto, EdgeOutcome::TlsReset, None, t0 + Duration::from_secs(1));

        // While edge-a is in cooldown it is omitted from ready plans.
        let mid = pool.plan_at(AntiFilterMode::Auto, t0 + Duration::from_secs(5));
        assert!(mid.iter().all(|p| p.edge.id != "edge-a"));

        // After cooldown expires, edge-a reappears with Fragment mode.
        let after1 = pool.plan_at(AntiFilterMode::Auto, t0 + Duration::from_secs(25));
        let edge_a = after1.iter().find(|p| p.edge.id == "edge-a").unwrap();
        assert_eq!(edge_a.mode, AntiFilterMode::Fragment);
        assert_eq!(edge_a.attempt_order[0], AntiFilterMode::Fragment);

        // Two more resets escalate Fragment -> RecordFragment, then RecordFragment -> CleanIp.
        let t1 = t0 + Duration::from_secs(30);
        pool.record_at("edge-a", AntiFilterMode::Auto, EdgeOutcome::TlsReset, None, t1);
        pool.record_at("edge-a", AntiFilterMode::Auto, EdgeOutcome::TlsReset, None, t1);
        let after2 = pool.plan_at(AntiFilterMode::Auto, t1 + Duration::from_secs(120));
        assert_eq!(
            after2.iter().find(|p| p.edge.id == "edge-a").unwrap().mode,
            AntiFilterMode::RecordFragment
        );

        let t2 = t1 + Duration::from_secs(125);
        pool.record_at("edge-a", AntiFilterMode::Auto, EdgeOutcome::TlsReset, None, t2);
        pool.record_at("edge-a", AntiFilterMode::Auto, EdgeOutcome::TlsReset, None, t2);
        let after3 = pool.plan_at(AntiFilterMode::Auto, t2 + Duration::from_secs(120));
        assert_eq!(
            after3.iter().find(|p| p.edge.id == "edge-a").unwrap().mode,
            AntiFilterMode::CleanIp
        );

        // Success clears cooldown and keeps the winning mode.
        pool.record_at(
            "edge-a",
            AntiFilterMode::Fragment,
            EdgeOutcome::TlsOk,
            Some(Duration::from_millis(85)),
            t2 + Duration::from_secs(121),
        );
        let snap = pool.snapshot();
        let sa = snap.iter().find(|s| s.id == "edge-a").unwrap();
        assert_eq!(sa.consecutive_failures, 0);
        assert_eq!(sa.preferred_mode, AntiFilterMode::Fragment);
        assert_eq!(sa.ewma_latency_ms, Some(85));
    }

    #[test]
    fn timeout_and_refused_do_not_escalate_tls_mode_and_all_cooling_still_returns_plan() {
        let single = vec![
            EdgeEndpoint::new("e1", "198.51.100.1:443".parse().unwrap(), "e1.example", false),
            EdgeEndpoint::new("e2", "198.51.100.2:443".parse().unwrap(), "e2.example", false),
        ];
        let pool = EdgePool::new(
            single,
            EdgePoolConfig {
                base_cooldown: Duration::from_secs(20),
                ..EdgePoolConfig::default()
            },
        );
        let t0 = Instant::now();
        pool.record_at("e1", AntiFilterMode::Auto, EdgeOutcome::Timeout, None, t0);
        pool.record_at(
            "e1",
            AntiFilterMode::Auto,
            EdgeOutcome::Refused,
            None,
            t0 + Duration::from_secs(1),
        );
        pool.record_at(
            "e2",
            AntiFilterMode::Auto,
            EdgeOutcome::Timeout,
            None,
            t0 + Duration::from_secs(1),
        );

        // Both are cooling down, yet plan_at still returns both ordered by earliest expiry (e2 then e1).
        let plan = pool.plan_at(AntiFilterMode::Auto, t0 + Duration::from_secs(2));
        assert_eq!(plan.len(), 2);
        assert!(plan.iter().all(|p| p.in_cooldown));
        assert_eq!(plan[0].edge.id, "e2");
        assert_eq!(plan[1].edge.id, "e1");
        assert_eq!(plan[1].mode, AntiFilterMode::Plain);
        assert!(!plan[0].attempt_order.contains(&AntiFilterMode::CleanIp));
    }

    #[test]
    fn concurrent_updates_remain_consistent() {
        let pool = EdgePool::default_pool(edges());
        let mut handles = Vec::new();
        for i in 0..8 {
            let p = pool.clone();
            handles.push(std::thread::spawn(move || {
                for j in 0..25 {
                    let outcome = if (i + j) % 3 == 0 {
                        EdgeOutcome::TlsReset
                    } else {
                        EdgeOutcome::TlsOk
                    };
                    p.record(
                        "edge-a",
                        AntiFilterMode::Auto,
                        outcome,
                        Some(Duration::from_millis(50 + j as u64)),
                    );
                    let _ = p.plan(AntiFilterMode::Auto);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let stats = pool.snapshot();
        let a = stats.iter().find(|s| s.id == "edge-a").unwrap();
        assert_eq!(a.ok_count + a.reset_count, 200);
    }
}

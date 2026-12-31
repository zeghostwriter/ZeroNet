//! Clean-room Auto engine orchestrator: per-network memory, latency-weighted
//! re-ranking, fast-start ordering, Smart Race concurrency/core-group planning,
//! failover tracking, and exit rotation.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::catalog::EngineId;

/// Maximum number of networks retained in [`NetworkEngineBoard`].
pub const MAX_NETWORKS: usize = 24;

/// TTL for per-network memory entries (14 days).
pub const NETWORK_TTL_SECS: u64 = 14 * 24 * 60 * 60;

/// Consecutive failures before an engine is demoted on a network.
pub const FAIL_STREAK_DEMOTE: u32 = 2;

/// Minimum attempts before [`SmartAutoOrder`] re-ranks an engine.
pub const SMART_ORDER_MIN_ATTEMPTS: u32 = 3;

/// Maximum latency score penalty applied by [`SmartAutoOrder`].
pub const MAX_LATENCY_PENALTY: f64 = 0.25;

/// Reference latency in ms where the penalty reaches [`MAX_LATENCY_PENALTY`].
const LATENCY_PENALTY_CEIL_MS: f64 = 4_000.0;

/// Default Smart Race concurrency limit.
pub const SMART_RACE_CONCURRENCY: usize = 3;

/// Maximum number of candidates selected for a single Smart Race.
pub const SMART_RACE_MAX_CANDIDATES: usize = 6;

/// Persistent Auto orchestration preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoSettings {
    pub enabled: bool,
    pub order: Vec<EngineId>,
    pub included: BTreeSet<EngineId>,
    pub network_memory: bool,
    pub smart_race: bool,
    pub learn_order: bool,
    pub auto_reconnect: bool,
    pub failover: bool,
    pub exit_rotation: bool,
}

impl Default for AutoSettings {
    fn default() -> Self {
        let included = EngineId::CONCRETE
            .into_iter()
            .filter(|id| id.meta().default_included_in_auto)
            .collect();
        Self {
            enabled: true,
            order: EngineId::CONCRETE.to_vec(),
            included,
            network_memory: true,
            smart_race: true,
            learn_order: true,
            auto_reconnect: true,
            failover: true,
            exit_rotation: false,
        }
    }
}

impl AutoSettings {
    /// Normalize `order` to contain every concrete engine (`1..=30`) exactly
    /// once, never [`EngineId::Auto`], and drop `Auto` from `included`.
    pub fn normalize(&mut self) {
        let mut seen = BTreeSet::new();
        let mut normalized = Vec::with_capacity(EngineId::CONCRETE.len());
        for id in self.order.drain(..) {
            if !id.is_auto() && seen.insert(id) {
                normalized.push(id);
            }
        }
        for id in EngineId::CONCRETE {
            if seen.insert(id) {
                normalized.push(id);
            }
        }
        self.order = normalized;
        self.included.remove(&EngineId::Auto);
    }

    pub fn normalized(mut self) -> Self {
        self.normalize();
        self
    }
}

/// Recorded outcomes for one engine on one network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineRecord {
    pub ok: u32,
    pub fail: u32,
    pub last_latency_ms: Option<u64>,
    pub fail_streak: u32,
    pub last_seen_secs: u64,
}

impl EngineRecord {
    pub fn attempts(&self) -> u32 {
        self.ok.saturating_add(self.fail)
    }

    pub fn is_demoted(&self) -> bool {
        self.fail_streak >= FAIL_STREAK_DEMOTE
    }

    pub fn is_proven(&self) -> bool {
        self.ok > 0 && self.fail_streak == 0
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct NetworkBucket {
    last_used_secs: u64,
    engines: BTreeMap<EngineId, EngineRecord>,
}

/// Per-network (carrier / SSID) engine memory board.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEngineBoard {
    #[serde(default)]
    networks: BTreeMap<String, NetworkBucket>,
}

impl NetworkEngineBoard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn network_count(&self) -> usize {
        self.networks.len()
    }

    /// Record a successful connection/probe for `(network_key, engine)`.
    pub fn record_ok(&mut self, network_key: &str, engine: EngineId, latency_ms: u64, now_secs: u64) {
        if engine.is_auto() {
            return;
        }
        self.prune_expired(now_secs);
        let bucket = self.ensure_bucket(network_key, now_secs);
        let rec = bucket.engines.entry(engine).or_default();
        rec.ok = rec.ok.saturating_add(1);
        rec.last_latency_ms = Some(latency_ms);
        rec.fail_streak = 0;
        rec.last_seen_secs = now_secs;
    }

    /// Record a failed connection/probe for `(network_key, engine)`.
    pub fn record_fail(&mut self, network_key: &str, engine: EngineId, now_secs: u64) {
        if engine.is_auto() {
            return;
        }
        self.prune_expired(now_secs);
        let bucket = self.ensure_bucket(network_key, now_secs);
        let rec = bucket.engines.entry(engine).or_default();
        rec.fail = rec.fail.saturating_add(1);
        rec.fail_streak = rec.fail_streak.saturating_add(1);
        rec.last_seen_secs = now_secs;
    }

    fn ensure_bucket(&mut self, network_key: &str, now_secs: u64) -> &mut NetworkBucket {
        if !self.networks.contains_key(network_key) && self.networks.len() >= MAX_NETWORKS {
            if let Some(oldest_key) = self
                .networks
                .iter()
                .min_by_key(|(_, b)| b.last_used_secs)
                .map(|(k, _)| k.clone())
            {
                self.networks.remove(&oldest_key);
            }
        }
        let bucket = self.networks.entry(network_key.to_string()).or_default();
        bucket.last_used_secs = now_secs;
        bucket
    }

    /// Remove expired engine records and network buckets older than 14 days.
    pub fn prune_expired(&mut self, now_secs: u64) {
        self.networks.retain(|_, bucket| {
            bucket
                .engines
                .retain(|_, rec| now_secs.saturating_sub(rec.last_seen_secs) <= NETWORK_TTL_SECS);
            !bucket.engines.is_empty()
                && now_secs.saturating_sub(bucket.last_used_secs) <= NETWORK_TTL_SECS
        });
    }

    pub fn record(&self, network_key: &str, engine: EngineId, now_secs: u64) -> Option<&EngineRecord> {
        let rec = self.networks.get(network_key)?.engines.get(&engine)?;
        (now_secs.saturating_sub(rec.last_seen_secs) <= NETWORK_TTL_SECS).then_some(rec)
    }

    pub fn is_demoted(&self, network_key: &str, engine: EngineId, now_secs: u64) -> bool {
        self.record(network_key, engine, now_secs)
            .is_some_and(EngineRecord::is_demoted)
    }

    pub fn is_proven(&self, network_key: &str, engine: EngineId, now_secs: u64) -> bool {
        self.record(network_key, engine, now_secs)
            .is_some_and(EngineRecord::is_proven)
    }

    /// Return the best non-demoted proven winner among `candidates` on `network_key`.
    pub fn best_engine(
        &self,
        network_key: &str,
        candidates: &[EngineId],
        now_secs: u64,
    ) -> Option<EngineId> {
        candidates
            .iter()
            .copied()
            .filter_map(|id| {
                let rec = self.record(network_key, id, now_secs)?;
                if !rec.is_proven() {
                    return None;
                }
                let latency = rec.last_latency_ms.unwrap_or(u64::MAX);
                Some((id, latency, rec.ok))
            })
            .min_by(|a, b| a.1.cmp(&b.1).then_with(|| b.2.cmp(&a.2)))
            .map(|(id, _, _)| id)
    }

    /// Aggregate `(ok, fail, last_latency_ms)` across all non-expired networks.
    pub fn aggregate(&self, engine: EngineId, now_secs: u64) -> (u32, u32, Option<u64>) {
        let mut ok = 0u32;
        let mut fail = 0u32;
        let mut latencies = Vec::new();
        for bucket in self.networks.values() {
            if let Some(rec) = bucket.engines.get(&engine) {
                if now_secs.saturating_sub(rec.last_seen_secs) <= NETWORK_TTL_SECS {
                    ok = ok.saturating_add(rec.ok);
                    fail = fail.saturating_add(rec.fail);
                    if let Some(ms) = rec.last_latency_ms {
                        latencies.push(ms);
                    }
                }
            }
        }
        let median = if latencies.is_empty() {
            None
        } else {
            latencies.sort_unstable();
            Some(latencies[(latencies.len() - 1) / 2])
        };
        (ok, fail, median)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

/// Latency-weighted historical re-ranker for Auto engine ordering.
pub struct SmartAutoOrder;

impl SmartAutoOrder {
    /// Compute score for an engine with `>= SMART_ORDER_MIN_ATTEMPTS`.
    /// Returns `None` when not enough observations exist.
    pub fn score(ok: u32, fail: u32, latency_ms: Option<u64>) -> Option<f64> {
        let attempts = ok.saturating_add(fail);
        if attempts < SMART_ORDER_MIN_ATTEMPTS {
            return None;
        }
        let rate = ok as f64 / attempts as f64;
        let penalty = latency_ms
            .map(|ms| (ms as f64 / LATENCY_PENALTY_CEIL_MS).clamp(0.0, 1.0) * MAX_LATENCY_PENALTY)
            .unwrap_or(0.0);
        Some(rate - penalty)
    }

    /// Re-rank `candidates` using learned historical outcomes while keeping
    /// unproven engines in their configured relative order.
    pub fn rank(
        candidates: &[EngineId],
        board: &NetworkEngineBoard,
        now_secs: u64,
    ) -> Vec<EngineId> {
        let mut proven: Vec<(usize, EngineId, f64)> = Vec::new();
        let mut unproven: Vec<EngineId> = Vec::new();
        for (idx, &id) in candidates.iter().enumerate() {
            let (ok, fail, latency) = board.aggregate(id, now_secs);
            match Self::score(ok, fail, latency) {
                Some(score) => proven.push((idx, id, score)),
                None => unproven.push(id),
            }
        }
        proven.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        let mut out: Vec<EngineId> = proven.into_iter().map(|(_, id, _)| id).collect();
        out.extend(unproven);
        out
    }
}

/// Build the ordered list of concrete engines Auto should attempt next.
///
/// Order policy:
/// 1. Start from normalized `settings.order` filtered to `included`, available
///    (`is_available`), and not in `exclude`.
/// 2. Apply [`SmartAutoOrder`] when `settings.learn_order` is enabled.
/// 3. Keep fast-start engines ahead of slow-start engines unless the current
///    head engine is already proven on `network_key`.
/// 4. If `settings.network_memory` is enabled, promote the remembered winner.
/// 5. Push demoted engines (`fail_streak >= 2`) to the tail.
pub fn plan_attempts<F>(
    settings: &AutoSettings,
    board: &NetworkEngineBoard,
    network_key: &str,
    is_available: F,
    exclude: &BTreeSet<EngineId>,
    now_secs: u64,
) -> Vec<EngineId>
where
    F: Fn(EngineId) -> bool,
{
    let mut normalized = settings.clone();
    normalized.normalize();
    let mut candidates: Vec<EngineId> = normalized
        .order
        .into_iter()
        .filter(|id| normalized.included.contains(id) && !exclude.contains(id) && is_available(*id))
        .collect();
    if candidates.is_empty() {
        return candidates;
    }

    if normalized.learn_order {
        candidates = SmartAutoOrder::rank(&candidates, board, now_secs);
    }

    // Separate demoted engines to the tail first.
    let (mut active, demoted): (Vec<EngineId>, Vec<EngineId>) = candidates
        .into_iter()
        .partition(|&id| !board.is_demoted(network_key, id, now_secs));

    // Put fast-start ahead of slow-start unless the head engine is already proven.
    let head_proven = active
        .first()
        .is_some_and(|&head| board.is_proven(network_key, head, now_secs));
    if !head_proven {
        let (mut fast, slow): (Vec<EngineId>, Vec<EngineId>) = active
            .into_iter()
            .partition(|id| !id.meta().is_slow_start);
        fast.extend(slow);
        active = fast;
    }

    // Promote remembered winner on this network.
    if normalized.network_memory {
        if let Some(winner) = board.best_engine(network_key, &active, now_secs) {
            if let Some(pos) = active.iter().position(|&id| id == winner) {
                active.remove(pos);
                active.insert(0, winner);
            }
        }
    }

    active.extend(demoted);
    active
}

/// Selects non-conflicting raceable candidates for [`run_smart_race`].
pub struct SmartRacePlanner;

impl SmartRacePlanner {
    /// Pick up to [`SMART_RACE_MAX_CANDIDATES`] raceable engines, allowing at
    /// most one candidate per `core_group` so concurrent probes do not clash.
    pub fn select_candidates(planned: &[EngineId]) -> Vec<EngineId> {
        let mut used_groups = BTreeSet::new();
        let mut out = Vec::new();
        for &id in planned {
            let meta = id.meta();
            if !meta.smart_raceable {
                continue;
            }
            if used_groups.insert(meta.core_group) {
                out.push(id);
                if out.len() >= SMART_RACE_MAX_CANDIDATES {
                    break;
                }
            }
        }
        out
    }
}

/// Result returned by a single Smart Race engine probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub engine: EngineId,
    pub ok: bool,
    /// True if exit verification detected an Iranian IP (rejected as race winner).
    pub is_ir_exit: bool,
    pub latency_ms: u64,
    pub detail: Option<String>,
}

/// Run Smart Race across `candidates` with bounded concurrency.
///
/// The first probe returning `ok == true && !is_ir_exit` wins immediately and
/// aborts all remaining in-flight probe tasks.
pub async fn run_smart_race<F, Fut>(
    candidates: &[EngineId],
    concurrency: usize,
    probe: F,
) -> Option<ProbeOutcome>
where
    F: Fn(EngineId) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ProbeOutcome> + Send + 'static,
{
    if candidates.is_empty() {
        return None;
    }
    let permits = Arc::new(Semaphore::new(concurrency.clamp(1, SMART_RACE_CONCURRENCY)));
    let probe = Arc::new(probe);
    let mut set = JoinSet::new();

    for &engine in candidates.iter().take(SMART_RACE_MAX_CANDIDATES) {
        let permits = Arc::clone(&permits);
        let probe = Arc::clone(&probe);
        set.spawn(async move {
            let _permit = permits.acquire_owned().await.ok();
            probe(engine).await
        });
    }

    while let Some(joined) = set.join_next().await {
        if let Ok(outcome) = joined {
            if outcome.ok && !outcome.is_ir_exit {
                set.abort_all();
                return Some(outcome);
            }
        }
    }
    None
}

/// UI progress update emitted while stepping through Auto attempts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectStep {
    pub engine: EngineId,
    pub attempt_index: usize,
    pub total_attempts: usize,
    pub percent: u8,
    pub elapsed_secs: u64,
    pub detail: String,
}

impl ConnectStep {
    pub fn new(
        engine: EngineId,
        attempt_index: usize,
        total_attempts: usize,
        elapsed_secs: u64,
        detail: impl Into<String>,
    ) -> Self {
        let percent = if total_attempts == 0 {
            0
        } else {
            (((attempt_index.saturating_add(1)) * 100) / total_attempts).min(100) as u8
        };
        Self {
            engine,
            attempt_index,
            total_attempts,
            percent,
            elapsed_secs,
            detail: detail.into(),
        }
    }
}

/// Tracks mid-session health-check failures and excluded engines for failover.
#[derive(Debug, Clone)]
pub struct FailoverTracker {
    threshold: u32,
    consecutive_failures: u32,
    excluded: BTreeSet<EngineId>,
}

impl Default for FailoverTracker {
    fn default() -> Self {
        Self::new(3)
    }
}

impl FailoverTracker {
    pub fn new(threshold: u32) -> Self {
        Self {
            threshold: threshold.max(1),
            consecutive_failures: 0,
            excluded: BTreeSet::new(),
        }
    }

    /// Record a health probe outcome; returns `true` when failover should trigger.
    pub fn record_probe(&mut self, ok: bool) -> bool {
        if ok {
            self.consecutive_failures = 0;
            false
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            self.consecutive_failures >= self.threshold
        }
    }

    pub fn mark_failed(&mut self, engine: EngineId) {
        self.excluded.insert(engine);
        self.consecutive_failures = 0;
    }

    pub fn excluded(&self) -> &BTreeSet<EngineId> {
        &self.excluded
    }

    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.excluded.clear();
    }
}

/// Tracks periodic or failure-triggered exit rotation.
#[derive(Debug, Clone)]
pub struct ExitRotationTracker {
    interval_secs: u64,
    max_failures: u32,
    current_exit: Option<String>,
    last_switch_secs: u64,
    failures: u32,
}

impl ExitRotationTracker {
    pub fn new(interval: Duration, max_failures: u32) -> Self {
        Self {
            interval_secs: interval.as_secs().max(1),
            max_failures: max_failures.max(1),
            current_exit: None,
            last_switch_secs: 0,
            failures: 0,
        }
    }

    pub fn record_switch(&mut self, exit_id: impl Into<String>, now_secs: u64) {
        self.current_exit = Some(exit_id.into());
        self.last_switch_secs = now_secs;
        self.failures = 0;
    }

    pub fn record_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
    }

    pub fn should_rotate(&self, now_secs: u64) -> bool {
        self.failures >= self.max_failures
            || (self.current_exit.is_some()
                && now_secs.saturating_sub(self.last_switch_secs) >= self.interval_secs)
    }

    pub fn current_exit(&self) -> Option<&str> {
        self.current_exit.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn auto_settings_normalizes_all_thirty_concrete_engines() {
        let mut s = AutoSettings {
            order: vec![EngineId::Auto, EngineId::Opera, EngineId::Opera],
            included: BTreeSet::from([EngineId::Auto, EngineId::Opera]),
            ..Default::default()
        };
        s.normalize();
        assert_eq!(s.order.len(), 30);
        assert!(!s.order.contains(&EngineId::Auto));
        assert!(!s.included.contains(&EngineId::Auto));
        assert_eq!(s.order[0], EngineId::Opera);
    }

    #[test]
    fn network_board_enforces_ttl_demotion_and_cap() {
        let mut board = NetworkEngineBoard::new();
        let t0 = 1_000_000;
        board.record_ok("mci", EngineId::Warp, 120, t0);
        assert!(board.is_proven("mci", EngineId::Warp, t0));
        assert_eq!(
            board.best_engine("mci", &[EngineId::Opera, EngineId::Warp], t0),
            Some(EngineId::Warp)
        );

        // Two consecutive failures demote the engine.
        board.record_fail("mci", EngineId::Warp, t0 + 10);
        assert!(!board.is_demoted("mci", EngineId::Warp, t0 + 10));
        board.record_fail("mci", EngineId::Warp, t0 + 20);
        assert!(board.is_demoted("mci", EngineId::Warp, t0 + 20));
        assert_eq!(board.best_engine("mci", &[EngineId::Warp], t0 + 20), None);

        // 14-day TTL expiry.
        assert!(board
            .record("mci", EngineId::Warp, t0 + 20 + NETWORK_TTL_SECS + 1)
            .is_none());

        // Cap at MAX_NETWORKS (24).
        for i in 0..30 {
            board.record_ok(&format!("net-{i}"), EngineId::Opera, 50, t0 + i);
        }
        assert_eq!(board.network_count(), MAX_NETWORKS);

        // JSON round-trip.
        let json = board.to_json().unwrap();
        assert_eq!(NetworkEngineBoard::from_json(&json).unwrap(), board);
    }

    #[test]
    fn plan_attempts_respects_fast_start_proven_head_memory_and_demotion() {
        let t0 = 5_000;
        let mut settings = AutoSettings::default();
        settings.order = vec![EngineId::Tor, EngineId::Opera, EngineId::V2Multi];
        settings.included = BTreeSet::from([EngineId::Tor, EngineId::Opera, EngineId::V2Multi]);
        settings.learn_order = false;
        settings.normalize();

        let mut board = NetworkEngineBoard::new();
        // Unproven Tor (slow-start) moves behind fast-start Opera & V2Multi.
        let plan = plan_attempts(&settings, &board, "wifi", |_| true, &BTreeSet::new(), t0);
        assert_eq!(plan, vec![EngineId::Opera, EngineId::V2Multi, EngineId::Tor]);

        // Proven Tor stays at head.
        board.record_ok("wifi", EngineId::Tor, 300, t0);
        let plan = plan_attempts(&settings, &board, "wifi", |_| true, &BTreeSet::new(), t0 + 1);
        assert_eq!(plan[0], EngineId::Tor);

        // Demoted V2Multi moves to tail.
        board.record_fail("wifi", EngineId::V2Multi, t0 + 2);
        board.record_fail("wifi", EngineId::V2Multi, t0 + 3);
        let plan = plan_attempts(&settings, &board, "wifi", |_| true, &BTreeSet::new(), t0 + 4);
        assert_eq!(plan.last(), Some(&EngineId::V2Multi));
    }

    #[test]
    fn smart_auto_order_penalizes_latency_and_requires_min_attempts() {
        assert_eq!(SmartAutoOrder::score(2, 0, Some(50)), None);
        let fast = SmartAutoOrder::score(3, 0, Some(100)).unwrap();
        let slow = SmartAutoOrder::score(3, 0, Some(4000)).unwrap();
        assert!((slow - 0.75).abs() < 1e-6);
        assert!(fast > slow);
    }

    #[test]
    fn smart_race_planner_enforces_core_group_mutual_exclusion() {
        let candidates = SmartRacePlanner::select_candidates(&[
            EngineId::V2Multi,     // core "v2"
            EngineId::Zray,        // core "zray"
            EngineId::Cloudflare,  // core "zray" (excluded duplicate group!)
            EngineId::Tor,         // not smart_raceable
            EngineId::MasqueEdge,  // core "masque"
            EngineId::Warp,        // core "warp"
            EngineId::Opera,       // core "opera"
            EngineId::Direct,      // core "direct"
            EngineId::Sstp,        // over MAX=6
        ]);
        assert_eq!(candidates.len(), 6);
        assert!(!candidates.contains(&EngineId::Cloudflare));
        assert!(!candidates.contains(&EngineId::Tor));
        let groups: BTreeSet<&str> = candidates.iter().map(|id| id.meta().core_group).collect();
        assert_eq!(groups.len(), candidates.len());
    }

    #[tokio::test]
    async fn smart_race_cancels_losers_and_skips_ir_exit() {
        let dropped = Arc::new(AtomicUsize::new(0));
        let dropped_clone = Arc::clone(&dropped);

        struct DropGuard(Arc<AtomicUsize>);
        impl Drop for DropGuard {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let winner = run_smart_race(
            &[EngineId::Direct, EngineId::Opera, EngineId::Warp],
            3,
            move |engine| {
                let d = Arc::clone(&dropped_clone);
                async move {
                    let _guard = DropGuard(d);
                    match engine {
                        EngineId::Direct => ProbeOutcome {
                            engine,
                            ok: true,
                            is_ir_exit: true, // rejected!
                            latency_ms: 5,
                            detail: Some("ir exit".into()),
                        },
                        EngineId::Opera => {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            ProbeOutcome {
                                engine,
                                ok: true,
                                is_ir_exit: false,
                                latency_ms: 20,
                                detail: None,
                            }
                        }
                        _ => {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            ProbeOutcome {
                                engine,
                                ok: true,
                                is_ir_exit: false,
                                latency_ms: 5000,
                                detail: None,
                            }
                        }
                    }
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(winner.engine, EngineId::Opera);
        // Yield once so aborted Warp task drops its guard.
        tokio::task::yield_now().await;
        assert!(dropped.load(Ordering::SeqCst) >= 2);
    }

    #[test]
    fn failover_and_exit_rotation_trackers_work() {
        let mut fo = FailoverTracker::new(3);
        assert!(!fo.record_probe(false));
        assert!(!fo.record_probe(false));
        assert!(fo.record_probe(false));
        fo.mark_failed(EngineId::Warp);
        assert!(fo.excluded().contains(&EngineId::Warp));

        let mut rot = ExitRotationTracker::new(Duration::from_secs(600), 2);
        rot.record_switch("de-1", 100);
        assert!(!rot.should_rotate(200));
        assert!(rot.should_rotate(700));
        rot.record_failure();
        assert!(!rot.should_rotate(150));
        rot.record_failure();
        assert!(rot.should_rotate(150));
    }
}

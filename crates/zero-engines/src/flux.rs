//! Clean-room Flux route racer and per-network route memory.
//!
//! Races up to `race_size` candidates concurrently, caps unproven routes to a
//! **40s** timeout, and ranks proven healthy routes ahead of unproven ones.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::catalog::EngineId;

/// Timeout cap applied to unproven Flux routes (40 seconds).
pub const FLUX_UNPROVEN_TIMEOUT: Duration = Duration::from_secs(40);

/// Default number of routes raced simultaneously.
pub const FLUX_DEFAULT_RACE_SIZE: usize = 3;

/// One candidate route handed to Flux.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FluxCandidate {
    pub id: String,
    pub engine: EngineId,
    pub proven: bool,
    pub normal_timeout: Duration,
}

/// Stored per-route outcome on a network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxRouteStats {
    pub ok: u32,
    pub fail: u32,
    pub last_latency_ms: Option<u64>,
    pub last_seen_secs: u64,
}

/// JSON-serializable per-network route memory for Flux.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxMemory {
    #[serde(default)]
    networks: BTreeMap<String, BTreeMap<String, FluxRouteStats>>,
}

impl FluxMemory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_ok(&mut self, network_key: &str, route_id: &str, latency_ms: u64, now_secs: u64) {
        let stats = self
            .networks
            .entry(network_key.to_string())
            .or_default()
            .entry(route_id.to_string())
            .or_default();
        stats.ok = stats.ok.saturating_add(1);
        stats.last_latency_ms = Some(latency_ms);
        stats.last_seen_secs = now_secs;
    }

    pub fn record_fail(&mut self, network_key: &str, route_id: &str, now_secs: u64) {
        let stats = self
            .networks
            .entry(network_key.to_string())
            .or_default()
            .entry(route_id.to_string())
            .or_default();
        stats.fail = stats.fail.saturating_add(1);
        stats.last_seen_secs = now_secs;
    }

    pub fn is_proven(&self, network_key: &str, route_id: &str) -> bool {
        self.networks
            .get(network_key)
            .and_then(|m| m.get(route_id))
            .is_some_and(|s| s.ok > 0)
    }

    /// Return the effective dial timeout for `candidate` on `network_key`.
    /// Unproven routes are shortened to [`FLUX_UNPROVEN_TIMEOUT`] (40s).
    pub fn timeout_for(&self, network_key: &str, candidate: &FluxCandidate) -> Duration {
        let proven = candidate.proven || self.is_proven(network_key, &candidate.id);
        if proven {
            candidate.normal_timeout
        } else {
            candidate.normal_timeout.min(FLUX_UNPROVEN_TIMEOUT)
        }
    }

    /// Rank candidates: proven healthy lowest-latency first, then unproven,
    /// then routes with only failures.
    pub fn rank_candidates(
        &self,
        network_key: &str,
        candidates: &[FluxCandidate],
    ) -> Vec<FluxCandidate> {
        let mut ranked: Vec<(u8, u64, usize, FluxCandidate)> = candidates
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                let stats = self.networks.get(network_key).and_then(|m| m.get(&c.id));
                let (tier, latency) = match stats {
                    Some(s) if s.ok > 0 => (0, s.last_latency_ms.unwrap_or(u64::MAX)),
                    Some(s) if s.fail > 0 => (2, u64::MAX),
                    _ if c.proven => (0, u64::MAX - 1),
                    _ => (1, u64::MAX),
                };
                (tier, latency, idx, c.clone())
            })
            .collect();
        ranked.sort_by_key(|(tier, latency, idx, _)| (*tier, *latency, *idx));
        ranked.into_iter().map(|(_, _, _, c)| c).collect()
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

/// Outcome of a Flux route probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FluxProbeResult {
    pub id: String,
    pub engine: EngineId,
    pub ok: bool,
    pub latency_ms: u64,
}

/// Race up to `race_size` candidates concurrently using each route's resolved
/// timeout. The first healthy route wins immediately and cancels the rest.
pub async fn run_flux_race<F, Fut>(
    network_key: &str,
    memory: &FluxMemory,
    candidates: &[FluxCandidate],
    race_size: usize,
    probe: F,
) -> Option<FluxProbeResult>
where
    F: Fn(FluxCandidate) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = FluxProbeResult> + Send + 'static,
{
    let ordered = memory.rank_candidates(network_key, candidates);
    let batch: Vec<(FluxCandidate, Duration)> = ordered
        .into_iter()
        .take(race_size.max(1))
        .map(|c| {
            let wait = memory.timeout_for(network_key, &c);
            (c, wait)
        })
        .collect();
    if batch.is_empty() {
        return None;
    }

    let probe = Arc::new(probe);
    let mut set = JoinSet::new();
    for (candidate, wait) in batch {
        let probe = Arc::clone(&probe);
        set.spawn(async move {
            tokio::time::timeout(wait, probe(candidate)).await.ok()
        });
    }

    while let Some(joined) = set.join_next().await {
        if let Ok(Some(result)) = joined {
            if result.ok {
                set.abort_all();
                return Some(result);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flux_memory_shortens_unproven_timeouts_and_ranks_proven_first() {
        let mut mem = FluxMemory::new();
        let c1 = FluxCandidate {
            id: "r1".into(),
            engine: EngineId::Zray,
            proven: false,
            normal_timeout: Duration::from_secs(90),
        };
        let c2 = FluxCandidate {
            id: "r2".into(),
            engine: EngineId::V2Multi,
            proven: false,
            normal_timeout: Duration::from_secs(90),
        };
        let c3 = FluxCandidate {
            id: "r3".into(),
            engine: EngineId::Cloudflare,
            proven: false,
            normal_timeout: Duration::from_secs(90),
        };

        assert_eq!(mem.timeout_for("mci", &c1), FLUX_UNPROVEN_TIMEOUT);
        mem.record_fail("mci", "r1", 10);
        mem.record_ok("mci", "r3", 80, 20);
        assert_eq!(mem.timeout_for("mci", &c3), Duration::from_secs(90));

        let ranked = mem.rank_candidates("mci", &[c1, c2, c3]);
        assert_eq!(ranked[0].id, "r3");
        assert_eq!(ranked[1].id, "r2");
        assert_eq!(ranked[2].id, "r1");

        let json = mem.to_json().unwrap();
        assert_eq!(FluxMemory::from_json(&json).unwrap(), mem);
    }

    #[tokio::test]
    async fn flux_race_picks_fastest_winner() {
        let mem = FluxMemory::new();
        let candidates = vec![
            FluxCandidate {
                id: "slow".into(),
                engine: EngineId::Zray,
                proven: false,
                normal_timeout: Duration::from_secs(10),
            },
            FluxCandidate {
                id: "fast".into(),
                engine: EngineId::V2Multi,
                proven: false,
                normal_timeout: Duration::from_secs(10),
            },
        ];
        let winner = run_flux_race("wifi", &mem, &candidates, 2, |c| async move {
            if c.id == "slow" {
                tokio::time::sleep(Duration::from_millis(80)).await;
            } else {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            FluxProbeResult {
                id: c.id,
                engine: c.engine,
                ok: true,
                latency_ms: 5,
            }
        })
        .await
        .unwrap();
        assert_eq!(winner.id, "fast");
    }
}

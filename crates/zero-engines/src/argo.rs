//! Clean-room Argo conditional-fragment optimizer.
//!
//! Enables TLS ClientHello fragmentation on a network only when plain TLS
//! fails or fragmentation is at least **15%** faster. Decisions are cached
//! per network key for **12 hours**.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Fragmentation must be at least 15% faster than plain to win when both pass.
pub const ARGO_FRAGMENT_SPEEDUP_THRESHOLD: f64 = 0.15;

/// Cache TTL per network key (12 hours).
pub const ARGO_TTL_SECS: u64 = 12 * 60 * 60;

/// Selected TLS handshake mode for a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgoMode {
    Plain,
    Fragment,
}

/// Measured decision for one network key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoDecision {
    pub mode: ArgoMode,
    pub plain_ms: Option<u64>,
    pub fragment_ms: Option<u64>,
    pub reason: String,
    pub decided_at_secs: u64,
}

/// Decide between plain TLS and fragmented TLS using the 15% speedup rule.
pub fn decide_argo(plain_ms: Option<u64>, fragment_ms: Option<u64>, now_secs: u64) -> ArgoDecision {
    let (mode, reason) = match (plain_ms, fragment_ms) {
        (None, Some(_)) => (ArgoMode::Fragment, "plain failed; fragment succeeded"),
        (Some(_), None) => (ArgoMode::Plain, "fragment failed; plain succeeded"),
        (Some(plain), Some(frag)) => {
            if plain > 0 && (frag as u128) * 100 <= (plain as u128) * 85 {
                (ArgoMode::Fragment, "fragment is at least 15% faster than plain")
            } else {
                (ArgoMode::Plain, "plain succeeded and fragment gain < 15%")
            }
        }
        (None, None) => (ArgoMode::Plain, "both plain and fragment failed"),
    };
    ArgoDecision {
        mode,
        plain_ms,
        fragment_ms,
        reason: reason.to_string(),
        decided_at_secs: now_secs,
    }
}

/// JSON-serializable 12-hour TTL cache keyed by carrier/SSID `network_key`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoCache {
    #[serde(default)]
    entries: BTreeMap<String, ArgoDecision>,
}

impl ArgoCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, network_key: &str, now_secs: u64) -> Option<&ArgoDecision> {
        let decision = self.entries.get(network_key)?;
        (now_secs.saturating_sub(decision.decided_at_secs) <= ARGO_TTL_SECS).then_some(decision)
    }

    pub fn insert(&mut self, network_key: impl Into<String>, decision: ArgoDecision, now_secs: u64) {
        self.prune_expired(now_secs);
        self.entries.insert(network_key.into(), decision);
    }

    pub fn prune_expired(&mut self, now_secs: u64) {
        self.entries
            .retain(|_, d| now_secs.saturating_sub(d.decided_at_secs) <= ARGO_TTL_SECS);
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argo_enables_fragment_only_on_plain_fail_or_15pct_speedup() {
        assert_eq!(decide_argo(None, Some(200), 100).mode, ArgoMode::Fragment);
        assert_eq!(decide_argo(Some(200), None, 100).mode, ArgoMode::Plain);
        assert_eq!(decide_argo(Some(100), Some(86), 100).mode, ArgoMode::Plain); // 14% faster
        assert_eq!(decide_argo(Some(100), Some(85), 100).mode, ArgoMode::Fragment); // exact 15%
        assert_eq!(decide_argo(Some(200), Some(120), 100).mode, ArgoMode::Fragment); // 40% faster
        assert_eq!(decide_argo(None, None, 100).mode, ArgoMode::Plain);
    }

    #[test]
    fn argo_cache_expires_after_12_hours_and_round_trips_json() {
        let mut cache = ArgoCache::new();
        let dec = decide_argo(Some(200), Some(100), 1_000);
        cache.insert("irancell", dec, 1_000);

        assert!(cache.get("irancell", 1_000 + ARGO_TTL_SECS).is_some());
        assert!(cache.get("irancell", 1_000 + ARGO_TTL_SECS + 1).is_none());

        let json = cache.to_json().unwrap();
        let restored = ArgoCache::from_json(&json).unwrap();
        assert_eq!(restored, cache);
    }
}

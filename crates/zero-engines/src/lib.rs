//! `zero-engines` — canonical ZeroNet engine catalog, Auto orchestrator,
//! Argo conditional-fragment optimizer, and Flux route racer.

pub mod argo;
pub mod auto;
pub mod catalog;
pub mod config;
pub mod flux;

pub use argo::{
    decide_argo, ArgoCache, ArgoDecision, ArgoMode, ARGO_FRAGMENT_SPEEDUP_THRESHOLD, ARGO_TTL_SECS,
};
pub use auto::{
    plan_attempts, run_smart_race, AutoSettings, ConnectStep, EngineRecord, ExitRotationTracker,
    FailoverTracker, NetworkEngineBoard, ProbeOutcome, SmartAutoOrder, SmartRacePlanner,
    FAIL_STREAK_DEMOTE, MAX_LATENCY_PENALTY, MAX_NETWORKS, NETWORK_TTL_SECS,
    SMART_ORDER_MIN_ATTEMPTS, SMART_RACE_CONCURRENCY, SMART_RACE_MAX_CANDIDATES,
};
pub use catalog::{
    catalog_json, catalog_snapshot, resolve_effective_engine, CatalogEntry, CatalogSnapshot,
    ChainOptions, EngineCategory, EngineId, EngineMeta, SmartTool, SmartToolDescriptor,
    SmartToolEntry, SupportTier,
};
pub use config::{
    build_status_snapshot_json, EngineBundleConfig, EngineConnectionState, EngineRuntimeStatus,
};
pub use flux::{
    run_flux_race, FluxCandidate, FluxMemory, FluxProbeResult, FluxRouteStats,
    FLUX_DEFAULT_RACE_SIZE, FLUX_UNPROVEN_TIMEOUT,
};

// Convenience re-exports for clients importing `zero-engines` directly.
pub use zero_config::firewall;
pub use zero_dns::gamedns;

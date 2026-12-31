//! Re-export and convenience helpers for the canonical 30-engine catalog.

pub use zero_engines::*;

/// All 25 visible manual engine rows (excluding `Auto` and the 5 folded IDs).
pub fn visible_manual_engines() -> Vec<EngineMeta> {
    EngineId::CONCRETE
        .into_iter()
        .map(EngineId::meta)
        .filter(|meta| meta.folded_under.is_none())
        .collect()
}

/// Default validated bundle configuration covering all 30 concrete engines.
pub fn default_bundle_config() -> EngineBundleConfig {
    EngineBundleConfig::default()
}

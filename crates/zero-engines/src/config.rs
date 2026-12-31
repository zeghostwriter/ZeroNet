//! Unified, JSON-serializable, validated per-engine configuration and runtime
//! status snapshot contract shared across desktop, mobile, and FFI boundaries.
//!
//! Every struct uses `#[serde(default)]` so older or partial JSON payloads
//! deserialize cleanly without breaking forward/backward compatibility.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zero_config::firewall::{
    is_valid_hostname, normalize_resolver, normalize_sni, ManualFirewallConfig,
};
use zero_config::share_link::parse_uuid;
use zero_config::singbox_import::parse_singbox_json;
use zero_dns::gamedns::DEFAULT_GAME_DNS_PORT;

use crate::auto::AutoSettings;
use crate::catalog::{ChainOptions, EngineId, SupportTier};

const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";
const DEFAULT_LAN_SHARE_PORT: u16 = 10810;

/// Unified user configuration covering all 30 concrete engines plus global
/// routing, DNS, kill-switch, and LAN-sharing toggles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineBundleConfig {
    pub auto: AutoSettings,
    pub chains: ChainOptions,
    pub firewall: ManualFirewallConfig,
    pub selected_engine: EngineId,

    // Direct DPI
    pub direct_preset: String,
    pub direct_tcp_fragment: bool,
    pub direct_udp_noise: bool,
    pub direct_block_quic: bool,

    // Outline
    pub outline_prefix: String,
    pub outline_keys: Vec<String>,

    // Opera Proxy
    pub opera_region: String,
    pub opera_fake_sni: String,
    pub opera_bootstrap_dns: String,

    // Fluxcore / OpenRung / SSTP / OpenVPN
    pub fluxcore_transport: String,
    pub openrung_relay: String,
    pub sstp_servers: Vec<String>,
    pub openvpn_profiles: Vec<String>,

    // AmneziaWG / WireGuard
    pub amnezia_configs: Vec<String>,
    pub amnezia_plain_wg_junk: bool,
    pub wireguard_configs: Vec<String>,

    // V2 Multi
    pub v2_fragment: String,
    pub v2_mux: String,
    pub v2_mux_pad: bool,
    pub v2_noise: bool,
    pub v2_dns: String,
    pub v2_test_url: String,

    // Hysteria2 / TUIC / Juicity
    pub quic_privacy_accepted: bool,
    pub quic_links: Vec<String>,

    // DNS Tunnel (MasterDns / DNSTT)
    pub dnstt_domain: String,
    pub dnstt_pubkey_hex: String,
    pub dnstt_resolver: String,

    // Tor / Snowflake
    pub snowflake_bridges: Vec<String>,
    pub tor_bridges: Vec<String>,
    pub tor_exit_country: String,
    pub tor_fragment_mode: String,

    // WARP / Psiphon / Cloudflare / MASQUE Edge
    pub warp_outer_transport: String,
    pub warp_link_recipe: String,
    pub psiphon_region: String,
    pub psiphon_pool_size: u8,
    pub cloudflare_mode: String,
    pub cloudflare_worker_host: String,
    pub cloudflare_uuid: String,
    pub cloudflare_ws_path: String,
    pub cloudflare_clean_ips: Vec<String>,
    pub masque_anti_filter: String,

    // Stealth & Config Engines
    pub naive_url: String,
    pub shadowtls_config: String,
    pub mtproto_links: Vec<String>,
    pub lantern_outbounds_json: Vec<String>,
    pub unbounded_freddie_url: String,
    pub unbounded_egress_url: String,

    // Bridge Adapters
    pub geph_secret_or_user: String,
    pub geph_exit_country: String,
    pub urnetwork_auth: String,
    pub urnetwork_exit_country: String,

    // Game DNS & Global Network Controls
    pub game_dns_port: u16,
    pub game_dns_user_resolvers: Vec<String>,
    pub upstream_proxy: String,
    pub iran_direct: bool,
    pub block_webrtc: bool,
    pub kill_switch: bool,
    pub lan_share: bool,
    pub lan_share_port: u16,
}

impl Default for EngineBundleConfig {
    fn default() -> Self {
        Self {
            auto: AutoSettings::default(),
            chains: ChainOptions::default(),
            firewall: ManualFirewallConfig::new(),
            selected_engine: EngineId::Auto,
            direct_preset: "auto".into(),
            direct_tcp_fragment: true,
            direct_udp_noise: false,
            direct_block_quic: false,
            outline_prefix: "none".into(),
            outline_keys: Vec::new(),
            opera_region: "EU".into(),
            opera_fake_sni: String::new(),
            opera_bootstrap_dns: String::new(),
            fluxcore_transport: "auto".into(),
            openrung_relay: String::new(),
            sstp_servers: Vec::new(),
            openvpn_profiles: Vec::new(),
            amnezia_configs: Vec::new(),
            amnezia_plain_wg_junk: false,
            wireguard_configs: Vec::new(),
            v2_fragment: "off".into(),
            v2_mux: "off".into(),
            v2_mux_pad: false,
            v2_noise: false,
            v2_dns: String::new(),
            v2_test_url: DEFAULT_TEST_URL.into(),
            quic_privacy_accepted: false,
            quic_links: Vec::new(),
            dnstt_domain: String::new(),
            dnstt_pubkey_hex: String::new(),
            dnstt_resolver: String::new(),
            snowflake_bridges: Vec::new(),
            tor_bridges: Vec::new(),
            tor_exit_country: String::new(),
            tor_fragment_mode: "auto".into(),
            warp_outer_transport: "auto".into(),
            warp_link_recipe: String::new(),
            psiphon_region: String::new(),
            psiphon_pool_size: 1,
            cloudflare_mode: "vless".into(),
            cloudflare_worker_host: String::new(),
            cloudflare_uuid: String::new(),
            cloudflare_ws_path: "/".into(),
            cloudflare_clean_ips: Vec::new(),
            masque_anti_filter: "auto".into(),
            naive_url: String::new(),
            shadowtls_config: String::new(),
            mtproto_links: Vec::new(),
            lantern_outbounds_json: Vec::new(),
            unbounded_freddie_url: String::new(),
            unbounded_egress_url: String::new(),
            geph_secret_or_user: String::new(),
            geph_exit_country: String::new(),
            urnetwork_auth: String::new(),
            urnetwork_exit_country: String::new(),
            game_dns_port: DEFAULT_GAME_DNS_PORT,
            game_dns_user_resolvers: Vec::new(),
            upstream_proxy: String::new(),
            iran_direct: true,
            block_webrtc: true,
            kill_switch: false,
            lan_share: false,
            lan_share_port: DEFAULT_LAN_SHARE_PORT,
        }
    }
}

impl EngineBundleConfig {
    /// Validate global settings (Game DNS port, LAN share port, firewall map).
    pub fn validate_global(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.game_dns_port == 0 {
            errors.push("game_dns_port must be in 1..=65535".into());
        }
        if self.lan_share && self.lan_share_port == 0 {
            errors.push("lan_share_port must be in 1..=65535 when lan_share is enabled".into());
        }
        if let Err(err) = self.firewall.validate() {
            errors.push(format!("firewall: {err}"));
        }
        errors
    }

    /// Return honest, actionable validation errors for a single engine.
    /// An empty vector means the engine's configuration is valid and ready.
    pub fn validate_engine_config(&self, id: EngineId) -> Vec<String> {
        let mut errors = Vec::new();

        // Validate engine-specific manual firewall overrides when mapped.
        if id.is_auto() {
            if let Err(err) = self.firewall.validate() {
                errors.push(format!("firewall: {err}"));
            }
            if self.game_dns_port == 0 {
                errors.push("game_dns_port must be in 1..=65535".into());
            }
            return errors;
        }
        if let Some(fw) = id.meta().firewall_engine {
            if let Some(carriers) = self.firewall.entries.get(&fw) {
                for ov in carriers.values() {
                    if !ov.is_empty() {
                        if let Err(err) = ov.validate_for(fw) {
                            errors.push(format!("firewall ({}): {err}", fw.id()));
                        }
                    }
                }
            }
        }

        let has_non_empty = |list: &[String]| list.iter().any(|s| !s.trim().is_empty());

        match id {
            EngineId::Direct
            | EngineId::DirectTor
            | EngineId::DirectPsiphon
            | EngineId::DirectUrnetwork => {
                if !is_valid_direct_preset(&self.direct_preset) {
                    errors.push(format!(
                        "direct_preset must be \"auto\" or \"s01\"..=\"s12\", got {:?}",
                        self.direct_preset
                    ));
                }
                if id == EngineId::DirectUrnetwork && self.urnetwork_auth.trim().is_empty() {
                    errors.push("urnetwork_auth is required for Direct → URnetwork".into());
                }
            }
            EngineId::Zray => {
                errors.push(
                    "zray requires an imported proxy outbound or share link override".into(),
                );
            }
            EngineId::Outline => {
                if !matches!(
                    self.outline_prefix.trim().to_ascii_lowercase().as_str(),
                    "none" | "tls_hello" | "post" | "get" | "ssh"
                ) {
                    errors.push(format!(
                        "outline_prefix must be one of none/tls_hello/post/get/ssh, got {:?}",
                        self.outline_prefix
                    ));
                }
                if !has_non_empty(&self.outline_keys) {
                    errors.push(
                        "outline_keys requires at least one ss:// or ssconf:// access key".into(),
                    );
                }
            }
            EngineId::Opera => {
                if !matches!(
                    self.opera_region.trim().to_ascii_uppercase().as_str(),
                    "EU" | "AS" | "AM"
                ) {
                    errors.push(format!(
                        "opera_region must be EU, AS, or AM, got {:?}",
                        self.opera_region
                    ));
                }
                if !self.opera_fake_sni.trim().is_empty() {
                    if let Err(err) = normalize_sni(&self.opera_fake_sni) {
                        errors.push(format!("opera_fake_sni: {err}"));
                    }
                }
            }
            EngineId::Fluxcore => {
                if !matches!(
                    self.fluxcore_transport.trim().to_ascii_lowercase().as_str(),
                    "auto" | "wg" | "awg" | "wg_tls"
                ) {
                    errors.push(format!(
                        "fluxcore_transport must be auto/wg/awg/wg_tls, got {:?}",
                        self.fluxcore_transport
                    ));
                }
            }
            EngineId::V2Multi => {
                if !matches!(
                    self.v2_fragment.trim().to_ascii_lowercase().as_str(),
                    "off" | "tcp" | "record" | "both"
                ) {
                    errors.push(format!(
                        "v2_fragment must be off/tcp/record/both, got {:?}",
                        self.v2_fragment
                    ));
                }
                if !matches!(
                    self.v2_mux.trim().to_ascii_lowercase().as_str(),
                    "off" | "smux" | "yamux" | "h2mux"
                ) {
                    errors.push(format!(
                        "v2_mux must be off/smux/yamux/h2mux, got {:?}",
                        self.v2_mux
                    ));
                }
            }
            EngineId::Quic => {
                if !has_non_empty(&self.quic_links) {
                    errors.push("quic_links requires at least one Hysteria2/TUIC/Juicity link".into());
                }
                if !self.quic_privacy_accepted {
                    errors.push(
                        "quic_privacy_accepted must be true before connecting with QUIC links"
                            .into(),
                    );
                }
            }
            EngineId::Dnstt => {
                let domain = self.dnstt_domain.trim().to_ascii_lowercase();
                if !is_valid_hostname(&domain) {
                    errors.push("dnstt_domain must be a valid hostname (e.g. t.example.com)".into());
                }
                let pk = self.dnstt_pubkey_hex.trim();
                if pk.len() != 64 || !pk.bytes().all(|b| b.is_ascii_hexdigit()) {
                    errors.push("dnstt_pubkey_hex must be exactly 64 hexadecimal characters".into());
                }
                if !self.dnstt_resolver.trim().is_empty() {
                    if let Err(err) = normalize_resolver(&self.dnstt_resolver) {
                        errors.push(format!("dnstt_resolver: {err}"));
                    }
                }
            }
            EngineId::Wireguard => {
                if !has_non_empty(&self.wireguard_configs) {
                    errors.push("wireguard_configs requires at least one .conf profile".into());
                }
            }
            EngineId::Amnezia => {
                if !has_non_empty(&self.amnezia_configs) {
                    errors.push("amnezia_configs requires at least one AmneziaWG profile".into());
                }
            }
            EngineId::Lantern => {
                if !has_non_empty(&self.lantern_outbounds_json) {
                    errors.push(
                        "lantern_outbounds_json requires at least one sing-box/Lantern outbound JSON"
                            .into(),
                    );
                } else {
                    for (idx, raw) in self.lantern_outbounds_json.iter().enumerate() {
                        if raw.trim().is_empty() {
                            continue;
                        }
                        match parse_singbox_json(raw) {
                            Ok(parsed) if !parsed.errors.is_empty() => {
                                errors.push(format!(
                                    "lantern_outbounds_json[{idx}]: {}",
                                    parsed.errors[0].message
                                ));
                            }
                            Ok(parsed) if parsed.outbounds.is_empty() => {
                                errors.push(format!(
                                    "lantern_outbounds_json[{idx}]: no usable outbound found"
                                ));
                            }
                            Ok(_) => {}
                            Err(err) => {
                                errors.push(format!("lantern_outbounds_json[{idx}]: {err}"));
                            }
                        }
                    }
                }
            }
            EngineId::Unbounded => {
                if self.unbounded_freddie_url.trim().is_empty() {
                    errors.push("unbounded_freddie_url is required for Unbounded".into());
                }
                if self.unbounded_egress_url.trim().is_empty() {
                    errors.push("unbounded_egress_url is required for Unbounded".into());
                }
            }
            EngineId::Geph => {
                if self.geph_secret_or_user.trim().is_empty() {
                    errors.push("geph_secret_or_user is required for Geph".into());
                }
            }
            EngineId::Urnetwork => {
                if self.urnetwork_auth.trim().is_empty() {
                    errors.push("urnetwork_auth is required for URnetwork".into());
                }
            }
            EngineId::Warp | EngineId::WarpPsiphon => {
                if !matches!(
                    self.warp_outer_transport.trim().to_ascii_lowercase().as_str(),
                    "auto" | "masque" | "gool" | "wireguard"
                ) {
                    errors.push(format!(
                        "warp_outer_transport must be auto/masque/gool/wireguard, got {:?}",
                        self.warp_outer_transport
                    ));
                }
                if self.warp_link_recipe.trim().is_empty() {
                    errors.push(
                        "warp_link_recipe requires a registered warp:// account link".into(),
                    );
                }
                if id == EngineId::WarpPsiphon && !(1..=32).contains(&self.psiphon_pool_size) {
                    errors.push("psiphon_pool_size must be in 1..=32".into());
                }
            }
            EngineId::Psiphon => {
                if !(1..=32).contains(&self.psiphon_pool_size) {
                    errors.push("psiphon_pool_size must be in 1..=32".into());
                }
            }
            EngineId::Cloudflare => {
                match self.cloudflare_mode.trim().to_ascii_lowercase().as_str() {
                    "warp" => {}
                    "vless" => {
                        if !self.cloudflare_worker_host.trim().is_empty()
                            && !self.cloudflare_uuid.trim().is_empty()
                            && parse_uuid(&self.cloudflare_uuid).is_err()
                        {
                            errors.push("cloudflare_uuid is not a valid UUID".into());
                        }
                    }
                    other => {
                        errors.push(format!(
                            "cloudflare_mode must be vless or warp, got {other:?}"
                        ));
                    }
                }
            }
            EngineId::MasqueEdge => {
                if !matches!(
                    self.masque_anti_filter.trim().to_ascii_lowercase().as_str(),
                    "auto" | "plain" | "fragment" | "record_fragment" | "clean_ip"
                ) {
                    errors.push(format!(
                        "masque_anti_filter must be auto/plain/fragment/record_fragment/clean_ip, got {:?}",
                        self.masque_anti_filter
                    ));
                }
                if self.warp_link_recipe.trim().is_empty() {
                    errors.push(
                        "masque_edge requires a registered warp:// MASQUE account link".into(),
                    );
                }
            }
            EngineId::Naive => {
                let u = self.naive_url.trim().to_ascii_lowercase();
                if u.is_empty() {
                    errors.push("naive_url requires a naive+https:// or https:// URL".into());
                } else if !u.starts_with("naive+") && !u.starts_with("https://") {
                    errors.push("naive_url must start with naive+https:// or https://".into());
                }
            }
            EngineId::Shadowtls => {
                if self.shadowtls_config.trim().is_empty() {
                    errors.push("shadowtls_config requires a shadowtls:// link".into());
                }
            }
            EngineId::Mtproto => {
                if !has_non_empty(&self.mtproto_links) {
                    errors.push(
                        "mtproto_links requires at least one tg://proxy or mtproto:// link".into(),
                    );
                }
            }
            EngineId::Sstp => {
                if !has_non_empty(&self.sstp_servers) {
                    errors.push("sstp_servers requires at least one host:port server".into());
                }
            }
            EngineId::Openvpn => {
                if !has_non_empty(&self.openvpn_profiles) {
                    errors.push("openvpn_profiles requires at least one .ovpn profile".into());
                }
            }
            EngineId::Tor | EngineId::Snowflake | EngineId::Openrung | EngineId::Auto => {}
        }

        errors
    }

    /// Pre-flight readiness check suitable for passing directly into
    /// [`crate::auto::plan_attempts`].
    pub fn is_engine_configured(&self, id: EngineId) -> bool {
        if id.is_auto() {
            return EngineId::CONCRETE
                .into_iter()
                .any(|concrete| self.is_engine_configured(concrete));
        }
        self.validate_engine_config(id).is_empty()
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize from full or partial JSON and normalize `auto` engine ordering.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        let mut cfg: Self = serde_json::from_str(json)?;
        cfg.auto.normalize();
        Ok(cfg)
    }
}

fn is_valid_direct_preset(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    if lower == "auto" {
        return true;
    }
    if let Some(rest) = lower.strip_prefix('s') {
        if rest.len() == 2 && rest.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = rest.parse::<u8>() {
                return (1..=12).contains(&n);
            }
        }
    }
    false
}

/// Live connection state of a single engine for UI / FFI status snapshots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineConnectionState {
    #[default]
    Idle,
    Connecting,
    Connected,
    Failed,
    Unavailable,
}

/// Per-engine runtime status entry returned over FFI / IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineRuntimeStatus {
    pub id: EngineId,
    pub state: EngineConnectionState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_ping_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<String>,
    pub support_tier: SupportTier,
    pub configured: bool,
}

impl EngineRuntimeStatus {
    pub fn idle(id: EngineId, configured: bool) -> Self {
        Self {
            id,
            state: if configured {
                EngineConnectionState::Idle
            } else {
                EngineConnectionState::Unavailable
            },
            last_ping_ms: None,
            last_error: None,
            exit_country: None,
            support_tier: id.meta().support_tier,
            configured,
        }
    }
}

/// Build a complete JSON status snapshot across all 30 concrete engines,
/// overlaying any supplied live `statuses` while filling `configured` and
/// `support_tier` deterministically from `config` and the canonical catalog.
pub fn build_status_snapshot_json(
    config: &EngineBundleConfig,
    statuses: &[EngineRuntimeStatus],
) -> String {
    let by_id: BTreeMap<EngineId, &EngineRuntimeStatus> =
        statuses.iter().map(|s| (s.id, s)).collect();
    let entries: Vec<EngineRuntimeStatus> = EngineId::CONCRETE
        .into_iter()
        .map(|id| {
            let configured = config.is_engine_configured(id);
            if let Some(live) = by_id.get(&id) {
                EngineRuntimeStatus {
                    id,
                    state: live.state,
                    last_ping_ms: live.last_ping_ms,
                    last_error: live.last_error.clone(),
                    exit_country: live.exit_country.clone(),
                    support_tier: id.meta().support_tier,
                    configured,
                }
            } else {
                EngineRuntimeStatus::idle(id, configured)
            }
        })
        .collect();
    serde_json::to_string_pretty(&entries).expect("engine status snapshot serializes cleanly")
}

#[cfg(test)]
mod tests {
    use super::*;
    use zero_config::firewall::{CarrierPreset, FirewallEngine, FirewallOverride};

    #[test]
    fn default_config_round_trips_and_partial_json_decodes() {
        let cfg = EngineBundleConfig::default();
        assert_eq!(cfg.game_dns_port, DEFAULT_GAME_DNS_PORT);
        assert_eq!(cfg.selected_engine, EngineId::Auto);
        let json = cfg.to_json().unwrap();
        let restored = EngineBundleConfig::from_json(&json).unwrap();
        assert_eq!(restored, cfg);

        // Older partial payload with only two keys must decode with defaults.
        let partial = EngineBundleConfig::from_json(
            r#"{"selected_engine":"opera","opera_region":"AS"}"#,
        )
        .unwrap();
        assert_eq!(partial.selected_engine, EngineId::Opera);
        assert_eq!(partial.opera_region, "AS");
        assert_eq!(partial.game_dns_port, 10853);
        assert_eq!(partial.auto.order.len(), 30);
    }

    #[test]
    fn validation_catches_actionable_errors_per_engine() {
        let mut cfg = EngineBundleConfig::default();

        // Quic: missing links + privacy consent false.
        let quic_errs = cfg.validate_engine_config(EngineId::Quic);
        assert_eq!(quic_errs.len(), 2);
        cfg.quic_links.push("hysteria2://pw@example.com:443".into());
        assert_eq!(cfg.validate_engine_config(EngineId::Quic).len(), 1);
        cfg.quic_privacy_accepted = true;
        assert!(cfg.is_engine_configured(EngineId::Quic));

        // DNSTT: invalid domain and short pubkey.
        cfg.dnstt_domain = "bad".into();
        cfg.dnstt_pubkey_hex = "abcd".into();
        cfg.dnstt_resolver = "ftp://bad".into();
        assert_eq!(cfg.validate_engine_config(EngineId::Dnstt).len(), 3);
        cfg.dnstt_domain = "t.example.com".into();
        cfg.dnstt_pubkey_hex = "a".repeat(64);
        cfg.dnstt_resolver = "https://1.1.1.1/dns-query".into();
        assert!(cfg.is_engine_configured(EngineId::Dnstt));

        // Bridge adapters & required inputs.
        assert!(!cfg.is_engine_configured(EngineId::Geph));
        assert!(!cfg.is_engine_configured(EngineId::Urnetwork));
        assert!(!cfg.is_engine_configured(EngineId::Lantern));
        assert!(!cfg.is_engine_configured(EngineId::Unbounded));
        assert!(!cfg.is_engine_configured(EngineId::Wireguard));
        cfg.geph_secret_or_user = "alice".into();
        cfg.urnetwork_auth = "jwt-token".into();
        cfg.lantern_outbounds_json
            .push(r#"{"type":"direct","tag":"d"}"#.into());
        assert!(cfg.is_engine_configured(EngineId::Geph));
        assert!(cfg.is_engine_configured(EngineId::Urnetwork));
        assert!(cfg.is_engine_configured(EngineId::Lantern));

        // Unbounded is honestly classified as BridgeAdapter.
        assert_eq!(EngineId::Unbounded.meta().support_tier, SupportTier::BridgeAdapter);

        // Engines requiring user input/account report unconfigured when empty.
        let empty = EngineBundleConfig::default();
        for missing in [
            EngineId::Zray,
            EngineId::Warp,
            EngineId::MasqueEdge,
            EngineId::WarpPsiphon,
            EngineId::Outline,
            EngineId::Shadowtls,
            EngineId::Mtproto,
            EngineId::Sstp,
            EngineId::Openvpn,
            EngineId::Naive,
            EngineId::Quic,
            EngineId::Dnstt,
            EngineId::Geph,
            EngineId::Urnetwork,
            EngineId::Lantern,
            EngineId::Unbounded,
            EngineId::Wireguard,
            EngineId::Amnezia,
        ] {
            assert!(
                !empty.is_engine_configured(missing),
                "{missing:?} should require input"
            );
        }

        // Direct preset, Opera region, game_dns_port.
        cfg.direct_preset = "s99".into();
        assert!(!cfg.validate_engine_config(EngineId::Direct).is_empty());
        cfg.direct_preset = "s12".into();
        assert!(cfg.is_engine_configured(EngineId::Direct));

        cfg.opera_region = "JP".into();
        assert!(!cfg.validate_engine_config(EngineId::Opera).is_empty());
        cfg.opera_region = "AM".into();
        assert!(cfg.is_engine_configured(EngineId::Opera));

        cfg.game_dns_port = 0;
        assert!(!cfg.validate_global().is_empty());

        // Firewall validation surfaces inside mapped engine config.
        cfg.firewall
            .entries
            .entry(FirewallEngine::Opera)
            .or_default()
            .insert(
                CarrierPreset::Mci,
                FirewallOverride {
                    port: Some(443), // port without host -> invalid
                    ..Default::default()
                },
            );
        assert!(!cfg.validate_engine_config(EngineId::Opera).is_empty());
    }

    #[test]
    fn configured_predicate_integrates_with_auto_plan_attempts() {
        let mut cfg = EngineBundleConfig::default();
        cfg.auto.learn_order = false;
        cfg.auto.network_memory = false;
        let board = crate::auto::NetworkEngineBoard::new();
        let plan = crate::auto::plan_attempts(
            &cfg.auto,
            &board,
            "wifi",
            |id| cfg.is_engine_configured(id),
            &std::collections::BTreeSet::new(),
            100,
        );
        assert!(plan.contains(&EngineId::Opera));
        assert!(plan.contains(&EngineId::V2Multi));
        assert!(!plan.contains(&EngineId::Quic));
        assert!(!plan.contains(&EngineId::Geph));
    }

    #[test]
    fn status_snapshot_json_covers_all_thirty_concrete_engines() {
        let mut cfg = EngineBundleConfig::default();
        cfg.geph_secret_or_user = "bob".into();
        let live = vec![EngineRuntimeStatus {
            id: EngineId::Opera,
            state: EngineConnectionState::Connected,
            last_ping_ms: Some(142),
            last_error: None,
            exit_country: Some("NL".into()),
            support_tier: SupportTier::NativeFull,
            configured: true,
        }];
        let json = build_status_snapshot_json(&cfg, &live);
        let parsed: Vec<EngineRuntimeStatus> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 30);

        let opera = parsed.iter().find(|s| s.id == EngineId::Opera).unwrap();
        assert_eq!(opera.state, EngineConnectionState::Connected);
        assert_eq!(opera.last_ping_ms, Some(142));
        assert_eq!(opera.exit_country.as_deref(), Some("NL"));

        let geph = parsed.iter().find(|s| s.id == EngineId::Geph).unwrap();
        assert_eq!(geph.support_tier, SupportTier::BridgeAdapter);
        assert!(geph.configured);
        assert_eq!(geph.state, EngineConnectionState::Idle);

        let quic = parsed.iter().find(|s| s.id == EngineId::Quic).unwrap();
        assert!(!quic.configured);
        assert_eq!(quic.state, EngineConnectionState::Unavailable);
    }
}
